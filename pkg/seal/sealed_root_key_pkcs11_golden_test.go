// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build pkcs11

package seal_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/miekg/pkcs11"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	pkcs11backend "github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const sealedRootKeyPKCS11Golden = "testdata/stored-format/sealed-root-key-pkcs11-v1.json"

// The PKCS#11 sealer's SealedData: the token's AES-GCM ciphertext, nonce and
// tag, the sealing key's ID, and the algorithm the token used.
var (
	sealedRootKeyPKCS11Fields   = []string{"backend", "ciphertext", "nonce", "tag", "key_id", "metadata"}
	sealedRootKeyPKCS11Metadata = []string{"pkcs11:algorithm"}
)

// goldenPKCS11SealingKey is the AES-256 key every golden token holds, so a
// blob sealed on one token opens on the next.
var goldenPKCS11SealingKey = bytes.Repeat([]byte{0x5a}, 32)

func goldenPKCS11SealingAttrs() *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:                 "golden-root-seal",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_PKCS11,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
}

// putGoldenPKCS11SealingKey creates goldenPKCS11SealingKey on the token
// under the label and the ID the PKCS#11 backend finds a secret key by, as its
// key generation writes both: the CN and a trailing dot for a key with no
// public-key algorithm.
func putGoldenPKCS11SealingKey(t *testing.T, token softhsmtest.Token, cn string) {
	t.Helper()
	p := pkcs11.New(token.Library)
	if p == nil {
		t.Fatalf("load %s", token.Library)
	}
	defer p.Destroy()
	if err := p.Initialize(); err != nil {
		t.Fatalf("C_Initialize: %v", err)
	}
	defer func() { _ = p.Finalize() }()

	slots, err := p.GetSlotList(true)
	if err != nil {
		t.Fatalf("C_GetSlotList: %v", err)
	}
	slot, found := uint(0), false
	for _, s := range slots {
		info, err := p.GetTokenInfo(s)
		if err == nil && strings.TrimRight(info.Label, " \x00") == token.Label {
			slot, found = s, true
			break
		}
	}
	if !found {
		t.Fatalf("no slot holds token %q", token.Label)
	}
	session, err := p.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		t.Fatalf("C_OpenSession: %v", err)
	}
	defer func() { _ = p.CloseSession(session) }()
	if err := p.Login(session, pkcs11.CKU_USER, token.UserPIN); err != nil {
		t.Fatalf("C_Login: %v", err)
	}
	defer func() { _ = p.Logout(session) }()

	if _, err := p.CreateObject(session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_SECRET_KEY),
		pkcs11.NewAttribute(pkcs11.CKA_KEY_TYPE, pkcs11.CKK_AES),
		pkcs11.NewAttribute(pkcs11.CKA_TOKEN, true),
		pkcs11.NewAttribute(pkcs11.CKA_PRIVATE, true),
		pkcs11.NewAttribute(pkcs11.CKA_SENSITIVE, true),
		pkcs11.NewAttribute(pkcs11.CKA_EXTRACTABLE, false),
		pkcs11.NewAttribute(pkcs11.CKA_ENCRYPT, true),
		pkcs11.NewAttribute(pkcs11.CKA_DECRYPT, true),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, cn+"."),
		pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(cn+".")),
		pkcs11.NewAttribute(pkcs11.CKA_VALUE, goldenPKCS11SealingKey),
	}); err != nil {
		t.Fatalf("C_CreateObject: %v", err)
	}
}

// goldenPKCS11Strategy is the PKCS#11 strategy over the PKCS#11 backend on a
// fresh SoftHSM token holding goldenPKCS11SealingKey.
func goldenPKCS11Strategy(t *testing.T) seal.GoldenRootKeyStrategy {
	t.Helper()
	token := softhsmtest.Provision(t, "golden-root-seal")
	attrs := goldenPKCS11SealingAttrs()
	putGoldenPKCS11SealingKey(t, token, attrs.CN)

	b, err := pkcs11backend.NewBackend(&pkcs11backend.Config{
		Library:     token.Library,
		TokenLabel:  token.Label,
		PIN:         secrettest.Literal(t, []byte(token.UserPIN)),
		SOPIN:       secrettest.Literal(t, []byte(token.SOPIN)),
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	})
	if err != nil {
		t.Fatalf("PKCS#11 backend: %v", err)
	}
	if err := b.Login(); err != nil {
		t.Fatalf("PKCS#11 login: %v", err)
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Errorf("close PKCS#11 backend: %v", err)
		}
	})
	return seal.NewPKCS11Strategy(b, attrs, nil)
}

// TestSealedRootKeyGolden_PKCS11BackendOpensTheGoldenBlob reads the
// committed PKCS#11 sealed root key with the PKCS#11 backend's own unseal.
func TestSealedRootKeyGolden_PKCS11BackendOpensTheGoldenBlob(t *testing.T) {
	// The token written to closes before the one read from opens.
	if seal.UpdateSealedRootKeyGolden() {
		t.Run("update", func(t *testing.T) {
			seal.WriteSealedRootKeyGolden(t, sealedRootKeyPKCS11Golden, goldenPKCS11Strategy(t))
		})
	}
	sealed := seal.ReadSealedRootKeyGolden(t, sealedRootKeyPKCS11Golden, seal.StrategyPKCS11,
		sealedRootKeyPKCS11Fields, sealedRootKeyPKCS11Metadata)
	seal.RequireGoldenRootKey(t, goldenPKCS11Strategy(t), sealed)
}

// TestSealedRootKeyGolden_PKCS11RenamedNonceRefuses shows the PKCS#11
// reader depends on the field names: the golden with its nonce under
// another name reaches the backend with no nonce, which it refuses.
func TestSealedRootKeyGolden_PKCS11RenamedNonceRefuses(t *testing.T) {
	sealed := seal.ReadSealedRootKeyGolden(t, sealedRootKeyPKCS11Golden, seal.StrategyPKCS11,
		sealedRootKeyPKCS11Fields, sealedRootKeyPKCS11Metadata)
	renamed := seal.RenamePayloadField(t, sealed, "nonce", "iv")
	_, err := goldenPKCS11Strategy(t).UnsealRootKey(context.Background(), renamed, seal.Credentials{})
	if !errors.Is(err, types.ErrSealedDataAuthentication) {
		t.Fatalf("UnsealRootKey with nonce renamed: err = %v, want a sealed-data authentication error", err)
	}
}

// TestSealedRootKeyGolden_PKCS11SealerWritesTheGoldenFields holds the
// PKCS#11 sealer's fresh output to the golden's payload fields and metadata
// keys.
func TestSealedRootKeyGolden_PKCS11SealerWritesTheGoldenFields(t *testing.T) {
	seal.RequireSealerWritesFields(t, goldenPKCS11Strategy(t), seal.StrategyPKCS11,
		sealedRootKeyPKCS11Fields, sealedRootKeyPKCS11Metadata)
}
