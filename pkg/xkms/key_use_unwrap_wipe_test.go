// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package xkms

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// releasingDecrypter records every plaintext its key releases.
type releasingDecrypter struct {
	*rsa.PrivateKey
	released *[][]byte
}

func (d releasingDecrypter) Decrypt(r io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	plaintext, err := d.PrivateKey.Decrypt(r, msg, opts)
	if err == nil {
		*d.released = append(*d.released, plaintext)
	}
	return plaintext, err
}

// TestUnwrapKeyByID_AuditFailureWipesRecoveredPlaintext pins that the key
// plaintext an unwrap recovers is wiped even when the use's audit event
// cannot be written: the unwrap runs inside the audited decision, so a
// failed write refuses the use after the plaintext already exists.
func TestUnwrapKeyByID_AuditFailureWipesRecoveredPlaintext(t *testing.T) {
	material := []byte("recovered-key-material-32-bytes!")
	recorder := &importMaterialRecorder{boostIEKeyProvider: newBoostIEKeyProvider()}
	stores := setupKeyOpsService(t, map[string]types.KeyProvider{"hsm": recorder})
	kek, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	var released [][]byte
	stores["software"].keys["kek"] = releasingDecrypter{PrivateKey: kek, released: &released}
	stores["software"].keyAttrs["kek"] = &types.KeyAttributes{CN: "kek", KeyType: types.KeyTypeEncryption, KeyAlgorithm: x509.RSA}

	blob, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &kek.PublicKey, material, nil)
	require.NoError(t, err)
	svc := keyOpsService(t)
	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: errors.New("audit chain unavailable")})

	_, err = svc.UnwrapKeyByID(context.Background(), &transport.UnwrapKeyByIDRequest{
		WrappedKey:           blob,
		UnwrappingKeyID:      "kek",
		UnwrappingKeyBackend: "software",
		Algorithm:            string(types.WrapRSAOAEPSHA256),
		TargetKeyID:          "imported",
		TargetKeyBackend:     "hsm",
		TargetKeyType:        "symmetric",
		TargetKeySize:        256,
	})
	require.Error(t, err)
	require.Empty(t, recorder.seen, "a use that cannot be audited imports nothing")
	require.Len(t, released, 1, "the unwrap ran inside the decision")
	assertWiped(t, released[0], "the plaintext recovered for a use whose audit failed")
}
