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
	"crypto"
	"crypto/fips140"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

const repositorySignerRawSubprocess = "XKMS_REPOSITORY_SIGNER_RAW_CHILD"

// singleUseRepositorySigner binds acme/app to a key that may sign once and
// returns a signer for it.
func singleUseRepositorySigner(t *testing.T, algorithm string) crypto.Signer {
	t.Helper()
	svc, appraiser, ctx := releaseSigningService(t, "attestation_signing_keys:sign")
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	req := &transport.GenerateKeyRequest{KeyID: "app-key", Backend: "software", KeyType: "signing", Algorithm: algorithm, TenantID: "tenant-a"}
	if algorithm == "rsa" {
		req.KeySize = 2048
	} else {
		req.Curve = "P-256"
	}
	_, err = svc.GenerateKey(ctxFor("tenant-a"), req)
	require.NoError(t, err)
	_, err = appraiser.SetSigningKeyBinding(ctx, "tenant-a", &appraisal.SetSigningKeyBindingRequest{Repository: "acme/app", KeyID: "app-key", Backend: "software"})
	require.NoError(t, err)
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: "app-key", Policy: &transport.KeyPolicy{MaxUsageCount: 1}})
	require.NoError(t, err)
	signer, err := svc.RepositorySigner(ctx, "acme/app")
	require.NoError(t, err)
	return signer
}

// A weak named digest is refused like XKMSService.Sign refuses it, and the
// refusal spends none of the key's uses.
func TestRepositorySigner_RefusesAWeakDigestBeforeChargingTheUse(t *testing.T) {
	signer := singleUseRepositorySigner(t, "ecdsa")
	for _, h := range []crypto.Hash{crypto.SHA1, crypto.MD5} {
		_, err := signer.Sign(rand.Reader, make([]byte, h.Size()), h)
		require.ErrorIs(t, err, ErrInvalidHashFunction, "%v", h)
	}
	digest := sha256.Sum256([]byte("image"))
	_, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "the refused signs spent no use")
}

// A digest whose length is not the one its named hash produces, or an
// unnamed ECDSA digest of no SHA-2 length, is refused like XKMSService.Sign
// refuses it, and the refusal spends none of the key's uses.
func TestRepositorySigner_RefusesAMislengthDigestBeforeChargingTheUse(t *testing.T) {
	signer := singleUseRepositorySigner(t, "ecdsa")
	_, err := signer.Sign(rand.Reader, make([]byte, crypto.SHA384.Size()), crypto.SHA256)
	require.ErrorIs(t, err, ErrInvalidHashFunction, "a SHA-384-length digest named SHA-256")
	_, err = signer.Sign(rand.Reader, make([]byte, 20), crypto.Hash(0))
	require.ErrorIs(t, err, ErrInvalidHashFunction, "an unnamed ECDSA digest of no SHA-2 length")
	digest := sha256.Sum256([]byte("image"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "the refused signs spent no use")
}

// Under FIPS 140-only, a raw PKCS#1 v1.5 RSA signature is refused with the
// typed error before the use is charged, as XKMSService.Sign refuses it.
func TestRepositorySigner_RefusesRawPKCS1v15BeforeChargingTheUse(t *testing.T) {
	if os.Getenv(repositorySignerRawSubprocess) == "1" {
		require.True(t, fips140.Enforced(), "GODEBUG=fips140=only was not honored")
		signer := singleUseRepositorySigner(t, "rsa")
		digest := sha256.Sum256([]byte("image"))
		_, err := signer.Sign(rand.Reader, digest[:], crypto.Hash(0))
		require.ErrorIs(t, err, types.ErrRawPKCS1v15Enforced)
		_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		require.NoError(t, err, "the refused sign spent no use")
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRepositorySigner_RefusesRawPKCS1v15BeforeChargingTheUse$", "-test.v")
	cmd.Env = append(os.Environ(), repositorySignerRawSubprocess+"=1", "GODEBUG=fips140=only")
	out, err := cmd.CombinedOutput()
	if strings.Contains(string(out), "panic:") {
		t.Fatalf("fips140=only child panicked:\n%s", out)
	}
	if err != nil {
		t.Fatalf("fips140=only child failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "PASS") {
		t.Errorf("fips140=only child did not pass:\n%s", out)
	}
}
