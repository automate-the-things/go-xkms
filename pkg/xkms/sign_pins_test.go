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
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// A rotation between the caller's check of its pins and the use's admission
// refuses the request before its use is counted: a key allowed one use still
// has it for the version the rotation published.
func TestSign_RotationBeforeAdmissionSpendsNoUse(t *testing.T) {
	svc, _ := policyKVService(t)
	ctx := ctxFor("")
	genKey(t, svc, "", "signer", "ecdsa", 0)
	digest := sha256.Sum256([]byte("payload"))
	signAt := func(version uint32) (*transport.SignResponse, error) {
		return svc.Sign(ctx, &transport.SignRequest{
			Backend: "software", KeyID: "signer", Data: digest[:], Hash: "SHA-256", DataIsDigest: true,
			KeyVersion: version, SignatureAlgorithm: "ECDSA-SHA256",
		})
	}
	// A use of version 1 starts its counters, which a rotation then moves.
	_, err := signAt(1)
	require.NoError(t, err)
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: "signer", Policy: &transport.KeyPolicy{MaxUsageCount: 1}})
	require.NoError(t, err)

	testHookSignBeforeAdmit = func() {
		testHookSignBeforeAdmit = nil
		rotate(t, svc, "", "signer")
	}
	t.Cleanup(func() { testHookSignBeforeAdmit = nil })
	resp, err := signAt(1)
	require.ErrorIs(t, err, keyversion.ErrVersionConflict, "version 1 was rotated away before admission")
	assert.Nil(t, resp)

	resp, err = signAt(2)
	require.NoError(t, err, "the refused request spent none of version 2's one use")
	assert.Equal(t, uint32(2), resp.KeyVersion)
	_, err = signAt(2)
	require.Error(t, err, "the one use is spent")
}

// A request pinned to pure Ed25519 signs only as pure Ed25519: the Ed25519ph
// (PreHash) and Ed25519ctx (Context) variants are other schemes, refused
// before anything signs.
func TestSign_PureEd25519PinRefusesTheVariants(t *testing.T) {
	svc := setupDeriveService(t)
	genKey(t, svc, "", "ed", "ed25519", 0)
	pure := signatureSchemeName(x509.PureEd25519)
	sign := func(scheme string, preHash bool, context []byte) (*transport.SignResponse, error) {
		return svc.Sign(ctxFor(""), &transport.SignRequest{
			Backend: "software", KeyID: "ed", Data: []byte("payload"),
			PreHash: preHash, Context: context, SignatureAlgorithm: scheme,
		})
	}

	resp, err := sign(pure, false, nil)
	require.NoError(t, err, "pure Ed25519 signs under its pin")
	assert.NotEmpty(t, resp.Signature)

	for name, tc := range map[string]struct {
		preHash bool
		context []byte
	}{
		"Ed25519ph":  {preHash: true},
		"Ed25519ctx": {context: []byte("ctx")},
		"both":       {preHash: true, context: []byte("ctx")},
	} {
		resp, err := sign(pure, tc.preHash, tc.context)
		require.ErrorIs(t, err, keyversion.ErrVersionConflict, name)
		assert.Nil(t, resp, name)

		resp, err = sign("", tc.preHash, tc.context)
		require.NoError(t, err, "%s signs when the caller pinned no scheme", name)
		assert.NotEmpty(t, resp.Signature, name)
	}
}
