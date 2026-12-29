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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"io"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/testing/fipstest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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

// A request whose ECDSA pin names another curve than the key's is refused
// before its use is counted: a P-256 key records no scheme, so a SHA-384
// digest pinned to ECDSA-SHA384 passes every metadata check, and only the
// signer shows the curve. A key allowed one use still has it.
func TestSign_RefusedCurvePinSpendsNoUse(t *testing.T) {
	svc, _ := policyKVService(t)
	ctx := ctxFor("")
	genKey(t, svc, "", "signer", "ecdsa", 0)
	_, err := svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: "signer", Policy: &transport.KeyPolicy{MaxUsageCount: 1}})
	require.NoError(t, err)

	d384 := sha512.Sum384([]byte("payload"))
	resp, err := svc.Sign(ctx, &transport.SignRequest{
		Backend: "software", KeyID: "signer", Data: d384[:], Hash: "SHA-384", DataIsDigest: true,
		SignatureAlgorithm: "ECDSA-SHA384",
	})
	require.ErrorIs(t, err, keyversion.ErrVersionConflict, "a P-256 key signs nothing for an ECDSA-SHA384 pin")
	assert.Nil(t, resp)

	d256 := sha256.Sum256([]byte("payload"))
	sign256 := func() (*transport.SignResponse, error) {
		return svc.Sign(ctx, &transport.SignRequest{
			Backend: "software", KeyID: "signer", Data: d256[:], Hash: "SHA-256", DataIsDigest: true,
			SignatureAlgorithm: "ECDSA-SHA256",
		})
	}
	resp, err = sign256()
	require.NoError(t, err, "the refused request spent none of the key's one use")
	assert.NotEmpty(t, resp.Signature)
	_, err = sign256()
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

	// The module refuses Ed25519ctx.
	if !fipstest.OutsideFIPS(t) {
		return
	}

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

// recreatedCurveBackend wraps a real backend and, once swapped is set, signs
// every key with key instead, as a backend whose key was recreated on
// another curve, or in another family, under the same name and version does. Every signature it
// makes is counted.
type recreatedCurveBackend struct {
	Backend
	key     crypto.Signer
	swapped bool
	signs   atomic.Int32
}

func (b *recreatedCurveBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if !b.swapped {
		return b.Backend.Signer(ctx, attrs)
	}
	return &countingCurveSigner{Signer: b.key, signs: &b.signs}, nil
}

type countingCurveSigner struct {
	crypto.Signer
	signs *atomic.Int32
}

func (s *countingCurveSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signs.Add(1)
	return s.Signer.Sign(r, digest, opts)
}

// A request pinned to ECDSA-SHA256 signs only with a P-256 key: a key
// recreated as P-384 under the same name and version signs nothing for it,
// though the digest it sends is a SHA-256 one.
func TestSign_ECDSAPinRefusesAnotherCurve(t *testing.T) {
	svc := setupDeriveService(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	wrapped := &recreatedCurveBackend{Backend: svc.backends["software"], key: p384}
	svc.backends["software"] = wrapped
	genKey(t, svc, "", "signer", "ecdsa", 0)

	digest := sha256.Sum256([]byte("payload"))
	sign := func(scheme string) (*transport.SignResponse, error) {
		return svc.Sign(ctxFor(""), &transport.SignRequest{
			Backend: "software", KeyID: "signer", Data: digest[:], Hash: "SHA-256", DataIsDigest: true,
			KeyVersion: 1, SignatureAlgorithm: scheme,
		})
	}
	resp, err := sign("ECDSA-SHA256")
	require.NoError(t, err, "the P-256 key the caller checked signs")
	assert.NotEmpty(t, resp.Signature)

	wrapped.swapped = true
	resp, err = sign("ECDSA-SHA256")
	require.ErrorIs(t, err, keyversion.ErrVersionConflict)
	assert.Nil(t, resp)
	assert.Zero(t, wrapped.signs.Load(), "the P-384 key signed for an ECDSA-SHA256 pin")

	resp, err = sign("")
	require.NoError(t, err, "a request that pins no scheme is not checked")
	assert.NotEmpty(t, resp.Signature)
	assert.Equal(t, int32(1), wrapped.signs.Load())
}

// A request pinned to an RSA scheme signs only with an RSA key: a key
// recreated as P-256 under the same name and version, whose signer the
// backend resolves apart from the attributes it listed, signs nothing for
// it.
func TestSign_RSAPinRefusesAnotherFamily(t *testing.T) {
	svc := setupDeriveService(t)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	wrapped := &recreatedCurveBackend{Backend: svc.backends["software"], key: p256}
	svc.backends["software"] = wrapped
	genKey(t, svc, "", "signer", "rsa", 2048)

	digest := sha256.Sum256([]byte("payload"))
	rs256 := signatureSchemeName(x509.SHA256WithRSA)
	sign := func(scheme string) (*transport.SignResponse, error) {
		return svc.Sign(ctxFor(""), &transport.SignRequest{
			Backend: "software", KeyID: "signer", Data: digest[:], Hash: "SHA-256", DataIsDigest: true,
			KeyVersion: 1, SignatureAlgorithm: scheme,
		})
	}
	resp, err := sign(rs256)
	require.NoError(t, err, "the RSA key the caller checked signs")
	assert.NotEmpty(t, resp.Signature)

	wrapped.swapped = true
	resp, err = sign(rs256)
	require.ErrorIs(t, err, keyversion.ErrVersionConflict)
	assert.Nil(t, resp)
	assert.Zero(t, wrapped.signs.Load(), "the P-256 key signed for an RSA pin")
}
