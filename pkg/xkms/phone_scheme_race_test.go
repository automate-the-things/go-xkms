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
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// phoneTypedBackend reports itself as a phone whose RSA keys sign with
// scheme. When resolved is set, Signer returns it, whatever key is listed.
type phoneTypedBackend struct {
	Backend
	scheme   x509.SignatureAlgorithm
	resolved crypto.Signer
}

func (b *phoneTypedBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if b.resolved != nil {
		return b.resolved, nil
	}
	return b.Backend.Signer(ctx, attrs)
}

// es384Signer refuses every hash but SHA-384, as the phone's signer does for
// an ES384 key.
type es384Signer struct{ crypto.Signer }

func (s es384Signer) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if h := opts.HashFunc(); h != crypto.SHA384 {
		return nil, fmt.Errorf("test: an ES384 key cannot sign with %s: %w", h, backend.ErrInvalidAlgorithm)
	}
	return s.Signer.Sign(random, digest, opts)
}

type phoneTypedProvider struct{ types.KeyProvider }

func (phoneTypedProvider) Type() types.BackendType { return types.BackendTypePhone }

func (b *phoneTypedBackend) KeyProvider() types.KeyProvider {
	return phoneTypedProvider{b.Backend.KeyProvider()}
}

func (b *phoneTypedBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	listed, err := b.Backend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	keys := make([]*types.KeyAttributes, 0, len(listed))
	for _, attrs := range listed {
		if attrs.KeyAlgorithm == x509.RSA {
			key := *attrs
			key.SignatureAlgorithm = b.scheme
			attrs = &key
		}
		keys = append(keys, attrs)
	}
	return keys, nil
}

// TestSign_PhoneSchemeChangeBeforeAdmissionSpendsNoUse checks that the options
// are checked again on the version that is admitted: a key that comes to sign
// with another scheme after Sign's first check refuses the request before its
// one use is counted.
func TestSign_PhoneSchemeChangeBeforeAdmissionSpendsNoUse(t *testing.T) {
	svc, _ := policyKVService(t)
	ctx := ctxFor("")
	genKey(t, svc, "", "signer", "rsa", 0)
	phone := &phoneTypedBackend{Backend: svc.backends["software"], scheme: x509.SHA256WithRSA}
	svc.backends["software"] = phone
	signWithPadding := func(padding string) error {
		_, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("message"), Padding: padding})
		return err
	}
	require.NoError(t, signWithPadding(""))
	_, err := svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: "signer", Policy: &transport.KeyPolicy{MaxUsageCount: 1}})
	require.NoError(t, err)

	held := false
	testHookSignBeforeAdmit = func() {
		testHookSignBeforeAdmit = nil
		held = true
		phone.scheme = x509.SHA384WithRSAPSS
		rotate(t, svc, "", "signer")
	}
	t.Cleanup(func() { testHookSignBeforeAdmit = nil })
	require.ErrorIs(t, signWithPadding(""), backend.ErrInvalidAlgorithm)
	assert.True(t, held, "Sign refused the request before the scheme changed")

	require.NoError(t, signWithPadding("pss"), "the refused request spent the key's one use")
	require.Error(t, signWithPadding("pss"), "the one use is spent")
}

// TestSign_PhoneSignerOfAnotherCurveSpendsNoUse checks that the options are
// checked on the key the signer holds: a key listed on P-256 whose signer
// holds a P-384 key refuses a SHA-256 request before its one use is counted,
// under a policy that allows the signer's scheme alone.
func TestSign_PhoneSignerOfAnotherCurveSpendsNoUse(t *testing.T) {
	svc, _ := policyKVService(t)
	ctx := ctxFor("")
	genKey(t, svc, "", "signer", "ecdsa", 256)
	replaced, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	phone := &phoneTypedBackend{Backend: svc.backends["software"], resolved: es384Signer{replaced}}
	svc.backends["software"] = phone
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: "signer", Policy: &transport.KeyPolicy{MaxUsageCount: 1}})
	require.NoError(t, err)
	allow := func(name types.SignatureAlgorithmName) {
		store, err := policystore.New(testutil.NewMemoryDAOFactory())
		require.NoError(t, err)
		_, err = store.PutOperator(ctx, 0, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
			{Use: cryptoagility.UseKeyServiceSignature, Allowed: []cryptoagility.Name{cryptoagility.Name(name)}},
		}})
		require.NoError(t, err)
		svc.SetCryptoPolicyStore(store)
	}
	signSHA256 := func() error {
		_, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("message"), Hash: "SHA-256"})
		return err
	}
	allow(types.SigECDSAWithSHA384)
	require.ErrorIs(t, signSHA256(), backend.ErrInvalidAlgorithm)

	phone.resolved = nil
	allow(types.SigECDSAWithSHA256)
	require.NoError(t, signSHA256(), "the refused request spent the key's one use")
	var denied *keypolicy.PolicyDeniedError
	require.ErrorAs(t, signSHA256(), &denied, "the key's use limit does not apply")
}

// TestVerifyHashes_PhoneKeyHasOneCandidate checks that a Verify request that
// names no hash is tried for a PS384 phone key under SHA-384 and nothing else.
func TestVerifyHashes_PhoneKeyHasOneCandidate(t *testing.T) {
	svc, _ := policyKVService(t)
	phone := &phoneTypedBackend{Backend: svc.backends["software"]}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	attrs := &types.KeyAttributes{KeyAlgorithm: x509.RSA, SignatureAlgorithm: x509.SHA384WithRSAPSS, Hash: crypto.SHA384}
	for _, req := range []*transport.VerifyRequest{{}, {Padding: "pss"}, {Padding: "pss", DataIsDigest: true}} {
		assert.Equal(t, []string{"SHA-384"}, svc.verifyHashes(context.Background(), phone, attrs, key.Public(), req))
	}
}
