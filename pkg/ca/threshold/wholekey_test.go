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

package threshold

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkica "github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// holderKeys makes one whole key per name: the third is RSA, the others
// alternate ECDSA P-256 and Ed25519.
func holderKeys(t *testing.T, names ...string) (map[string]crypto.Signer, map[string]crypto.PublicKey) {
	t.Helper()
	signers := make(map[string]crypto.Signer, len(names))
	pubs := make(map[string]crypto.PublicKey, len(names))
	for i, n := range names {
		signers[n] = newHolderKey(t, i)
		pubs[n] = signers[n].Public()
	}
	return signers, pubs
}

func newHolderKey(t *testing.T, i int) crypto.Signer {
	t.Helper()
	switch {
	case i == 2:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		return k
	case i%2 == 0:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return k
	default:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		return k
	}
}

func approve(t *testing.T, p Proposal, signers map[string]crypto.Signer, names ...string) []Approval {
	t.Helper()
	out := make([]Approval, 0, len(names))
	for _, n := range names {
		ap, err := p.Approve(n, signers[n])
		require.NoError(t, err)
		out = append(out, ap)
	}
	return out
}

func caKeys(t *testing.T) map[string]crypto.Signer {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return map[string]crypto.Signer{"ecdsa-p384": ec, "rsa-2048": rk}
}

func newWholeCA(t *testing.T, ca crypto.Signer, threshold uint32, names ...string) (*WholeKeyAuthority, map[string]crypto.Signer, *recordingLog) {
	t.Helper()
	signers, pubs := holderKeys(t, names...)
	log := &recordingLog{}
	a, err := NewWholeKeyAuthority(context.Background(), ca, CustodyRule{Threshold: threshold, Holders: names}, pubs, log)
	require.NoError(t, err)
	return a, signers, log
}

func leafTemplate(serial int64) (*x509.Certificate, crypto.PublicKey) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, pub
}

func TestWholeKeyIssueQuorum(t *testing.T) {
	ctx := context.Background()
	for name, ca := range caKeys(t) {
		t.Run(name, func(t *testing.T) {
			a, signers, log := newWholeCA(t, ca, 3, "ann", "bob", "cat", "dan", "eve")
			assert.Equal(t, []CeremonyKind{CeremonyKeygen}, log.kinds())

			tmpl := rootTemplate()
			p, err := a.ProposeIssue(tmpl, nil, ca.Public())
			require.NoError(t, err)

			// One fewer than the quorum issues nothing and logs nothing.
			_, err = a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "ann", "cat"))
			require.ErrorIs(t, err, ErrQuorum)
			assert.Len(t, log.kinds(), 1)

			root, err := a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "eve", "cat", "ann"))
			require.NoError(t, err)
			require.NoError(t, root.CheckSignatureFrom(root))
			rec := log.last()
			assert.Equal(t, CeremonyIssue, rec.Kind)
			assert.Equal(t, []string{"ann", "cat", "eve"}, rec.Participants)
			assert.Equal(t, a.Algorithm(), rec.Algorithm)
			assert.Empty(t, rec.Suite)
			assert.Equal(t, a.KeyID(), rec.KeyID)
			assert.Equal(t, "4242", rec.Serial)
			sum := sha256.Sum256(root.Raw)
			assert.Equal(t, sum[:], rec.Digest)

			leaf, pub := leafTemplate(7)
			lp, err := a.ProposeIssue(leaf, root, pub)
			require.NoError(t, err)
			cert, err := a.IssueCertificate(ctx, leaf, root, pub, approve(t, lp, signers, "bob", "dan", "cat", "eve"))
			require.NoError(t, err)
			require.NoError(t, cert.CheckSignatureFrom(root))
			assert.Equal(t, []CeremonyKind{CeremonyKeygen, CeremonyIssue, CeremonyIssue}, log.kinds())
		})
	}
}

func TestWholeKeyApprovalRefusals(t *testing.T) {
	ctx := context.Background()
	ca := caKeys(t)["ecdsa-p384"]
	a, signers, log := newWholeCA(t, ca, 2, "ann", "bob", "cat")
	other, otherSigners, _ := newWholeCA(t, ca, 2, "ann", "bob", "cat")

	tmpl := rootTemplate()
	p, err := a.ProposeIssue(tmpl, nil, ca.Public())
	require.NoError(t, err)
	op, err := other.ProposeIssue(tmpl, nil, ca.Public())
	require.NoError(t, err)
	leaf, _ := leafTemplate(9)
	lp, err := a.ProposeIssue(leaf, nil, ca.Public())
	require.NoError(t, err)

	annBySigner := func(s crypto.Signer) Approval {
		ap, err := p.Approve("ann", s)
		require.NoError(t, err)
		return ap
	}
	cases := map[string]struct {
		approvals []Approval
		want      error
	}{
		"none":             {nil, ErrQuorum},
		"one":              {approve(t, p, signers, "ann"), ErrQuorum},
		"unknown holder":   {append(approve(t, p, signers, "ann", "bob"), Approval{Holder: "mallory", Signature: []byte{1}}), ErrApprovalRefused},
		"duplicate":        {approve(t, p, signers, "ann", "ann"), ErrApprovalRefused},
		"other holder key": {append(approve(t, p, signers, "bob"), annBySigner(signers["cat"])), ErrApprovalRefused},
		"other authority":  {approve(t, op, otherSigners, "ann", "bob"), ErrApprovalRefused},
		"other template":   {approve(t, lp, signers, "ann", "bob"), ErrApprovalRefused},
		"empty signature":  {append(approve(t, p, signers, "ann"), Approval{Holder: "bob"}), ErrApprovalRefused},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := a.IssueCertificate(ctx, tmpl, nil, ca.Public(), tc.approvals)
			require.ErrorIs(t, err, tc.want)
		})
	}
	assert.Equal(t, []CeremonyKind{CeremonyKeygen}, log.kinds())

	_, err = a.ProposeIssue(nil, nil, ca.Public())
	require.Error(t, err)
	noSerial := rootTemplate()
	noSerial.SerialNumber = nil
	_, err = a.ProposeIssue(noSerial, nil, ca.Public())
	require.Error(t, err)
	_, err = a.IssueCertificate(ctx, noSerial, nil, ca.Public(), approve(t, p, signers, "ann", "bob"))
	require.Error(t, err)

	// The CA key signs only the approved bytes.
	s := &approvedSigner{ca: ca, digest: p.Digest}
	h := sha256.Sum256([]byte("unapproved"))
	_, err = s.Sign(rand.Reader, h[:], crypto.SHA256)
	require.ErrorIs(t, err, ErrApprovalRefused)
}

func TestWholeKeyReshareRemovedHolderSignsNothing(t *testing.T) {
	ctx := context.Background()
	ca := caKeys(t)["rsa-2048"]
	a, signers, log := newWholeCA(t, ca, 3, "ann", "bob", "cat", "dan")

	tmpl := rootTemplate()
	before, err := a.ProposeIssue(tmpl, nil, ca.Public())
	require.NoError(t, err)
	stale := approve(t, before, signers, "ann", "bob", "cat")

	// Remove dan, add eve, lower the threshold to 2.
	eve := newHolderKey(t, 1)
	signers["eve"] = eve
	rule := CustodyRule{Threshold: 2, Holders: []string{"ann", "bob", "cat", "eve"}}
	keys := map[string]crypto.PublicKey{"ann": signers["ann"].Public(), "bob": signers["bob"].Public(), "cat": signers["cat"].Public(), "eve": eve.Public()}
	rp, err := a.ProposeReshare(rule, keys)
	require.NoError(t, err)

	// The new holder cannot approve their own admission, and the current
	// quorum is the old threshold.
	require.ErrorIs(t, a.Reshare(ctx, rule, keys, approve(t, rp, signers, "ann", "eve")), ErrApprovalRefused)
	require.ErrorIs(t, a.Reshare(ctx, rule, keys, approve(t, rp, signers, "ann", "dan")), ErrQuorum)
	assert.Equal(t, uint64(1), a.Epoch())

	require.NoError(t, a.Reshare(ctx, rule, keys, approve(t, rp, signers, "dan", "bob", "ann")))
	rec := log.last()
	assert.Equal(t, CeremonyReshare, rec.Kind)
	assert.Equal(t, []string{"dan"}, rec.Removed)
	assert.Equal(t, []string{"ann", "bob", "dan"}, rec.Participants)
	assert.Equal(t, uint64(2), rec.Epoch)
	assert.Equal(t, uint32(2), rec.Threshold)
	assert.Equal(t, rule.Holders, rec.Holders)
	assert.Equal(t, rule, a.Rule())

	p, err := a.ProposeIssue(tmpl, nil, ca.Public())
	require.NoError(t, err)
	// The removed holder signs nothing, alone or with a current holder.
	_, err = a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "dan", "ann"))
	require.ErrorIs(t, err, ErrApprovalRefused)
	_, err = a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "ann", "dan"))
	require.ErrorIs(t, err, ErrApprovalRefused)
	// Approvals made before the reshare are refused.
	_, err = a.IssueCertificate(ctx, tmpl, nil, ca.Public(), stale)
	require.ErrorIs(t, err, ErrApprovalRefused)
	// The new quorum issues.
	cert, err := a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "eve", "cat"))
	require.NoError(t, err)
	require.NoError(t, cert.CheckSignatureFrom(cert))
	assert.Equal(t, []CeremonyKind{CeremonyKeygen, CeremonyReshare, CeremonyIssue}, log.kinds())
}

func TestWholeKeyRotateHolderKey(t *testing.T) {
	ctx := context.Background()
	ca := caKeys(t)["ecdsa-p384"]
	a, signers, log := newWholeCA(t, ca, 2, "ann", "bob", "cat")
	oldBob := signers["bob"]
	newBob := newHolderKey(t, 0)

	rule := a.Rule()
	keys := map[string]crypto.PublicKey{"ann": signers["ann"].Public(), "bob": newBob.Public(), "cat": signers["cat"].Public()}
	rp, err := a.ProposeReshare(rule, keys)
	require.NoError(t, err)
	require.NoError(t, a.Reshare(ctx, rule, keys, approve(t, rp, signers, "bob", "cat")))
	rec := log.last()
	assert.Equal(t, CeremonyRefresh, rec.Kind)
	assert.Empty(t, rec.Removed)

	tmpl := rootTemplate()
	p, err := a.ProposeIssue(tmpl, nil, ca.Public())
	require.NoError(t, err)
	old, err := p.Approve("bob", oldBob)
	require.NoError(t, err)
	_, err = a.IssueCertificate(ctx, tmpl, nil, ca.Public(), append(approve(t, p, signers, "ann"), old))
	require.ErrorIs(t, err, ErrApprovalRefused)
	signers["bob"] = newBob
	_, err = a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "ann", "bob"))
	require.NoError(t, err)
}

type oddSigner struct{}

func (oddSigner) Public() crypto.PublicKey { return "not a key" }
func (oddSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

func TestNewWholeKeyAuthorityRefusals(t *testing.T) {
	ctx := context.Background()
	ca := caKeys(t)["ecdsa-p384"]
	signers, pubs := holderKeys(t, "ann", "bob")
	rule := CustodyRule{Threshold: 2, Holders: []string{"ann", "bob"}}

	_, err := NewWholeKeyAuthority(ctx, ca, rule, pubs, nil)
	require.ErrorIs(t, err, ErrCeremonyLog)
	_, err = NewWholeKeyAuthority(ctx, nil, rule, pubs, &recordingLog{})
	require.ErrorIs(t, err, ErrHolderKey)
	_, err = NewWholeKeyAuthority(ctx, oddSigner{}, rule, pubs, &recordingLog{})
	require.ErrorIs(t, err, ErrHolderKey)
	_, err = NewWholeKeyAuthority(ctx, ca, CustodyRule{Threshold: 3, Holders: rule.Holders}, pubs, &recordingLog{})
	require.ErrorIs(t, err, ErrInvalidCustodyRule)

	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	bad := map[string]map[string]crypto.PublicKey{
		"missing":       {"ann": pubs["ann"]},
		"extra":         {"ann": pubs["ann"], "bob": pubs["bob"], "cat": signers["ann"].Public()},
		"renamed":       {"ann": pubs["ann"], "cat": pubs["bob"]},
		"nil key":       {"ann": pubs["ann"], "bob": nil},
		"shared key":    {"ann": pubs["ann"], "bob": pubs["ann"]},
		"weak rsa":      {"ann": pubs["ann"], "bob": &weak.PublicKey},
		"x25519":        {"ann": pubs["ann"], "bob": x.PublicKey()},
		"p224":          {"ann": pubs["ann"], "bob": &p224.PublicKey},
		"short ed25519": {"ann": pubs["ann"], "bob": ed25519.PublicKey{1, 2, 3}},
		"nil ecdsa":     {"ann": pubs["ann"], "bob": (*ecdsa.PublicKey)(nil)},
		"nil rsa":       {"ann": pubs["ann"], "bob": (*rsa.PublicKey)(nil)},
	}
	for name, keys := range bad {
		t.Run(name, func(t *testing.T) {
			log := &recordingLog{}
			_, err := NewWholeKeyAuthority(ctx, ca, rule, keys, log)
			require.ErrorIs(t, err, ErrHolderKey)
			assert.Empty(t, log.kinds())
		})
	}

	a, _, _ := newWholeCA(t, ca, 2, "ann", "bob")
	_, err = a.ProposeReshare(rule, bad["shared key"])
	require.ErrorIs(t, err, ErrHolderKey)
	_, err = Proposal{}.Approve("ann", nil)
	require.ErrorIs(t, err, ErrHolderKey)
	_, err = Proposal{}.Approve("ann", oddSigner{})
	require.ErrorIs(t, err, ErrHolderKey)
}


// TestWholeKeyTypedNilKeys pins that a nil *ecdsa.PublicKey or
// *rsa.PublicKey inside a non-nil interface is refused as a missing key,
// at construction, at a reshare proposal and as the CA key, and never
// dereferenced.
func TestWholeKeyTypedNilKeys(t *testing.T) {
	ctx := context.Background()
	ca := caKeys(t)["ecdsa-p384"]
	_, pubs := holderKeys(t, "ann", "bob")
	rule := CustodyRule{Threshold: 2, Holders: []string{"ann", "bob"}}
	a, _, _ := newWholeCA(t, ca, 2, "ann", "bob")
	for name, nilKey := range map[string]crypto.PublicKey{"ecdsa": (*ecdsa.PublicKey)(nil), "rsa": (*rsa.PublicKey)(nil)} {
		t.Run(name, func(t *testing.T) {
			keys := map[string]crypto.PublicKey{"ann": pubs["ann"], "bob": nilKey}
			require.NotPanics(t, func() {
				_, err := NewWholeKeyAuthority(ctx, ca, rule, keys, &recordingLog{})
				require.ErrorIs(t, err, ErrHolderKey)
				_, err = a.ProposeReshare(rule, keys)
				require.ErrorIs(t, err, ErrHolderKey)
				err = a.Reshare(ctx, rule, keys, nil)
				require.ErrorIs(t, err, ErrHolderKey)
				_, err = NewWholeKeyAuthority(ctx, nilPublicSigner{pub: nilKey}, rule, pubs, &recordingLog{})
				require.ErrorIs(t, err, ErrHolderKey)
			})
		})
	}
	assert.Equal(t, uint64(1), a.Epoch())
}


// TestWholeKeyHolderKeysAreOwned pins that the authority keeps its own copy
// of every holder key, at construction and at a reshare: changing the
// caller's key objects in place afterwards neither lets the new key approve
// nor stops the registered key from approving.
func TestWholeKeyHolderKeysAreOwned(t *testing.T) {
	ctx := context.Background()
	names := []string{"ann", "bob", "cat"}
	signers, pubs := holderKeys(t, names...)
	a, err := NewWholeKeyAuthority(ctx, caKeys(t)["ecdsa-p384"], CustodyRule{Threshold: 2, Holders: names}, pubs, &recordingLog{})
	require.NoError(t, err)

	// Reload ann's ECDSA key and bob's Ed25519 key in place with keys the
	// caller now holds the private halves of.
	mallory, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, eve, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	reload := func(keys map[string]crypto.PublicKey) {
		ann := keys["ann"].(*ecdsa.PublicKey)
		ann.X, ann.Y = mallory.X, mallory.Y
		copy(keys["bob"].(ed25519.PublicKey), eve.Public().(ed25519.PublicKey))
	}
	swapped := map[string]crypto.Signer{"ann": mallory, "bob": eve}

	tmpl := rootTemplate()
	ca := a.Public()
	reload(pubs)
	prop, err := a.ProposeIssue(tmpl, nil, ca)
	require.NoError(t, err)
	_, err = a.IssueCertificate(ctx, tmpl, nil, ca, approve(t, prop, swapped, "ann", "bob"))
	require.ErrorIs(t, err, ErrApprovalRefused)
	_, err = a.IssueCertificate(ctx, tmpl, nil, ca, approve(t, prop, signers, "ann", "bob"))
	require.NoError(t, err)

	// The same holds for the keys a reshare registers.
	newSigners, newPubs := holderKeys(t, names...)
	rule := CustodyRule{Threshold: 2, Holders: names}
	rp, err := a.ProposeReshare(rule, newPubs)
	require.NoError(t, err)
	require.NoError(t, a.Reshare(ctx, rule, newPubs, approve(t, rp, signers, "ann", "cat")))
	reload(newPubs)
	tmpl.SerialNumber = big.NewInt(4243)
	prop, err = a.ProposeIssue(tmpl, nil, ca)
	require.NoError(t, err)
	_, err = a.IssueCertificate(ctx, tmpl, nil, ca, approve(t, prop, swapped, "ann", "bob"))
	require.ErrorIs(t, err, ErrApprovalRefused)
	_, err = a.IssueCertificate(ctx, tmpl, nil, ca, approve(t, prop, newSigners, "ann", "bob"))
	require.NoError(t, err)
}


// TestWholeKeySelfSignedNeedsCAKey pins that a nil parent (self-signed)
// proposes and issues only a certificate for the CA key itself: any other
// subject key would yield a certificate that names the CA as issuer and
// fails verification under its own key, so it is refused before anything
// is approved or logged, and needs an explicit issuer certificate.
func TestWholeKeySelfSignedNeedsCAKey(t *testing.T) {
	ctx := context.Background()
	for name, ca := range caKeys(t) {
		t.Run(name, func(t *testing.T) {
			a, signers, log := newWholeCA(t, ca, 2, "ann", "bob", "cat")
			tmpl := rootTemplate()
			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			for _, pub := range []crypto.PublicKey{&other.PublicKey, (*ecdsa.PublicKey)(nil), nil} {
				require.NotPanics(t, func() {
					_, err := a.ProposeIssue(tmpl, nil, pub)
					require.ErrorIs(t, err, ErrSubjectKey)
					_, err = a.IssueCertificate(ctx, tmpl, nil, pub, nil)
					require.ErrorIs(t, err, ErrSubjectKey)
				})
			}
			assert.Equal(t, []CeremonyKind{CeremonyKeygen}, log.kinds())

			// The CA key self-signs; the other key is certified under it.
			p, err := a.ProposeIssue(tmpl, nil, ca.Public())
			require.NoError(t, err)
			root, err := a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "ann", "bob"))
			require.NoError(t, err)
			require.NoError(t, root.CheckSignatureFrom(root))
			leaf := rootTemplate()
			leaf.SerialNumber = big.NewInt(9)
			lp, err := a.ProposeIssue(leaf, root, &other.PublicKey)
			require.NoError(t, err)
			cert, err := a.IssueCertificate(ctx, leaf, root, &other.PublicKey, approve(t, lp, signers, "bob", "cat"))
			require.NoError(t, err)
			require.NoError(t, cert.CheckSignatureFrom(root))
		})
	}
}


// newMLDSAKey makes an ML-DSA key with the quantum key provider the CA's
// ML-DSA suites use.
func newMLDSAKey(t *testing.T, alg types.QuantumAlgorithm) *quantum.MLDSAPrivateKey {
	t.Helper()
	qb, err := quantum.New(storage.NewMemory())
	require.NoError(t, err)
	t.Cleanup(func() { _ = qb.Close() })
	key, err := qb.GenerateKey(context.Background(), &types.KeyAttributes{
		CN:                "threshold-ca-" + string(alg),
		StoreType:         types.StoreQuantum,
		KeyType:           types.KeyTypeSigning,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: alg},
	})
	require.NoError(t, err)
	k, ok := key.(*quantum.MLDSAPrivateKey)
	require.True(t, ok, "got %T", key)
	return k
}

// TestWholeKeyMLDSA pins the whole-key fallback for the CA's ML-DSA suites,
// which have no go-frost threshold scheme: the CA key self-signs and
// certifies another ML-DSA key with a quorum and not with one fewer, each
// certificate verifies under its issuer, and each ceremony is logged.
func TestWholeKeyMLDSA(t *testing.T) {
	ctx := context.Background()
	for _, alg := range []types.QuantumAlgorithm{types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA65, types.QuantumAlgorithmMLDSA87} {
		t.Run(string(alg), func(t *testing.T) {
			ca := newMLDSAKey(t, alg)
			a, signers, log := newWholeCA(t, ca, 2, "ann", "bob", "cat")
			assert.Equal(t, string(alg), a.Algorithm())

			tmpl := rootTemplate()
			p, err := a.ProposeIssue(tmpl, nil, ca.Public())
			require.NoError(t, err)
			_, err = a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "ann"))
			require.ErrorIs(t, err, ErrQuorum)
			root, err := a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "ann", "cat"))
			require.NoError(t, err)
			require.NoError(t, pkica.VerifyQuantumCertificate(root.Raw, ca.PublicKey))
			assert.Equal(t, root.Subject.String(), root.Issuer.String())
			rec := log.last()
			assert.Equal(t, CeremonyIssue, rec.Kind)
			assert.Equal(t, string(alg), rec.Algorithm)
			sum := sha256.Sum256(root.Raw)
			assert.Equal(t, sum[:], rec.Digest)

			// A self-signed certificate must bind the CA key itself.
			leafKey := newMLDSAKey(t, alg)
			_, err = a.ProposeIssue(tmpl, nil, leafKey.Public())
			require.ErrorIs(t, err, ErrSubjectKey)

			leaf, _ := leafTemplate(11)
			lp, err := a.ProposeIssue(leaf, root, leafKey.Public())
			require.NoError(t, err)
			cert, err := a.IssueCertificate(ctx, leaf, root, leafKey.Public(), approve(t, lp, signers, "bob", "cat"))
			require.NoError(t, err)
			require.NoError(t, pkica.VerifyQuantumCertificate(cert.Raw, ca.PublicKey))
			require.Error(t, pkica.VerifyQuantumCertificate(cert.Raw, leafKey.PublicKey))
			assert.Equal(t, root.Subject.String(), cert.Issuer.String())
			assert.Equal(t, []CeremonyKind{CeremonyKeygen, CeremonyIssue, CeremonyIssue}, log.kinds())
		})
	}
}

// nilPublicSigner is a CA key whose public key is a typed nil.
type nilPublicSigner struct{ pub crypto.PublicKey }

func (n nilPublicSigner) Public() crypto.PublicKey { return n.pub }

func (nilPublicSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("nil key signs nothing")
}

func TestWholeKeyCeremonyLogFailure(t *testing.T) {
	ctx := context.Background()
	ca := caKeys(t)["ecdsa-p384"]
	signers, pubs := holderKeys(t, "ann", "bob", "cat")
	rule := CustodyRule{Threshold: 2, Holders: []string{"ann", "bob", "cat"}}

	_, err := NewWholeKeyAuthority(ctx, ca, rule, pubs, &recordingLog{fail: func(Record) error { return errLogDown }})
	require.ErrorIs(t, err, ErrCeremonyLog)
	require.ErrorIs(t, err, errLogDown)

	log := &recordingLog{}
	a, err := NewWholeKeyAuthority(ctx, ca, rule, pubs, log)
	require.NoError(t, err)
	log.fail = func(Record) error { return errLogDown }

	tmpl := rootTemplate()
	p, err := a.ProposeIssue(tmpl, nil, ca.Public())
	require.NoError(t, err)
	cert, err := a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "ann", "bob"))
	require.ErrorIs(t, err, ErrCeremonyLog)
	assert.Nil(t, cert)

	next := CustodyRule{Threshold: 2, Holders: []string{"ann", "bob"}}
	nextKeys := map[string]crypto.PublicKey{"ann": pubs["ann"], "bob": pubs["bob"]}
	rp, err := a.ProposeReshare(next, nextKeys)
	require.NoError(t, err)
	require.ErrorIs(t, a.Reshare(ctx, next, nextKeys, approve(t, rp, signers, "ann", "bob")), ErrCeremonyLog)
	// The unlogged reshare is undone: cat still approves at epoch 1.
	assert.Equal(t, uint64(1), a.Epoch())
	assert.Equal(t, rule, a.Rule())
	log.fail = nil
	_, err = a.IssueCertificate(ctx, tmpl, nil, ca.Public(), approve(t, p, signers, "cat", "bob"))
	require.NoError(t, err)
	assert.Equal(t, []CeremonyKind{CeremonyKeygen, CeremonyIssue}, log.kinds())
}

func TestWholeKeyConcurrentCeremonies(t *testing.T) {
	ctx := context.Background()
	ca := caKeys(t)["ecdsa-p384"]
	a, signers, log := newWholeCA(t, ca, 2, "ann", "bob", "cat")
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			leaf, _ := leafTemplate(int64(100 + i))
			pub := ca.Public()
			p, err := a.ProposeIssue(leaf, nil, pub)
			if err != nil {
				errs <- err
				return
			}
			aps := make([]Approval, 0, 2)
			for _, n := range []string{"ann", "cat"} {
				ap, err := p.Approve(n, signers[n])
				if err != nil {
					errs <- err
					return
				}
				aps = append(aps, ap)
			}
			_, err = a.IssueCertificate(ctx, leaf, nil, pub, aps)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Len(t, log.kinds(), 9)
}
