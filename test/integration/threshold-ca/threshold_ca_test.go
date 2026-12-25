//go:build integration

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

// Package thresholdca_test drives SPEC row threshold-ca end to end, in
// process like test/integration/trust-roots: a CA key under a custody rule
// of named share holders issues a root and a leaf that chain with x509, with
// a quorum and not with one fewer; resharing on a membership change leaves
// the removed holder's share signing nothing; and every ceremony lands in
// the ceremony log in order, with the issued certificate's digest. It runs
// once per go-frost suite and, for CA keys with no threshold scheme, once
// per whole-key algorithm.
package thresholdca_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca/threshold"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ceremonyLog is an append-only ceremony log; down makes Append fail.
type ceremonyLog struct {
	mu   sync.Mutex
	recs []threshold.Record
	down bool
}

func (l *ceremonyLog) Append(_ context.Context, rec threshold.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down {
		return errors.New("log unavailable")
	}
	l.recs = append(l.recs, rec)
	return nil
}

func (l *ceremonyLog) kinds() []threshold.CeremonyKind {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]threshold.CeremonyKind, len(l.recs))
	for i, r := range l.recs {
		out[i] = r.Kind
	}
	return out
}

func (l *ceremonyLog) last() threshold.Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.recs[len(l.recs)-1]
}

func (l *ceremonyLog) setDown(down bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down = down
}

func pick(shares map[string]*threshold.Share, holders ...string) []*threshold.Share {
	out := make([]*threshold.Share, len(holders))
	for i, h := range holders {
		out[i] = shares[h]
	}
	return out
}

func rootTemplate(serial int64) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "threshold-ca root"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
}

func leafTemplate(serial int64) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "threshold-ca leaf"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
}

// verifyChain checks leaf against a pool holding only root.
func verifyChain(t *testing.T, root, leaf *x509.Certificate) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(root)
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	require.NoError(t, err, "the leaf chains to the quorum-issued root")
}

func assertIssueRecord(t *testing.T, rec threshold.Record, cert *x509.Certificate, participants ...string) {
	t.Helper()
	assert.Equal(t, threshold.CeremonyIssue, rec.Kind)
	assert.Equal(t, participants, rec.Participants)
	assert.Equal(t, cert.SerialNumber.String(), rec.Serial)
	digest := sha256.Sum256(cert.Raw)
	assert.Equal(t, digest[:], rec.Digest, "the log records the issued certificate")
}

// TestThresholdCAEd25519Issuance: the FROST-Ed25519 suite, whose signatures
// are X.509 Ed25519 signatures, issues a root and a leaf with a quorum of
// named holders and refuses one fewer; after resharing out a holder, the
// remaining quorum issues and the removed holder's share takes part in
// nothing; every ceremony is logged.
func TestThresholdCAEd25519Issuance(t *testing.T) {
	ctx := context.Background()
	log := &ceremonyLog{}
	rule := threshold.CustodyRule{Threshold: 3, Holders: []string{"alice", "bob", "carol", "dave"}}
	auth, shares, err := threshold.NewAuthority(ctx, types.FrostAlgorithmEd25519, rule, log)
	require.NoError(t, err)
	require.Len(t, shares, 4)
	for name, sh := range shares {
		assert.Equal(t, name, sh.Holder(), "each share is held by its named holder")
	}
	assert.Equal(t, []threshold.CeremonyKind{threshold.CeremonyKeygen}, log.kinds())
	assert.Equal(t, rule.Holders, log.last().Holders)
	assert.Equal(t, rule.Threshold, log.last().Threshold)

	caPub, err := auth.PublicKey()
	require.NoError(t, err)

	// One fewer than the quorum issues nothing and logs nothing.
	got, err := auth.IssueCertificate(ctx, rootTemplate(1), nil, caPub, pick(shares, "alice", "bob"))
	require.ErrorIs(t, err, threshold.ErrQuorum)
	assert.Nil(t, got)
	assert.Len(t, log.kinds(), 1)

	root, err := auth.IssueCertificate(ctx, rootTemplate(1), nil, caPub, pick(shares, "alice", "bob", "carol"))
	require.NoError(t, err)
	require.NoError(t, root.CheckSignatureFrom(root))
	assertIssueRecord(t, log.last(), root, "alice", "bob", "carol")

	leafKey, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, err = auth.IssueCertificate(ctx, leafTemplate(2), root, leafKey, pick(shares, "bob", "dave"))
	require.ErrorIs(t, err, threshold.ErrQuorum)
	leaf, err := auth.IssueCertificate(ctx, leafTemplate(2), root, leafKey, pick(shares, "bob", "carol", "dave"))
	require.NoError(t, err)
	verifyChain(t, root, leaf)
	assertIssueRecord(t, log.last(), leaf, "bob", "carol", "dave")

	// Membership change: dave leaves, erin joins, threshold stays 3.
	daveOld := shares["dave"]
	next, err := auth.Reshare(ctx,
		threshold.CustodyRule{Threshold: 3, Holders: []string{"alice", "bob", "carol", "erin"}},
		pick(shares, "alice", "bob", "carol"))
	require.NoError(t, err)
	rec := log.last()
	assert.Equal(t, threshold.CeremonyReshare, rec.Kind)
	assert.Equal(t, []string{"dave"}, rec.Removed)
	assert.Equal(t, []string{"alice", "bob", "carol", "erin"}, rec.Holders)

	// The removed holder's share signs nothing, alone or with a quorum of
	// the new shares; the presented pre-reshare shares are retired.
	_, err = auth.IssueCertificate(ctx, leafTemplate(3), root, leafKey, []*threshold.Share{next["alice"], next["erin"], daveOld})
	require.ErrorIs(t, err, threshold.ErrShareRefused)
	_, err = auth.Sign(ctx, []byte("removed holder"), []*threshold.Share{next["bob"], next["carol"], daveOld})
	require.ErrorIs(t, err, threshold.ErrShareRefused)
	_, err = auth.Sign(ctx, []byte("old quorum"), pick(shares, "alice", "bob", "carol"))
	require.ErrorIs(t, err, threshold.ErrShareRefused)

	// The new membership issues under the same CA key: the leaf chains to
	// the root issued before the reshare.
	leaf2, err := auth.IssueCertificate(ctx, leafTemplate(3), root, leafKey, pick(next, "alice", "carol", "erin"))
	require.NoError(t, err)
	verifyChain(t, root, leaf2)
	assertIssueRecord(t, log.last(), leaf2, "alice", "carol", "erin")

	// Refresh: same holders, new shares; the old ones are retired.
	refreshed, err := auth.Refresh(ctx, pick(next, "alice", "bob", "carol", "erin"))
	require.NoError(t, err)
	_, err = auth.Sign(ctx, []byte("pre-refresh"), pick(next, "alice", "bob", "carol"))
	require.ErrorIs(t, err, threshold.ErrShareRefused)

	// A ceremony that cannot be logged issues nothing.
	log.setDown(true)
	_, err = auth.IssueCertificate(ctx, leafTemplate(4), root, leafKey, pick(refreshed, "bob", "carol", "erin"))
	require.ErrorIs(t, err, threshold.ErrCeremonyLog)
	log.setDown(false)

	leaf3, err := auth.IssueCertificate(ctx, leafTemplate(4), root, leafKey, pick(refreshed, "bob", "carol", "erin"))
	require.NoError(t, err)
	verifyChain(t, root, leaf3)

	assert.Equal(t, []threshold.CeremonyKind{
		threshold.CeremonyKeygen,
		threshold.CeremonyIssue,
		threshold.CeremonyIssue,
		threshold.CeremonyReshare,
		threshold.CeremonyIssue,
		threshold.CeremonyRefresh,
		threshold.CeremonyIssue,
	}, log.kinds(), "each ceremony is logged, refused ones are not")
}

// TestThresholdCAEverySuite: in every go-frost suite a quorum signs under
// the group key and one fewer does not; after resharing, the removed
// holder's share signs nothing; every ceremony is logged. Suites other
// than Ed25519 have no X.509 signature algorithm and are refused issuance.
func TestThresholdCAEverySuite(t *testing.T) {
	for _, alg := range threshold.Suites {
		t.Run(string(alg), func(t *testing.T) {
			ctx := context.Background()
			log := &ceremonyLog{}
			auth, shares, err := threshold.NewAuthority(ctx, alg,
				threshold.CustodyRule{Threshold: 2, Holders: []string{"alice", "bob", "carol"}}, log)
			require.NoError(t, err)

			msg := []byte("threshold-ca " + string(alg))
			_, err = auth.Sign(ctx, msg, pick(shares, "alice"))
			require.ErrorIs(t, err, threshold.ErrQuorum)
			sig, err := auth.Sign(ctx, msg, pick(shares, "alice", "carol"))
			require.NoError(t, err)
			require.NoError(t, auth.Verify(msg, sig))
			digest := sha256.Sum256(msg)
			assert.Equal(t, digest[:], log.last().Digest)

			if alg != types.FrostAlgorithmEd25519 {
				_, err = auth.IssueCertificate(ctx, rootTemplate(1), nil, nil, pick(shares, "alice", "bob"))
				require.ErrorIs(t, err, threshold.ErrNoX509Algorithm)
			}

			carolOld := shares["carol"]
			next, err := auth.Reshare(ctx,
				threshold.CustodyRule{Threshold: 2, Holders: []string{"alice", "bob"}},
				pick(shares, "alice", "bob"))
			require.NoError(t, err)
			assert.Equal(t, []string{"carol"}, log.last().Removed)

			_, err = auth.Sign(ctx, msg, []*threshold.Share{next["alice"], carolOld})
			require.ErrorIs(t, err, threshold.ErrShareRefused)
			sig, err = auth.Sign(ctx, msg, pick(next, "alice", "bob"))
			require.NoError(t, err)
			require.NoError(t, auth.Verify(msg, sig))

			assert.Equal(t, []threshold.CeremonyKind{
				threshold.CeremonyKeygen,
				threshold.CeremonySign,
				threshold.CeremonyReshare,
				threshold.CeremonySign,
			}, log.kinds())
		})
	}
}

// TestThresholdCAWholeKeys: a CA key with no threshold scheme (RSA, ECDSA)
// stays whole and issues only what a quorum of holders approved with their
// own keys; one approval fewer issues nothing; after resharing, the removed
// holder's approval issues nothing; every ceremony is logged.
func TestThresholdCAWholeKeys(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for name, caKey := range map[string]crypto.Signer{"ecdsa-p256": ecKey, "rsa-2048": rsaKey} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			log := &ceremonyLog{}
			holderKeys := map[string]crypto.Signer{}
			pubs := map[string]crypto.PublicKey{}
			for _, h := range []string{"alice", "bob", "carol"} {
				_, priv, err := ed25519.GenerateKey(rand.Reader)
				require.NoError(t, err)
				holderKeys[h] = priv
				pubs[h] = priv.Public()
			}
			rule := threshold.CustodyRule{Threshold: 2, Holders: []string{"alice", "bob", "carol"}}
			auth, err := threshold.NewWholeKeyAuthority(ctx, caKey, rule, pubs, log)
			require.NoError(t, err)
			assert.Equal(t, threshold.CeremonyKeygen, log.last().Kind)

			approve := func(p threshold.Proposal, holders ...string) []threshold.Approval {
				out := make([]threshold.Approval, len(holders))
				for i, h := range holders {
					a, err := p.Approve(h, holderKeys[h])
					require.NoError(t, err)
					out[i] = a
				}
				return out
			}

			p, err := auth.ProposeIssue(rootTemplate(10), nil, caKey.Public())
			require.NoError(t, err)
			_, err = auth.IssueCertificate(ctx, rootTemplate(10), nil, caKey.Public(), approve(p, "bob"))
			require.ErrorIs(t, err, threshold.ErrQuorum)
			root, err := auth.IssueCertificate(ctx, rootTemplate(10), nil, caKey.Public(), approve(p, "alice", "bob"))
			require.NoError(t, err)
			assertIssueRecord(t, log.last(), root, "alice", "bob")

			leafKey, _, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)

			// carol leaves.
			newRule := threshold.CustodyRule{Threshold: 2, Holders: []string{"alice", "bob"}}
			newPubs := map[string]crypto.PublicKey{"alice": pubs["alice"], "bob": pubs["bob"]}
			rp, err := auth.ProposeReshare(newRule, newPubs)
			require.NoError(t, err)
			require.NoError(t, auth.Reshare(ctx, newRule, newPubs, approve(rp, "alice", "carol")))
			assert.Equal(t, []string{"carol"}, log.last().Removed)

			lp, err := auth.ProposeIssue(leafTemplate(11), root, leafKey)
			require.NoError(t, err)
			_, err = auth.IssueCertificate(ctx, leafTemplate(11), root, leafKey, approve(lp, "alice", "carol"))
			require.ErrorIs(t, err, threshold.ErrApprovalRefused, "the removed holder approves nothing")
			leaf, err := auth.IssueCertificate(ctx, leafTemplate(11), root, leafKey, approve(lp, "alice", "bob"))
			require.NoError(t, err)
			verifyChain(t, root, leaf)
			assertIssueRecord(t, log.last(), leaf, "alice", "bob")

			assert.Equal(t, []threshold.CeremonyKind{
				threshold.CeremonyKeygen,
				threshold.CeremonyIssue,
				threshold.CeremonyReshare,
				threshold.CeremonyIssue,
			}, log.kinds())
		})
	}
}
