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
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	gofrost "github.com/jeremyhahn/go-frost/pkg/frost"
	"github.com/jeremyhahn/go-frost/pkg/frost/group"
	"github.com/jeremyhahn/go-frost/pkg/frost/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

type recordingLog struct {
	mu   sync.Mutex
	recs []Record
	fail func(Record) error
}

func (l *recordingLog) Append(_ context.Context, rec Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail != nil {
		if err := l.fail(rec); err != nil {
			return err
		}
	}
	l.recs = append(l.recs, rec)
	return nil
}

func (l *recordingLog) kinds() []CeremonyKind {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]CeremonyKind, len(l.recs))
	for i, r := range l.recs {
		out[i] = r.Kind
	}
	return out
}

func (l *recordingLog) last() Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.recs[len(l.recs)-1]
}

var errLogDown = errors.New("log down")

func pick(shares map[string]*Share, holders ...string) []*Share {
	out := make([]*Share, len(holders))
	for i, h := range holders {
		out[i] = shares[h]
	}
	return out
}

func newCA(t *testing.T, alg types.FrostAlgorithm, threshold uint32, holders ...string) (*Authority, map[string]*Share, *recordingLog) {
	t.Helper()
	log := &recordingLog{}
	a, shares, err := NewAuthority(context.Background(), alg, CustodyRule{Threshold: threshold, Holders: holders}, log)
	require.NoError(t, err)
	require.Len(t, shares, len(holders))
	return a, shares, log
}

func rootTemplate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(4242),
		Subject:               pkix.Name{CommonName: "threshold root"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
}

func TestCustodyRuleValidate(t *testing.T) {
	tests := []struct {
		name string
		rule CustodyRule
		ok   bool
	}{
		{"2 of 3", CustodyRule{2, []string{"a", "b", "c"}}, true},
		{"3 of 3", CustodyRule{3, []string{"a", "b", "c"}}, true},
		{"no holders", CustodyRule{2, nil}, false},
		{"one holder", CustodyRule{1, []string{"a"}}, false},
		{"threshold 1", CustodyRule{1, []string{"a", "b"}}, false},
		{"threshold above holders", CustodyRule{4, []string{"a", "b", "c"}}, false},
		{"repeated holder", CustodyRule{2, []string{"a", "a", "c"}}, false},
		{"empty holder", CustodyRule{2, []string{"a", "", "c"}}, false},
		{"unprintable holder", CustodyRule{2, []string{"a", "b\n", "c"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.rule.Validate()
			if tt.ok {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, ErrInvalidCustodyRule)
			}
		})
	}
}

func TestNewAuthorityRefusals(t *testing.T) {
	ctx := context.Background()
	rule := CustodyRule{Threshold: 2, Holders: []string{"a", "b", "c"}}

	_, _, err := NewAuthority(ctx, types.FrostAlgorithmEd25519, rule, nil)
	assert.ErrorIs(t, err, ErrCeremonyLog)

	_, _, err = NewAuthority(ctx, types.FrostAlgorithm("FROST-unknown"), rule, &recordingLog{})
	assert.ErrorIs(t, err, ErrUnsupportedSuite)

	_, _, err = NewAuthority(ctx, types.FrostAlgorithmEd25519, CustodyRule{Threshold: 4, Holders: rule.Holders}, &recordingLog{})
	assert.ErrorIs(t, err, ErrInvalidCustodyRule)

	log := &recordingLog{fail: func(Record) error { return errLogDown }}
	a, shares, err := NewAuthority(ctx, types.FrostAlgorithmEd25519, rule, log)
	assert.ErrorIs(t, err, ErrCeremonyLog)
	assert.ErrorIs(t, err, errLogDown)
	assert.Nil(t, a)
	assert.Nil(t, shares)
}

func TestKeygenIsLogged(t *testing.T) {
	a, _, log := newCA(t, types.FrostAlgorithmEd25519, 2, "alice", "bob", "carol")
	require.Equal(t, []CeremonyKind{CeremonyKeygen}, log.kinds())
	rec := log.last()
	assert.Equal(t, a.KeyID(), rec.KeyID)
	assert.Equal(t, types.FrostAlgorithmEd25519, rec.Suite)
	assert.Equal(t, uint32(2), rec.Threshold)
	assert.Equal(t, []string{"alice", "bob", "carol"}, rec.Holders)
	assert.Equal(t, uint64(1), rec.Epoch)
}

// A certificate issues with a quorum and not with one fewer.
func TestIssueCertificateQuorum(t *testing.T) {
	ctx := context.Background()
	a, shares, log := newCA(t, types.FrostAlgorithmEd25519, 3, "alice", "bob", "carol", "dave", "erin")
	pub, err := a.PublicKey()
	require.NoError(t, err)

	cert, err := a.IssueCertificate(ctx, rootTemplate(), nil, pub, pick(shares, "alice", "carol", "erin"))
	require.NoError(t, err)
	require.NoError(t, cert.CheckSignatureFrom(cert))
	assert.True(t, ed25519.PublicKey(a.GroupKey()).Equal(cert.PublicKey))

	rec := log.last()
	assert.Equal(t, CeremonyIssue, rec.Kind)
	assert.Equal(t, []string{"alice", "carol", "erin"}, rec.Participants)
	assert.Equal(t, "4242", rec.Serial)
	digest := sha256.Sum256(cert.Raw)
	assert.Equal(t, digest[:], rec.Digest)

	// A leaf issued by the threshold root chains to it.
	leafKey, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	leaf, err := a.IssueCertificate(ctx, leafTmpl, cert, leafKey, pick(shares, "bob", "dave", "erin"))
	require.NoError(t, err)
	require.NoError(t, leaf.CheckSignatureFrom(cert))

	before := len(log.kinds())
	got, err := a.IssueCertificate(ctx, rootTemplate(), nil, pub, pick(shares, "alice", "carol"))
	assert.ErrorIs(t, err, ErrQuorum)
	assert.Nil(t, got)
	assert.Len(t, log.kinds(), before, "a refused ceremony appends nothing")
}

// Quorum signing works in every go-frost suite, and one fewer is refused.
func TestSignEverySuite(t *testing.T) {
	for _, alg := range Suites {
		t.Run(string(alg), func(t *testing.T) {
			ctx := context.Background()
			a, shares, log := newCA(t, alg, 2, "alice", "bob", "carol")
			msg := []byte("tbs certificate")

			sig, err := a.Sign(ctx, msg, pick(shares, "carol", "alice"))
			require.NoError(t, err)
			require.NoError(t, a.Verify(msg, sig))
			assert.Error(t, a.Verify([]byte("other"), sig))
			if alg == types.FrostAlgorithmEd25519 {
				assert.True(t, ed25519.Verify(ed25519.PublicKey(a.GroupKey()), msg, sig))
			}
			rec := log.last()
			assert.Equal(t, CeremonySign, rec.Kind)
			assert.Equal(t, []string{"alice", "carol"}, rec.Participants)

			sig, err = a.Sign(ctx, msg, pick(shares, "bob"))
			assert.ErrorIs(t, err, ErrQuorum)
			assert.Nil(t, sig)

			if alg != types.FrostAlgorithmEd25519 {
				_, err := a.IssueCertificate(ctx, rootTemplate(), nil, nil, pick(shares, "alice", "bob"))
				assert.ErrorIs(t, err, ErrNoX509Algorithm)
				_, err = a.PublicKey()
				assert.ErrorIs(t, err, ErrNoX509Algorithm)
			}
		})
	}
}

func TestSignRefusesForeignAndDuplicateShares(t *testing.T) {
	ctx := context.Background()
	a, shares, _ := newCA(t, types.FrostAlgorithmEd25519, 2, "alice", "bob", "carol")
	_, other, _ := newCA(t, types.FrostAlgorithmEd25519, 2, "alice", "bob", "carol")
	msg := []byte("m")

	_, err := a.Sign(ctx, msg, pick(shares, "alice", "alice"))
	assert.ErrorIs(t, err, ErrShareRefused)

	_, err = a.Sign(ctx, msg, []*Share{shares["alice"], other["bob"]})
	assert.ErrorIs(t, err, ErrShareRefused)

	_, err = a.Sign(ctx, msg, []*Share{shares["alice"], nil})
	assert.ErrorIs(t, err, ErrShareRefused)

	_, err = a.Sign(ctx, msg, nil)
	assert.ErrorIs(t, err, ErrQuorum)
}

func cloneKeyPackage(t *testing.T, a *Authority, kp *gofrost.KeyPackage) *gofrost.KeyPackage {
	t.Helper()
	grp := a.suite.Group()
	sec, err := grp.DeserializeScalar(grp.SerializeScalar(kp.SecretShare))
	require.NoError(t, err)
	c := *kp
	c.SecretShare = sec
	return &c
}

// After resharing, a removed holder's share signs nothing.
func TestReshareRemovedHolderSignsNothing(t *testing.T) {
	for _, alg := range Suites {
		t.Run(string(alg), func(t *testing.T) {
			ctx := context.Background()
			a, shares, log := newCA(t, alg, 2, "alice", "bob", "carol")
			groupKey := a.GroupKey()
			carolOld := shares["carol"]
			aliceOldKP := cloneKeyPackage(t, a, shares["alice"].kp)

			next, err := a.Reshare(ctx, CustodyRule{Threshold: 2, Holders: []string{"alice", "bob"}}, pick(shares, "alice", "bob"))
			require.NoError(t, err)
			require.Len(t, next, 2)
			assert.Equal(t, groupKey, a.GroupKey(), "resharing keeps the key")
			assert.Equal(t, uint64(2), a.Epoch())

			rec := log.last()
			assert.Equal(t, CeremonyReshare, rec.Kind)
			assert.Equal(t, []string{"carol"}, rec.Removed)
			assert.Equal(t, []string{"alice", "bob"}, rec.Holders)
			assert.Equal(t, uint64(2), rec.Epoch)

			msg := []byte("after reshare")
			sig, err := a.Sign(ctx, msg, pick(next, "alice", "bob"))
			require.NoError(t, err)
			require.NoError(t, a.Verify(msg, sig))

			_, err = a.Sign(ctx, msg, []*Share{next["alice"], carolOld})
			assert.ErrorIs(t, err, ErrShareRefused)
			_, err = a.Sign(ctx, msg, pick(shares, "alice", "bob"))
			assert.ErrorIs(t, err, ErrShareRefused, "the replaced shares are wiped")

			// Below the membership check: the removed share and a kept share
			// do not combine into a signature over the group key, and neither
			// does the removed share with a kept holder's pre-reshare share
			// against the new verification shares.
			a.mu.Lock()
			_, errNew := a.frostSignLocked(msg, []*gofrost.KeyPackage{next["alice"].kp, carolOld.kp})
			_, errOld := a.frostSignLocked(msg, []*gofrost.KeyPackage{aliceOldKP, carolOld.kp})
			a.mu.Unlock()
			assert.Error(t, errNew)
			assert.Error(t, errOld)
		})
	}
}

func TestRefreshReplacesShares(t *testing.T) {
	ctx := context.Background()
	a, shares, log := newCA(t, types.FrostAlgorithmEd25519, 2, "alice", "bob", "carol")
	groupKey := a.GroupKey()
	bobOldKP := cloneKeyPackage(t, a, shares["bob"].kp)

	_, err := a.Refresh(ctx, pick(shares, "alice", "bob"))
	assert.ErrorIs(t, err, ErrQuorum, "refresh needs every holder")
	assert.Equal(t, uint64(1), a.Epoch())

	next, err := a.Refresh(ctx, pick(shares, "alice", "bob", "carol"))
	require.NoError(t, err)
	assert.Equal(t, groupKey, a.GroupKey())
	assert.Equal(t, CeremonyRefresh, log.last().Kind)
	assert.Equal(t, []string{"alice", "bob", "carol"}, log.last().Participants)
	for _, h := range []string{"alice", "bob", "carol"} {
		assert.Equal(t, uint64(2), next[h].Epoch())
		assert.Equal(t, h, next[h].Holder())
		assert.Nil(t, shares[h].kp, "old share of %s wiped", h)
	}

	msg := []byte("after refresh")
	sig, err := a.Sign(ctx, msg, pick(next, "bob", "carol"))
	require.NoError(t, err)
	require.NoError(t, a.Verify(msg, sig))

	a.mu.Lock()
	_, err = a.frostSignLocked(msg, []*gofrost.KeyPackage{bobOldKP, next["carol"].kp})
	a.mu.Unlock()
	assert.Error(t, err, "a pre-refresh share does not combine with refreshed shares")
}

func TestReshareRefusals(t *testing.T) {
	ctx := context.Background()
	a, shares, log := newCA(t, types.FrostAlgorithmEd25519, 2, "alice", "bob", "carol")
	all := pick(shares, "alice", "bob", "carol")

	_, err := a.Reshare(ctx, CustodyRule{Threshold: 2, Holders: []string{"alice", "bob", "zed"}}, pick(shares, "alice"))
	assert.ErrorIs(t, err, ErrQuorum, "a reshare needs a quorum of current holders")

	_, err = a.Reshare(ctx, CustodyRule{Threshold: 3, Holders: []string{"alice", "bob"}}, all)
	assert.ErrorIs(t, err, ErrInvalidCustodyRule)

	other, otherShares, _ := newCA(t, types.FrostAlgorithmEd25519, 2, "alice", "bob", "carol")
	_, err = a.Reshare(ctx, CustodyRule{Threshold: 2, Holders: []string{"alice", "bob"}}, pick(otherShares, "alice", "bob"))
	assert.ErrorIs(t, err, ErrShareRefused)
	assert.Equal(t, uint64(1), other.Epoch())

	assert.Equal(t, []CeremonyKind{CeremonyKeygen}, log.kinds())
	assert.Equal(t, uint64(1), a.Epoch())

	// Raising the threshold is allowed.
	next, err := a.Reshare(ctx, CustodyRule{Threshold: 3, Holders: []string{"alice", "bob", "carol"}}, all)
	require.NoError(t, err)
	_, err = a.Sign(ctx, []byte("m"), pick(next, "alice", "bob"))
	assert.ErrorIs(t, err, ErrQuorum)
	sig, err := a.Sign(ctx, []byte("m"), pick(next, "alice", "bob", "carol"))
	require.NoError(t, err)
	require.NoError(t, a.Verify([]byte("m"), sig))

	// A dealing that does not interpolate the group key is refused.
	a.mu.Lock()
	defer a.mu.Unlock()
	grp := a.suite.Group()
	xs := make(map[gofrost.Identifier]group.Scalar, len(a.verifying))
	for id := range a.verifying {
		x, err := helpers.IdentifierToScalar(grp, id)
		require.NoError(t, err)
		xs[id] = x
	}
	poly := helpers.NewPolynomialHelper(grp)
	require.NoError(t, checkGroupKey(grp, poly, xs, a.verifying, 3, a.groupKey))
	require.Error(t, checkGroupKey(grp, poly, xs, a.verifying, 3, grp.Generator()))
}

// Resharing admits new holders and lowers the threshold under the same
// group key, from a quorum that need not include every kept holder.
func TestReshareAddsHoldersAndLowersThreshold(t *testing.T) {
	for _, alg := range Suites {
		t.Run(string(alg), func(t *testing.T) {
			ctx := context.Background()
			a, shares, log := newCA(t, alg, 3, "alice", "bob", "carol", "dave")
			groupKey := a.GroupKey()
			daveOld := shares["dave"]

			rule := CustodyRule{Threshold: 2, Holders: []string{"alice", "bob", "erin", "frank"}}
			next, err := a.Reshare(ctx, rule, pick(shares, "carol", "alice", "bob"))
			require.NoError(t, err)
			require.Len(t, next, 4)
			assert.Equal(t, groupKey, a.GroupKey(), "resharing keeps the key")
			assert.Equal(t, rule, a.Rule())
			rec := log.last()
			assert.Equal(t, CeremonyReshare, rec.Kind)
			assert.Equal(t, []string{"alice", "bob", "carol"}, rec.Participants)
			assert.Equal(t, []string{"carol", "dave"}, rec.Removed)
			assert.Equal(t, uint32(2), rec.Threshold)
			assert.Equal(t, uint64(2), rec.Epoch)

			msg := []byte("new holders sign")
			sig, err := a.Sign(ctx, msg, pick(next, "erin", "frank"))
			require.NoError(t, err)
			require.NoError(t, a.Verify(msg, sig))
			sig, err = a.Sign(ctx, msg, pick(next, "bob", "erin"))
			require.NoError(t, err)
			require.NoError(t, a.Verify(msg, sig))
			_, err = a.Sign(ctx, msg, pick(next, "frank"))
			assert.ErrorIs(t, err, ErrQuorum)

			// dave was not present and kept his share; it signs nothing.
			_, err = a.Sign(ctx, msg, []*Share{next["erin"], daveOld})
			assert.ErrorIs(t, err, ErrShareRefused)
			a.mu.Lock()
			_, errCrypto := a.frostSignLocked(msg, []*gofrost.KeyPackage{next["erin"].kp, daveOld.kp})
			a.mu.Unlock()
			assert.Error(t, errCrypto)

			// A holder added back gets a fresh identifier. Three of the four
			// epoch-2 shares are retired, so the one left cannot sign.
			again, err := a.Reshare(ctx, CustodyRule{Threshold: 2, Holders: []string{"erin", "frank", "carol"}}, pick(next, "erin", "frank", "alice"))
			require.NoError(t, err)
			assert.Equal(t, gofrost.Identifier(7), again["carol"].kp.Identifier)
			sig, err = a.Sign(ctx, msg, pick(again, "carol", "erin"))
			require.NoError(t, err)
			require.NoError(t, a.Verify(msg, sig))
		})
	}
}

// TestReshareRefusesToLeaveAnOldQuorum pins that a resharing ceremony
// retires enough previous-epoch shares to break the old quorum: resharing
// keeps the group key, so threshold unretired old shares (a removed
// holder's among them) would still sign under the CA key. Such a reshare
// is refused before anything changes; presenting enough shares succeeds
// and wipes them, and the shares left cannot reach the old threshold.
func TestReshareRefusesToLeaveAnOldQuorum(t *testing.T) {
	for _, alg := range Suites {
		t.Run(string(alg), func(t *testing.T) {
			ctx := context.Background()
			a, shares, log := newCA(t, alg, 2, "alice", "bob", "carol", "dave", "eve")
			msg := []byte("old quorum")

			// alice and bob remove eve; carol, dave and eve keep epoch-1
			// shares, any two of which still make the CA key sign.
			rule := CustodyRule{Threshold: 2, Holders: []string{"alice", "bob", "carol", "dave"}}
			_, err := a.Reshare(ctx, rule, pick(shares, "alice", "bob"))
			require.ErrorIs(t, err, ErrOldQuorumRetained)
			a.mu.Lock()
			sig, errCrypto := a.frostSignLocked(msg, []*gofrost.KeyPackage{shares["dave"].kp, shares["eve"].kp})
			a.mu.Unlock()
			require.NoError(t, errCrypto)
			require.NoError(t, a.Verify(msg, sig), "unretired old shares sign under the group key")
			assert.Equal(t, uint64(1), a.Epoch())
			assert.Equal(t, []CeremonyKind{CeremonyKeygen}, log.kinds())
			require.NotNil(t, shares["alice"].kp, "a refused reshare wipes nothing")

			// Four presented shares leave only eve's: below the threshold.
			next, err := a.Reshare(ctx, rule, pick(shares, "alice", "bob", "carol", "dave"))
			require.NoError(t, err)
			assert.Equal(t, []string{"eve"}, log.last().Removed)
			for _, h := range []string{"alice", "bob", "carol", "dave"} {
				assert.Nil(t, shares[h].kp, "presented share of %s is wiped", h)
			}
			sig, err = a.Sign(ctx, msg, pick(next, "carol", "dave"))
			require.NoError(t, err)
			require.NoError(t, a.Verify(msg, sig))
			_, err = a.Sign(ctx, msg, []*Share{next["alice"], shares["eve"]})
			assert.ErrorIs(t, err, ErrShareRefused)
		})
	}
}

// A ceremony whose record cannot be logged yields nothing and changes nothing.
func TestCeremonyLogFailureDiscardsOutput(t *testing.T) {
	ctx := context.Background()
	a, shares, log := newCA(t, types.FrostAlgorithmEd25519, 2, "alice", "bob", "carol")
	log.fail = func(Record) error { return errLogDown }
	pub, err := a.PublicKey()
	require.NoError(t, err)

	cert, err := a.IssueCertificate(ctx, rootTemplate(), nil, pub, pick(shares, "alice", "bob"))
	assert.ErrorIs(t, err, ErrCeremonyLog)
	assert.ErrorIs(t, err, errLogDown)
	assert.Nil(t, cert)

	sig, err := a.Sign(ctx, []byte("m"), pick(shares, "alice", "bob"))
	assert.ErrorIs(t, err, ErrCeremonyLog)
	assert.Nil(t, sig)

	next, err := a.Reshare(ctx, CustodyRule{Threshold: 2, Holders: []string{"alice", "bob"}}, pick(shares, "alice", "bob"))
	assert.ErrorIs(t, err, ErrCeremonyLog)
	assert.Nil(t, next)
	assert.Equal(t, uint64(1), a.Epoch())
	assert.Equal(t, []string{"alice", "bob", "carol"}, a.Rule().Holders)

	log.fail = nil
	sig, err = a.Sign(ctx, []byte("m"), pick(shares, "alice", "carol"))
	require.NoError(t, err, "the failed reshare left every share valid")
	require.NoError(t, a.Verify([]byte("m"), sig))
	assert.Equal(t, []CeremonyKind{CeremonyKeygen, CeremonySign}, log.kinds())
}

func TestIssueCertificateRefusals(t *testing.T) {
	ctx := context.Background()
	a, shares, _ := newCA(t, types.FrostAlgorithmEd25519, 2, "alice", "bob", "carol")

	_, err := a.IssueCertificate(ctx, nil, nil, nil, pick(shares, "alice", "bob"))
	assert.Error(t, err)

	// A parent whose key is not the group key is refused by x509.
	otherPub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	parent := rootTemplate()
	parent.PublicKey = otherPub
	_, err = a.IssueCertificate(ctx, rootTemplate(), parent, otherPub, pick(shares, "alice", "bob"))
	assert.Error(t, err)
}

func TestConcurrentCeremonies(t *testing.T) {
	ctx := context.Background()
	a, shares, log := newCA(t, types.FrostAlgorithmEd25519, 2, "alice", "bob", "carol")
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = a.Sign(ctx, []byte{byte(i)}, pick(shares, "alice", "bob"))
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		assert.NoError(t, err)
	}
	assert.Len(t, log.kinds(), 9)
}
