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

package keyrelease

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)} }

// TestChallengeIssueConsume proves a nonce is 32 random bytes, consumed
// once by the caller and key it was issued to, with its issue time.
func TestChallengeIssueConsume(t *testing.T) {
	clk := newClock()
	s := NewChallengeStore(time.Minute, clk.now)
	c, err := s.Issue("acme", "spiffe://acme/node-1", "k1")
	require.NoError(t, err)
	assert.Len(t, c.Nonce, NonceSize)
	assert.Equal(t, clk.now(), c.IssuedAt)
	assert.Equal(t, clk.now().Add(time.Minute), c.ExpiresAt)

	other, err := s.Issue("acme", "spiffe://acme/node-1", "k1")
	require.NoError(t, err)
	assert.False(t, bytes.Equal(c.Nonce, other.Nonce), "two challenges share a nonce")

	clk.add(10 * time.Second)
	issued, err := s.Consume("acme", "spiffe://acme/node-1", "k1", c.Nonce)
	require.NoError(t, err)
	assert.Equal(t, c.IssuedAt, issued)

	_, err = s.Consume("acme", "spiffe://acme/node-1", "k1", c.Nonce)
	assert.ErrorIs(t, err, ErrReleaseNonceInvalid, "a nonce is single use")
}

// TestChallengeConsumeRefusals proves an unknown, short, expired or
// differently bound nonce is refused, and that a refused nonce is gone.
func TestChallengeConsumeRefusals(t *testing.T) {
	cases := []struct {
		name                  string
		tenant, caller, keyID string
		wait                  time.Duration
	}{
		{name: "other tenant", tenant: "globex", caller: "c", keyID: "k"},
		{name: "other caller", tenant: "acme", caller: "d", keyID: "k"},
		{name: "other key", tenant: "acme", caller: "c", keyID: "k2"},
		{name: "expired", tenant: "acme", caller: "c", keyID: "k", wait: time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := newClock()
			s := NewChallengeStore(time.Minute, clk.now)
			c, err := s.Issue("acme", "c", "k")
			require.NoError(t, err)
			clk.add(tc.wait)
			_, err = s.Consume(tc.tenant, tc.caller, tc.keyID, c.Nonce)
			require.ErrorIs(t, err, ErrReleaseNonceInvalid)
			_, err = s.Consume("acme", "c", "k", c.Nonce)
			assert.ErrorIs(t, err, ErrReleaseNonceInvalid, "a refused nonce is consumed")
		})
	}

	s := NewChallengeStore(0, nil)
	_, err := s.Consume("acme", "c", "k", make([]byte, NonceSize))
	assert.ErrorIs(t, err, ErrReleaseNonceInvalid, "unknown nonce")
	_, err = s.Consume("acme", "c", "k", []byte{1})
	assert.ErrorIs(t, err, ErrReleaseNonceInvalid, "short nonce")
}

// TestChallengeIssueRefusals proves a challenge needs every binding and a
// working random source.
func TestChallengeIssueRefusals(t *testing.T) {
	s := NewChallengeStore(0, nil)
	for _, in := range [][3]string{{"", "c", "k"}, {"t", " ", "k"}, {"t", "c", ""}} {
		_, err := s.Issue(in[0], in[1], in[2])
		assert.ErrorIs(t, err, ErrChallengeUnbound, in)
	}
	boom := errors.New("no entropy")
	s.random = func([]byte) error { return boom }
	_, err := s.Issue("t", "c", "k")
	assert.ErrorIs(t, err, boom)
	assert.Zero(t, s.Len())
}

// TestChallengeExpiredSwept proves lapsed nonces do not accumulate.
func TestChallengeExpiredSwept(t *testing.T) {
	clk := newClock()
	s := NewChallengeStore(time.Minute, clk.now)
	for range 3 {
		_, err := s.Issue("t", "c", "k")
		require.NoError(t, err)
	}
	assert.Equal(t, 3, s.Len())
	clk.add(time.Minute)
	_, err := s.Issue("t", "c", "k")
	require.NoError(t, err)
	assert.Equal(t, 1, s.Len())
}

// TestChallengeConcurrentConsume proves exactly one of many concurrent
// presentations of a nonce succeeds.
func TestChallengeConcurrentConsume(t *testing.T) {
	s := NewChallengeStore(0, nil)
	c, err := s.Issue("t", "c", "k")
	require.NoError(t, err)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 16 {
		wg.Go(func() {
			if _, err := s.Consume("t", "c", "k", c.Nonce); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	assert.Equal(t, 1, ok)
}

// TestBindingDigest proves the digest is H(domain ‖ P ‖ nonce ‖ SPKI),
// padded to 64 bytes, and that any change of hash, offer, nonce or key
// changes it.
func TestBindingDigest(t *testing.T) {
	nonce := bytes.Repeat([]byte{7}, NonceSize)
	spki := []byte("spki-der")
	p := Params{BindingHash: DefaultBindingHash, Suites: []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}}

	got, err := BindingDigest(p, nonce, spki)
	require.NoError(t, err)

	var enc []byte
	enc = binary.BigEndian.AppendUint16(enc, uint16(len("SHA-512")))
	enc = append(enc, "SHA-512"...)
	enc = binary.BigEndian.AppendUint16(enc, 1)
	enc = binary.BigEndian.AppendUint16(enc, uint16(len(SuiteDHKEMP256HKDFSHA256AES256GCM)))
	enc = append(enc, SuiteDHKEMP256HKDFSHA256AES256GCM...)
	want := sha512.Sum512(bytes.Join([][]byte{[]byte("xkms-key-release-v1"), enc, nonce, spki}, nil))
	assert.Equal(t, want[:], got)

	vtpm, err := VTPMBindingDigest(p, nonce, spki)
	require.NoError(t, err)
	wantV := sha512.Sum512(bytes.Join([][]byte{[]byte("xkms-vtpm-binding-v1"), enc, nonce, spki}, nil))
	assert.Equal(t, wantV[:], vtpm)

	short, err := BindingDigest(Params{BindingHash: "SHA-384", Suites: p.Suites}, nonce, spki)
	require.NoError(t, err)
	assert.Len(t, short, ReportDataSize)
	assert.Equal(t, make([]byte, 16), short[48:], "a 48-byte digest is right-padded with zeros")

	variants := map[string][]byte{}
	add := func(name string, p Params, n, k []byte) {
		d, err := BindingDigest(p, n, k)
		require.NoError(t, err, name)
		variants[name] = d
	}
	n2 := bytes.Repeat([]byte{8}, NonceSize)
	add("nonce", p, n2, spki)
	add("key", p, nonce, []byte("other"))
	add("offer", Params{BindingHash: "SHA-512", Suites: []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM, "DHKEM-X25519/HKDF-SHA-256/AES-256-GCM"}}, nonce, spki)
	add("no offer", Params{BindingHash: "SHA-512"}, nonce, spki)
	for name, d := range variants {
		assert.NotEqual(t, got, d, name)
	}
}

// TestBindingDigestRefusals proves an unknown hash, a blank suite, a wrong
// nonce size or no key is refused.
func TestBindingDigestRefusals(t *testing.T) {
	nonce := make([]byte, NonceSize)
	_, err := BindingDigest(Params{BindingHash: "MD5"}, nonce, []byte("k"))
	assert.ErrorIs(t, err, ErrNoAllowedAlgorithm)
	_, err = BindingDigest(Params{}, nonce, []byte("k"))
	assert.ErrorIs(t, err, ErrNoAllowedAlgorithm)
	_, err = BindingDigest(Params{BindingHash: "SHA-512", Suites: []Suite{""}}, nonce, []byte("k"))
	assert.ErrorIs(t, err, ErrNoAllowedAlgorithm)
	_, err = BindingDigest(Params{BindingHash: "SHA-512"}, nonce[:16], []byte("k"))
	assert.ErrorIs(t, err, ErrReleaseNonceInvalid)
	_, err = BindingDigest(Params{BindingHash: "SHA-512"}, nonce, nil)
	assert.Error(t, err)
}
