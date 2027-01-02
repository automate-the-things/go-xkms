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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// signerSwapBackend opens another key's signer for the backend key cn from the
// call numbered from on, and counts the calls for cn.
type signerSwapBackend struct {
	Backend
	cn    string
	other *types.KeyAttributes
	from  int
	calls int
}

func (b *signerSwapBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if attrs == nil || attrs.CN != b.cn {
		return b.Backend.Signer(ctx, attrs)
	}
	b.calls++
	if b.calls >= b.from {
		return b.Backend.Signer(ctx, b.other)
	}
	return b.Backend.Signer(ctx, attrs)
}

// versionAttrs returns the attributes of version n of keyID.
func versionAttrs(t *testing.T, svc *XKMSService, keyID string, n uint32) *types.KeyAttributes {
	t.Helper()
	k, err := svc.resolveKeyIn(ctxFor(""), "software", keyID)
	require.NoError(t, err)
	v, err := k.attrsOf(n)
	require.NoError(t, err)
	return v.attrs
}

// TestEnforce_HelperVerifyJudgesEachVersion: a version the policy refuses is
// not tried, one it permits still verifies, and a use left with no version is
// refused with no signature check. No refusal is recorded as a success: the one
// of a pinned version is a denial of that version, the one of every version a
// single denial that names them all.
func TestEnforce_HelperVerifyJudgesEachVersion(t *testing.T) {
	e := newPolicyEnforcer(t)
	ctx := context.Background()
	data := []byte("d")
	genKey(t, e.svc, "", "multi", "ecdsa", 0)
	genKey(t, e.svc, "", "rsa", "rsa", 2048)
	sig, err := Sign(ctx, "software:::multi", data, nil)
	require.NoError(t, err)
	require.Equal(t, uint32(2), rotate(t, e.svc, "", "multi"))
	// Version 2, tried first, holds an RSA key while it is listed as ECDSA.
	e.svc.backends["software"] = versionSwapBackend{
		Backend: e.svc.backends["software"],
		cn:      versionAttrs(t, e.svc, "multi", 2).CN,
		other:   versionAttrs(t, e.svc, "rsa", 1),
	}
	rec := &audittest.Recorder{}
	e.svc.SetKeyUseAuditLogger(rec)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})

	require.NoError(t, Verify(ctx, "software:::multi", data, sig, nil), "version 1 is permitted")
	require.Error(t, Verify(ctx, "software:::multi", []byte("other"), sig, nil))

	pinned := &audittest.Recorder{}
	e.svc.SetKeyUseAuditLogger(pinned)
	err = Verify(ctx, "software:::multi--v2", data, sig, nil)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "a pinned version is judged as itself")
	requirePolicyDenials(t, pinned, "multi", "2", 1)

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigEd25519)})
	every := &audittest.Recorder{}
	e.svc.SetKeyUseAuditLogger(every)
	err = Verify(ctx, "software:::multi", data, sig, nil)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "every version is refused")
	requirePolicyDenials(t, every, "multi", "2,1", 1)
}

// TestKeyUseAudit_HelperVerifyRecordsItsDecision: a package-level Verify that
// tries every version of a key leaves one event. With every version refused by
// the policy it is a denial that charges no use, with one permitted it is the
// use of that version, and with the policies unreadable there is no decision to
// record.
func TestKeyUseAudit_HelperVerifyRecordsItsDecision(t *testing.T) {
	fault := errors.New("injected fault")
	ecdsa := string(types.SigECDSAWithSHA256)
	for name, tc := range map[string]struct {
		// swapped makes version 2 hold an RSA key, which only a policy that
		// lists ECDSA refuses on its own.
		swapped bool
		allowed []string
		retired []transport.CryptoPolicyRetirement
		fault   bool
		want    error
	}{
		"every version refused":        {allowed: []string{string(types.SigEd25519)}, want: cryptoagility.ErrNoAllowedAlgorithm},
		"every version past its grace": {retired: []transport.CryptoPolicyRetirement{peRetire(ecdsa, time.Now().Add(-time.Hour))}, want: cryptoagility.ErrAlgorithmRetired},
		"one refused, one permitted":   {swapped: true, allowed: []string{ecdsa}},
		"the policies cannot be read":  {allowed: []string{ecdsa}, fault: true, want: fault},
	} {
		t.Run(name, func(t *testing.T) {
			e := newAdmissionPolicyEnforcer(t)
			ctx := context.Background()
			genKey(t, e.svc, "", "multi", "ecdsa", 0)
			genKey(t, e.svc, "", "rsa", "rsa", 2048)
			sig, err := Sign(ctx, "software:::multi", []byte("d"), nil)
			require.NoError(t, err)
			require.Equal(t, uint32(2), rotate(t, e.svc, "", "multi"))
			if tc.swapped {
				e.svc.backends["software"] = versionSwapBackend{
					Backend: e.svc.backends["software"],
					cn:      versionAttrs(t, e.svc, "multi", 2).CN,
					other:   versionAttrs(t, e.svc, "rsa", 1),
				}
			}
			e.operator(t, cryptoagility.UseKeyServiceSignature, tc.allowed, tc.retired...)
			if tc.fault {
				e.svc.cryptoPolicyFault.Store(&fault)
			}
			rec := &audittest.Recorder{}
			e.svc.SetKeyUseAuditLogger(rec)
			usage := keyUsageOf(t, e.svc, "multi")

			err = Verify(ctx, "software:::multi", []byte("d"), sig, nil)

			if tc.want == nil {
				require.NoError(t, err)
				events := keyUseEvents(rec, "multi")
				require.Len(t, events, 1)
				assert.Equal(t, audit.OutcomeAllow, events[0].Outcome)
				assert.Equal(t, "1", events[0].Details["version"])
				return
			}
			require.ErrorIs(t, err, tc.want)
			assert.Equal(t, usage, keyUsageOf(t, e.svc, "multi"), "a use that did not take place charges nothing")
			if tc.fault {
				assert.Empty(t, keyUseEvents(rec, "multi"), "no decision was made")
				return
			}
			requirePolicyDenials(t, rec, "multi", "2,1", 1)
		})
	}
}

// TestEnforce_HelperVerifyGrace: a retired algorithm verifies until its grace
// time ends, on every version.
func TestEnforce_HelperVerifyGrace(t *testing.T) {
	e := newPolicyEnforcer(t)
	ctx := context.Background()
	genKey(t, e.svc, "", "multi", "ecdsa", 0)
	sig, err := Sign(ctx, "software:::multi", []byte("d"), nil)
	require.NoError(t, err)
	rotate(t, e.svc, "", "multi")
	name := string(types.SigECDSAWithSHA256)

	e.operator(t, cryptoagility.UseKeyServiceSignature, nil, peRetire(name, time.Now().Add(time.Hour)))
	require.NoError(t, Verify(ctx, "software:::multi", []byte("d"), sig, nil))
	e.operator(t, cryptoagility.UseKeyServiceSignature, nil, peRetire(name, time.Now().Add(-time.Hour)))
	require.ErrorIs(t, Verify(ctx, "software:::multi", []byte("d"), sig, nil), cryptoagility.ErrAlgorithmRetired)
}

// TestEnforce_HelperSignJudgesTheVersionUsed: a key ID pinned to a version is
// judged as that version, an unpinned one as the current version, and the
// signer that was judged is the one that signs.
func TestEnforce_HelperSignJudgesTheVersionUsed(t *testing.T) {
	e := newPolicyEnforcer(t)
	ctx := context.Background()
	data := []byte("d")
	genKey(t, e.svc, "", "multi", "ecdsa", 0)
	genKey(t, e.svc, "", "rsa", "rsa", 2048)
	rotate(t, e.svc, "", "multi")
	require.Equal(t, uint32(3), rotate(t, e.svc, "", "multi"))
	software := e.svc.backends["software"]
	rsaKey := versionAttrs(t, e.svc, "rsa", 1)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})

	for version, refused := range map[uint32]string{2: "software:::multi--v2", 3: "software:::multi"} {
		e.svc.backends["software"] = &signerSwapBackend{
			Backend: software, cn: versionAttrs(t, e.svc, "multi", version).CN, other: rsaKey, from: 1,
		}
		for _, kid := range []string{"software:::multi--v2", "software:::multi"} {
			sig, err := Sign(ctx, kid, data, nil)
			if kid == refused {
				require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, kid)
				assert.Nil(t, sig)
				continue
			}
			require.NoError(t, err, kid)
		}
		e.svc.backends["software"] = software
	}

	swap := &signerSwapBackend{Backend: software, cn: versionAttrs(t, e.svc, "multi", 3).CN, other: rsaKey, from: 2}
	e.svc.backends["software"] = swap
	sig, err := Sign(ctx, "software:::multi", data, nil)
	require.NoError(t, err)
	assert.Equal(t, 1, swap.calls, "the judged signer is not opened again")
	e.svc.backends["software"] = software
	require.NoError(t, Verify(ctx, "software:::multi", data, sig, nil))
}

// TestJudgedHelperSigner_RefusesAnotherVersion: a use that selects another
// version than the one the policy judged is refused, and only a governed one.
func TestJudgedHelperSigner_RefusesAnotherVersion(t *testing.T) {
	e := newPolicyEnforcer(t)
	ctx := context.Background()
	genKey(t, e.svc, "", "multi", "ecdsa", 0)
	rotate(t, e.svc, "", "multi")
	b := e.svc.backends["software"]
	v1, v2 := versionAttrs(t, e.svc, "multi", 1), versionAttrs(t, e.svc, "multi", 2)

	ungoverned, err := judgeHelperSigner(ctx, b, v1, &SignOptions{})
	require.NoError(t, err)
	_, err = ungoverned.open(ctx, b, v2)
	require.NoError(t, err)

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})
	judged, err := judgeHelperSigner(ctx, b, v1, &SignOptions{})
	require.NoError(t, err)
	_, err = judged.open(ctx, b, v1)
	require.NoError(t, err)
	_, err = judged.open(ctx, b, v2)
	require.ErrorIs(t, err, keyversion.ErrVersionConflict)
}

// TestEnforce_HandlesNameTheirScheme: a signer handle is judged by the scheme
// its options name. Options that name no hash name no RSA or ECDSA scheme,
// even over a digest of SHA-256's length. A refused use charges nothing.
func TestEnforce_HandlesNameTheirScheme(t *testing.T) {
	e := newAdmissionPolicyEnforcer(t)
	ctx := context.Background()
	genKey(t, e.svc, "", "ec", "ecdsa", 0)
	genKey(t, e.svc, "", "rsa", "rsa", 2048)
	genKey(t, e.svc, "", "ed", "ed25519", 0)
	every := map[string]cryptoagility.Name{
		"ec":  cryptoagility.Name(types.SigECDSAWithSHA256),
		"rsa": cryptoagility.Name(rsaSignatureNames[crypto.SHA256]),
		"pss": cryptoagility.Name(rsaPSSSignatureNames[crypto.SHA256]),
		"ed":  cryptoagility.Name(types.SigEd25519),
	}
	pss := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	for _, tc := range []struct {
		name, key string
		opts      crypto.SignerOpts
		// scheme is the entry of every that names the signature, "" for none.
		scheme string
	}{
		{"ECDSA SHA-256", "ec", crypto.SHA256, "ec"},
		{"ECDSA raw", "ec", crypto.Hash(0), ""},
		{"ECDSA no options", "ec", nil, ""},
		{"RSA SHA-256", "rsa", crypto.SHA256, "rsa"},
		{"RSA raw", "rsa", crypto.Hash(0), ""},
		{"RSA-PSS SHA-256", "rsa", pss, "pss"},
		{"RSA-PSS no hash", "rsa", &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}, ""},
		{"Ed25519", "ed", crypto.Hash(0), "ed"},
		{"Ed25519ctx", "ed", &ed25519.Options{Context: "c"}, ""},
		{"Ed25519ph", "ed", &ed25519.Options{Hash: crypto.SHA512}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := Signer(ctx, versionAttrs(t, e.svc, tc.key, 1))
			require.NoError(t, err)
			digest := make([]byte, crypto.SHA256.Size())
			var all, others []string
			for scheme, name := range every {
				all = append(all, string(name))
				if scheme != tc.scheme {
					others = append(others, string(name))
				}
			}
			if tc.scheme != "" {
				e.operator(t, cryptoagility.UseKeyServiceSignature, all)
				_, err = signer.Sign(rand.Reader, digest, tc.opts)
				require.NoError(t, err)
			}
			e.operator(t, cryptoagility.UseKeyServiceSignature, others)
			rec := &audittest.Recorder{}
			e.svc.SetKeyUseAuditLogger(rec)
			usage := keyUsageOf(t, e.svc, tc.key)
			sig, err := signer.Sign(rand.Reader, digest, tc.opts)
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
			assert.Nil(t, sig)
			requirePolicyDenials(t, rec, tc.key, "1", 1)
			assert.Equal(t, usage, keyUsageOf(t, e.svc, tc.key), "a refused use charges nothing")
		})
	}
}

// TestEnforce_HandleSignsWithTheSignerJudged: the backend is asked for one
// signer in a use, the one the policy judged.
func TestEnforce_HandleSignsWithTheSignerJudged(t *testing.T) {
	e := newPolicyEnforcer(t)
	ctx := context.Background()
	genKey(t, e.svc, "", "ec", "ecdsa", 0)
	genKey(t, e.svc, "", "rsa", "rsa", 2048)
	signer, err := Signer(ctx, versionAttrs(t, e.svc, "ec", 1))
	require.NoError(t, err)
	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(types.SigECDSAWithSHA256)})
	swap := &signerSwapBackend{
		Backend: e.svc.backends["software"], cn: versionAttrs(t, e.svc, "ec", 1).CN, other: versionAttrs(t, e.svc, "rsa", 1), from: 2,
	}
	h, ok := signer.(gatedSigner)
	require.True(t, ok)
	h.b = swap
	_, err = h.Sign(rand.Reader, make([]byte, crypto.SHA256.Size()), crypto.SHA256)
	require.NoError(t, err)
	assert.Equal(t, 1, swap.calls)
}

// TestEnforce_HelpersNameTheirScheme: the request the policy judges names the
// hash the helper uses, SHA-256 when the caller names none, and PSS when the
// caller asks for it.
func TestEnforce_HelpersNameTheirScheme(t *testing.T) {
	e := newPolicyEnforcer(t)
	ctx := context.Background()
	data := []byte("d")
	genKey(t, e.svc, "", "ec", "ecdsa", 0)
	genKey(t, e.svc, "", "rsa", "rsa", 2048)
	pss := func(h crypto.Hash) *rsa.PSSOptions {
		return &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}
	}
	for _, tc := range []struct {
		name, kid string
		hash      crypto.Hash
		pss       *rsa.PSSOptions
		scheme    cryptoagility.Name
	}{
		{"ECDSA default", "software:::ec", 0, nil, cryptoagility.Name(types.SigECDSAWithSHA256)},
		{"ECDSA SHA-384", "software:::ec", crypto.SHA384, nil, cryptoagility.Name(types.SigECDSAWithSHA384)},
		{"RSA default", "software:::rsa", 0, nil, cryptoagility.Name(rsaSignatureNames[crypto.SHA256])},
		{"RSA-PSS default", "software:::rsa", 0, pss(crypto.SHA256), cryptoagility.Name(rsaPSSSignatureNames[crypto.SHA256])},
		{"RSA-PSS SHA-512", "software:::rsa", crypto.SHA512, pss(crypto.SHA512), cryptoagility.Name(rsaPSSSignatureNames[crypto.SHA512])},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.operator(t, cryptoagility.UseKeyServiceSignature, []string{string(tc.scheme)})
			var sig []byte
			var err error
			if tc.pss == nil {
				sig, err = Sign(ctx, tc.kid, data, &SignOptions{Hash: tc.hash})
			} else {
				// The software signer needs a random source for the salt, which
				// Sign does not give it: judge the request, then sign here.
				var judged judgedHelperSigner
				judged, err = judgeHelperSigner(ctx, e.svc.backends["software"], versionAttrs(t, e.svc, "rsa", 1), &SignOptions{Hash: tc.hash, PSSOptions: tc.pss})
				require.NoError(t, err)
				h := tc.pss.Hash.New()
				h.Write(data)
				sig, err = judged.signer.Sign(rand.Reader, h.Sum(nil), tc.pss)
			}
			require.NoError(t, err)
			require.NoError(t, Verify(ctx, tc.kid, data, sig, &types.VerifyOpts{Hash: tc.hash, PSSOptions: tc.pss}))

			var others []string
			for _, other := range []cryptoagility.Name{
				cryptoagility.Name(types.SigECDSAWithSHA256), cryptoagility.Name(types.SigECDSAWithSHA384),
				cryptoagility.Name(rsaSignatureNames[crypto.SHA256]), cryptoagility.Name(rsaPSSSignatureNames[crypto.SHA256]),
				cryptoagility.Name(rsaPSSSignatureNames[crypto.SHA512]),
			} {
				if other != tc.scheme {
					others = append(others, string(other))
				}
			}
			e.operator(t, cryptoagility.UseKeyServiceSignature, others)
			_, err = Sign(ctx, tc.kid, data, &SignOptions{Hash: tc.hash, PSSOptions: tc.pss})
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
			err = Verify(ctx, tc.kid, data, sig, &types.VerifyOpts{Hash: tc.hash, PSSOptions: tc.pss})
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
		})
	}

	e.operator(t, cryptoagility.UseKeyServiceSignature, []string{
		string(rsaPSSSignatureNames[crypto.SHA256]), string(rsaPSSSignatureNames[crypto.SHA512]),
	})
	_, err := Sign(ctx, "software:::rsa", data, &SignOptions{Hash: crypto.SHA256, PSSOptions: pss(crypto.SHA512)})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "a digest and a padding of two hashes name no scheme")
}
