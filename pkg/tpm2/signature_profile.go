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

package tpm2

import (
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"maps"
	"slices"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// SignatureProfile states what a TPM can sign with, and which of its
// signatures a TLS 1.3 peer accepts.
type SignatureProfile struct {
	// Hashes are the hash algorithms the TPM implements, in ascending order
	// of identifier, whether or not this build can compute them.
	Hashes []tpm2.TPMAlgID

	// Curves are the ECC curves the TPM implements, in ascending order of
	// identifier.
	Curves []tpm2.TPMECCCurve

	// RSAKeyBits are the RSA modulus sizes the TPM creates, in ascending
	// order.
	RSAKeyBits []int

	// RSAPSS is the result of the test signature: the TPM makes RSA-PSS
	// signatures with a salt as long as the digest, the only salt TLS 1.3
	// allows (RFC 9846, section 4.3.3). It is false for a TPM that does not
	// list RSA-PSS, for one that lists it and makes another salt, and for one
	// that accepts it, or signs with it, with no TLS 1.3 hash on an RSA key of
	// 2048 bits or more.
	RSAPSS bool

	// TLS13 are the TLS 1.3 signature schemes a key made on this TPM can
	// serve: ECDSA with P-256, P-384 and P-521, then RSA-PSS with SHA-256,
	// SHA-384 and SHA-512. The TPM accepted the curve and hash, or the RSA-PSS
	// hash, of each one, and did not refuse it in the test signature. It is a
	// list of what is possible, not an order of
	// preference, and is empty for a TPM that cannot sign a handshake.
	TLS13 []tls.SignatureScheme

	// RSAPSSKeyBits are the RSA modulus sizes of 2048 bits or more the TPM
	// accepted for each RSA-PSS scheme of TLS13, in ascending order. A scheme
	// serves only a key of one of its sizes, and a size of RSAKeyBits need not
	// be among them. It is nil when TLS13 has no RSA-PSS scheme.
	RSAPSSKeyBits map[tls.SignatureScheme][]int
}

// minTLSRSAKeyBits is the smallest RSA key RSA-PSS is tested with. A
// TPM that makes only smaller keys is recorded as unable to sign RSA-PSS for
// TLS 1.3.
const minTLSRSAKeyBits = 2048

var (
	// errPSSTestKey reports that the key of the RSA-PSS test signature could
	// not be created, read or flushed.
	errPSSTestKey = errors.New("tpm: RSA-PSS test signature: key")

	// errPSSTestSign reports that the TPM failed the RSA-PSS test signature
	// for a reason that says nothing about RSA-PSS.
	errPSSTestSign = errors.New("tpm: RSA-PSS test signature: sign")

	// errPSSTestVerify reports that the TPM made an RSA-PSS test signature
	// that verifies under no salt length.
	errPSSTestVerify = errors.New("tpm: RSA-PSS test signature: verify")
)

// tls13ECDSASchemes are the ECDSA schemes of TLS 1.3 with the curve and the
// hash each one fixes (RFC 9846, section 4.3.3).
var tls13ECDSASchemes = []struct {
	scheme tls.SignatureScheme
	curve  tpm2.TPMECCCurve
	hash   tpm2.TPMAlgID
}{
	{tls.ECDSAWithP256AndSHA256, tpm2.TPMECCNistP256, tpm2.TPMAlgSHA256},
	{tls.ECDSAWithP384AndSHA384, tpm2.TPMECCNistP384, tpm2.TPMAlgSHA384},
	{tls.ECDSAWithP521AndSHA512, tpm2.TPMECCNistP521, tpm2.TPMAlgSHA512},
}

// tls13PSSSchemes are the RSA-PSS schemes of TLS 1.3 with the hash of each.
var tls13PSSSchemes = []struct {
	scheme tls.SignatureScheme
	hash   tpm2.TPMAlgID
}{
	{tls.PSSWithSHA256, tpm2.TPMAlgSHA256},
	{tls.PSSWithSHA384, tpm2.TPMAlgSHA384},
	{tls.PSSWithSHA512, tpm2.TPMAlgSHA512},
}

// SignatureProfile reads what this TPM can sign with: its hash algorithms, its
// curves, its RSA sizes, the TLS 1.3 schemes it accepts and, on a TPM that
// accepts one with RSA-PSS, whether a test signature carries the salt TLS 1.3
// requires. A device can accept RSA-PSS and still make a salt a TLS 1.3 peer
// refuses, so only a signature tells.
//
// The profile is read once for each transport and cached with the capabilities
// it is built from (see cachedCaps); callers that find no profile wait for the
// one that reads it. A device error is returned and leaves nothing cached: the
// next call asks again. The caller owns the result.
//
// The test key takes an object slot, so the read is an operation like any other
// and holds the operation lock until the key is flushed (see operationLock). A
// call that finds the profile cached does not wait for that lock.
func (tpm *TPM2) SignatureProfile() (*SignatureProfile, error) {
	if cached, err := tpm.cachedProfile(); err != nil || cached != nil {
		return cached, err
	}
	defer tpm.lockSessions()()
	// Every command runs on one pinned transport: the profile never combines
	// two TPMs, and the test key is flushed on the TPM that made it. The pin is
	// taken under the operation lock: an operation that waited for the lock
	// with a pin would hold up whoever replaces the transport.
	t, release := tpm.pinTransport()
	defer release()
	entry, err := tpm.capabilitiesOn(t)
	if err != nil {
		return nil, err
	}
	tpm.fillMu.Lock()
	defer tpm.fillMu.Unlock()
	if cached := entry.profile.Load(); cached != nil {
		return cached.clone(), nil
	}

	caps := entry.caps
	profile := &SignatureProfile{Hashes: caps.hashIDs(), Curves: caps.curveIDs()}
	if profile.TLS13, err = acceptedECDSASchemes(t, caps); err != nil {
		return nil, err
	}
	if caps.SupportsAlgorithm(tpm2.TPMAlgRSA) {
		if profile.RSAKeyBits, err = tpm.fillRSAKeyBits(t); err != nil {
			return nil, err
		}
		pss, err := acceptedPSSSchemes(t, caps, profile.RSAKeyBits)
		if err != nil {
			return nil, err
		}
		// The first signature the TPM completes tells how it chooses its salt.
		// A refusal says nothing about the salt and only ends that scheme.
		for len(pss) > 0 {
			result, err := testRSAPSS(t, pss[0].hash, pss[0].keyBits[0])
			if err != nil {
				return nil, err
			}
			if result != pssRefused {
				profile.RSAPSS = result == pssDigestSalt
				break
			}
			pss = pss[1:]
		}
		if profile.RSAPSS {
			profile.RSAPSSKeyBits = make(map[tls.SignatureScheme][]int, len(pss))
			for _, s := range pss {
				profile.TLS13 = append(profile.TLS13, s.scheme)
				profile.RSAPSSKeyBits[s.scheme] = s.keyBits
			}
		}
	}

	entry.profile.Store(profile)
	return profile.clone(), nil
}

// cachedProfile returns a copy of the profile cached for the current transport,
// nil when there is none, and an error when there is no transport. It sends no
// command.
func (tpm *TPM2) cachedProfile() (*SignatureProfile, error) {
	t, release := tpm.pinTransport()
	defer release()
	if t == nil {
		return nil, ErrTransportNotInitialized
	}
	if entry := tpm.cachedCapabilities(); entry != nil {
		if cached := entry.profile.Load(); cached != nil {
			return cached.clone(), nil
		}
	}
	return nil, nil
}

// clone returns a copy that shares no slice or map with p, so that a caller
// cannot change the cached profile.
func (p *SignatureProfile) clone() *SignatureProfile {
	keyBits := maps.Clone(p.RSAPSSKeyBits)
	for scheme, bits := range keyBits {
		keyBits[scheme] = slices.Clone(bits)
	}
	return &SignatureProfile{
		Hashes:     slices.Clone(p.Hashes),
		Curves:     slices.Clone(p.Curves),
		RSAKeyBits: slices.Clone(p.RSAKeyBits),
		RSAPSS:     p.RSAPSS,
		TLS13:      slices.Clone(p.TLS13),

		RSAPSSKeyBits: keyBits,
	}
}

// acceptedECDSASchemes returns the ECDSA schemes of TLS 1.3 the TPM on t
// accepts. A TPM that has the curve and the hash need not take them together,
// so each pair is offered to it.
func acceptedECDSASchemes(t transport.TPM, caps *DeviceCapabilities) ([]tls.SignatureScheme, error) {
	if !caps.SupportsAlgorithm(tpm2.TPMAlgECDSA) {
		return nil, nil
	}
	var schemes []tls.SignatureScheme
	for _, s := range tls13ECDSASchemes {
		if !caps.SupportsCurve(s.curve) || !caps.SupportsAlgorithm(s.hash) {
			continue
		}
		ok, err := testParameters(t, tpm2.TPMTPublicParms{
			Type: tpm2.TPMAlgECC,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
				Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
				Scheme: tpm2.TPMTECCScheme{
					Scheme:  tpm2.TPMAlgECDSA,
					Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: s.hash}),
				},
				CurveID: s.curve,
				KDF:     tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
			}),
		})
		if err != nil {
			return nil, err
		}
		if ok {
			schemes = append(schemes, s.scheme)
		}
	}
	return schemes, nil
}

// acceptedPSSScheme is an RSA-PSS scheme of TLS 1.3 a TPM accepts, with its
// hash and the key sizes the TPM accepts it for: one or more, in ascending
// order.
type acceptedPSSScheme struct {
	scheme  tls.SignatureScheme
	hash    tpm2.TPMAlgID
	keyBits []int
}

// acceptedPSSSchemes returns the RSA-PSS schemes of TLS 1.3 the TPM on t
// accepts for an RSA key of minTLSRSAKeyBits or more. Each hash is offered to
// it with each size: a TPM that takes one pair need not take another.
func acceptedPSSSchemes(t transport.TPM, caps *DeviceCapabilities, rsaKeyBits []int) ([]acceptedPSSScheme, error) {
	if !caps.SupportsAlgorithm(tpm2.TPMAlgRSAPSS) {
		return nil, nil
	}
	var schemes []acceptedPSSScheme
	for _, s := range tls13PSSSchemes {
		if !caps.SupportsAlgorithm(s.hash) {
			continue
		}
		var accepted []int
		for _, keyBits := range rsaKeyBits {
			if keyBits < minTLSRSAKeyBits {
				continue
			}
			ok, err := testParameters(t, rsaParameters(tpm2.TPMTRSAScheme{
				Scheme:  tpm2.TPMAlgRSAPSS,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSAPSS, &tpm2.TPMSSigSchemeRSAPSS{HashAlg: s.hash}),
			}, keyBits))
			if err != nil {
				return nil, err
			}
			if ok {
				accepted = append(accepted, keyBits)
			}
		}
		if len(accepted) > 0 {
			schemes = append(schemes, acceptedPSSScheme{scheme: s.scheme, hash: s.hash, keyBits: accepted})
		}
	}
	return schemes, nil
}

// pssResult is what a TPM did with an RSA-PSS test signature.
type pssResult int

const (
	// pssUnknown: the test failed and says nothing about RSA-PSS.
	pssUnknown pssResult = iota
	// pssRefused: the TPM refused the scheme with this hash. It may still sign
	// with another one.
	pssRefused
	// pssOtherSalt: the TPM made a sound signature with a salt TLS 1.3 does
	// not allow. It chooses the salt the same way for every hash.
	pssOtherSalt
	// pssDigestSalt: the TPM made a sound signature with a salt as long as the
	// digest.
	pssDigestSalt
)

// testRSAPSS makes one RSA-PSS signature with a throwaway key and reports
// whether its salt is as long as the digest.
//
// The key is a transient primary key in the NULL hierarchy, which needs no
// authorization and touches no persistent object; its commands are authorized
// by password, which takes no session slot. The key is flushed on every path.
// It fixes no scheme, so a refusal to create it is never a refusal of RSA-PSS.
//
// A TPM can refuse the scheme although it lists it and TPM2_TestParms accepted
// it, which is a result of its own. Every other failure is an error.
//
// All TPM commands that hold a transient object stand in this function.
func testRSAPSS(t transport.TPM, hashAlg tpm2.TPMAlgID, keyBits int) (result pssResult, err error) {
	hash, err := hashAlg.Hash()
	if err != nil {
		return pssUnknown, err
	}
	h := hash.New()
	h.Write([]byte("go-xkms RSA-PSS test signature"))
	digest := h.Sum(nil)

	key, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMRHNull,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgRSA,
			NameAlg: hashAlg,
			ObjectAttributes: tpm2.TPMAObject{
				FixedTPM:            true,
				FixedParent:         true,
				SensitiveDataOrigin: true,
				UserWithAuth:        true,
				NoDA:                true,
				SignEncrypt:         true,
			},
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
				Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
				Scheme:    tpm2.TPMTRSAScheme{Scheme: tpm2.TPMAlgNull},
				KeyBits:   tpm2.TPMKeyBits(keyBits),
			}),
		}),
	}.Execute(t)
	if err != nil {
		return pssUnknown, &errs.Joined{Lead: errPSSTestKey, Detail: "create", Cause: err}
	}
	defer func() {
		if flushErr := flushTestKey(t, key.ObjectHandle); flushErr != nil {
			result = pssUnknown
			err = errors.Join(err, &errs.Joined{Lead: errPSSTestKey, Detail: "flush", Cause: flushErr})
		}
	}()

	public, err := rsaPublicKey(key.OutPublic)
	if err != nil {
		return pssUnknown, &errs.Joined{Lead: errPSSTestKey, Detail: "public area", Cause: err}
	}

	signed, err := tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{
			Handle: key.ObjectHandle,
			Name:   key.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		Digest: tpm2.TPM2BDigest{Buffer: digest},
		InScheme: tpm2.TPMTSigScheme{
			Scheme:  tpm2.TPMAlgRSAPSS,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgRSAPSS, &tpm2.TPMSSchemeHash{HashAlg: hashAlg}),
		},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck},
	}.Execute(t)
	if errors.Is(err, tpm2.TPMRCScheme) {
		return pssRefused, nil
	}
	if err != nil {
		return pssUnknown, &errs.Joined{Lead: errPSSTestSign, Cause: err}
	}
	signature, err := signed.Signature.Signature.RSAPSS()
	if err != nil {
		return pssUnknown, &errs.Joined{Lead: errPSSTestSign, Cause: err}
	}

	if rsa.VerifyPSS(public, hash, digest, signature.Sig.Buffer,
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil {
		return pssDigestSalt, nil
	}
	// The signature is either sound with another salt, which is an answer
	// about RSA-PSS, or it is not a signature at all, which is not.
	if err := rsa.VerifyPSS(public, hash, digest, signature.Sig.Buffer,
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}); err != nil {
		return pssUnknown, &errs.Joined{Lead: errPSSTestVerify, Cause: err}
	}
	return pssOtherSalt, nil
}

// flushTestKey flushes the key of the test signature, once. A TPM that declines
// the command with a retry warning did not run it, and serialTransport sends it
// again. After any other error the TPM may have flushed the key and given the
// handle to another object, which a second flush would take from its owner.
func flushTestKey(t transport.TPM, handle tpm2.TPMHandle) error {
	_, err := tpm2.FlushContext{FlushHandle: handle}.Execute(t)
	return err
}

// rsaPublicKey decodes the RSA public key of a TPM public area.
func rsaPublicKey(area tpm2.TPM2BPublic) (*rsa.PublicKey, error) {
	public, err := area.Contents()
	if err != nil {
		return nil, err
	}
	parms, err := public.Parameters.RSADetail()
	if err != nil {
		return nil, err
	}
	modulus, err := public.Unique.RSA()
	if err != nil {
		return nil, err
	}
	return tpm2.RSAPub(parms, modulus)
}
