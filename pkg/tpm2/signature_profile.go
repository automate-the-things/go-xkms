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
	// allows (RFC 8446, section 4.2.3). It is false for a TPM that does not
	// list RSA-PSS, for one that lists it and makes another salt, and for one
	// that creates no RSA key of 2048 bits or more.
	RSAPSS bool

	// TLS13 are the TLS 1.3 signature schemes a key made on this TPM can
	// serve: ECDSA with P-256, P-384 and P-521, then RSA-PSS with SHA-256,
	// SHA-384 and SHA-512. It is a list of what is possible, not an order of
	// preference, and is empty for a TPM that cannot sign a handshake.
	TLS13 []tls.SignatureScheme
}

// minTLSRSAKeyBits is the smallest RSA key the test signature is made with. A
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
// hash each one fixes (RFC 8446, section 4.2.3).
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
// curves, its RSA sizes and, on a TPM that lists RSA-PSS, whether a test
// signature carries the salt TLS 1.3 requires. A device can list RSA-PSS and
// still make a salt a TLS 1.3 peer refuses, so only a signature tells.
//
// The profile is read once for each transport and cached with the capabilities
// it is built from (see cachedCaps); callers that find no profile wait for the
// one that reads it. A device error is returned and leaves nothing cached: the
// next call asks again. The caller owns the result.
func (tpm *TPM2) SignatureProfile() (*SignatureProfile, error) {
	// Every command runs on one pinned transport: the profile never combines
	// two TPMs, and the test key is flushed on the TPM that made it.
	t, release := tpm.pinTransport()
	defer release()
	entry, err := tpm.capabilitiesOn(t)
	if err != nil {
		return nil, err
	}
	if cached := entry.profile.Load(); cached != nil {
		return cached.clone(), nil
	}
	tpm.fillMu.Lock()
	defer tpm.fillMu.Unlock()
	if cached := entry.profile.Load(); cached != nil {
		return cached.clone(), nil
	}

	caps := entry.caps
	profile := &SignatureProfile{Hashes: caps.hashIDs(), Curves: caps.curveIDs()}
	if caps.SupportsAlgorithm(tpm2.TPMAlgRSA) {
		if profile.RSAKeyBits, err = tpm.fillRSAKeyBits(t); err != nil {
			return nil, err
		}
		if hash, keyBits, ok := pssTestParameters(caps, profile.RSAKeyBits); ok {
			if profile.RSAPSS, err = testRSAPSS(t, hash, keyBits); err != nil {
				return nil, err
			}
		}
	}
	profile.TLS13 = tls13Schemes(caps, profile.RSAPSS)

	entry.profile.Store(profile)
	return profile.clone(), nil
}

// clone returns a copy that shares no slice with p, so that a caller cannot
// change the cached profile.
func (p *SignatureProfile) clone() *SignatureProfile {
	return &SignatureProfile{
		Hashes:     slices.Clone(p.Hashes),
		Curves:     slices.Clone(p.Curves),
		RSAKeyBits: slices.Clone(p.RSAKeyBits),
		RSAPSS:     p.RSAPSS,
		TLS13:      slices.Clone(p.TLS13),
	}
}

// tls13Schemes lists the TLS 1.3 schemes a TPM with caps can sign, given the
// result of the RSA-PSS test signature.
func tls13Schemes(caps *DeviceCapabilities, rsaPSS bool) []tls.SignatureScheme {
	var schemes []tls.SignatureScheme
	if caps.SupportsAlgorithm(tpm2.TPMAlgECDSA) {
		for _, s := range tls13ECDSASchemes {
			if caps.SupportsCurve(s.curve) && caps.SupportsAlgorithm(s.hash) {
				schemes = append(schemes, s.scheme)
			}
		}
	}
	if rsaPSS {
		for _, s := range tls13PSSSchemes {
			if caps.SupportsAlgorithm(s.hash) {
				schemes = append(schemes, s.scheme)
			}
		}
	}
	return schemes
}

// pssTestParameters chooses the hash and the key size of the test signature:
// the first TLS 1.3 hash the TPM implements and its smallest usable RSA key.
// ok is false when no test is needed, because the TPM does not list RSA-PSS or
// has no hash or key size a TLS 1.3 handshake could use.
func pssTestParameters(caps *DeviceCapabilities, rsaKeyBits []int) (hash tpm2.TPMAlgID, keyBits int, ok bool) {
	if !caps.SupportsAlgorithm(tpm2.TPMAlgRSAPSS) {
		return 0, 0, false
	}
	size := slices.IndexFunc(rsaKeyBits, func(bits int) bool { return bits >= minTLSRSAKeyBits })
	if size < 0 {
		return 0, 0, false
	}
	for _, s := range tls13PSSSchemes {
		if caps.SupportsAlgorithm(s.hash) {
			return s.hash, rsaKeyBits[size], true
		}
	}
	return 0, 0, false
}

// testRSAPSS makes one RSA-PSS signature with a throwaway key and reports
// whether its salt is as long as the digest.
//
// The key is a transient primary key in the NULL hierarchy, which needs no
// authorization and touches no persistent object; its commands are authorized
// by password, which takes no session slot. The key is flushed on every path.
// It fixes no scheme, so a refusal to create it is never a refusal of RSA-PSS.
//
// The result is false when the TPM makes another salt, or refuses the scheme
// although it lists it. Every other failure is an error.
//
// All TPM commands that hold a transient object stand in this function.
func testRSAPSS(t transport.TPM, hashAlg tpm2.TPMAlgID, keyBits int) (ok bool, err error) {
	hash, err := hashAlg.Hash()
	if err != nil {
		return false, err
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
		return false, &errs.Joined{Lead: errPSSTestKey, Detail: "create", Cause: err}
	}
	defer func() {
		if flushErr := flushTestKey(t, key.ObjectHandle); flushErr != nil {
			ok = false
			err = errors.Join(err, &errs.Joined{Lead: errPSSTestKey, Detail: "flush", Cause: flushErr})
		}
	}()

	public, err := rsaPublicKey(key.OutPublic)
	if err != nil {
		return false, &errs.Joined{Lead: errPSSTestKey, Detail: "public area", Cause: err}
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
		return false, nil
	}
	if err != nil {
		return false, &errs.Joined{Lead: errPSSTestSign, Cause: err}
	}
	signature, err := signed.Signature.Signature.RSAPSS()
	if err != nil {
		return false, &errs.Joined{Lead: errPSSTestSign, Cause: err}
	}

	if rsa.VerifyPSS(public, hash, digest, signature.Sig.Buffer,
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil {
		return true, nil
	}
	// The signature is either sound with another salt, which is an answer
	// about RSA-PSS, or it is not a signature at all, which is not.
	if err := rsa.VerifyPSS(public, hash, digest, signature.Sig.Buffer,
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}); err != nil {
		return false, &errs.Joined{Lead: errPSSTestVerify, Cause: err}
	}
	return false, nil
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
