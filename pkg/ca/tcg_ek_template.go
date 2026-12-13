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

package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"fmt"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// akCredentialSecretSize is the size of the secret an attestation key
// challenge protects.
const akCredentialSecretSize = 32

// ekTemplateParams are the parameters of a TCG EK template that
// TPM2_MakeCredential depends on: the name algorithm (the OAEP hash or KDFe
// hash that protects the seed, and the KDFa and HMAC hash under it) and the
// AES key size of the symmetric definition.
type ekTemplateParams struct {
	nameAlg gotpm.TPMIAlgHash
	aesBits gotpm.TPMKeyBits
}

// ekTemplateFor returns the TCG EK Credential Profile template parameters
// for an EK public key. An EK certificate carries the key but not its
// template; the profile defines one template per key type and size, so the
// key determines them: RSA 2048 and NIST P-256 (L-1, L-2, H-1, H-2) use
// SHA-256 and AES-128; NIST P-384 (H-3) SHA-384 and AES-256; NIST P-521
// (H-4) SHA-512 and AES-256; RSA 3072 and 4096 (H-6, H-7) SHA-384 and
// AES-256. Any other key is refused: a challenge built with guessed
// parameters is one the device's TPM cannot activate.
func ekTemplateFor(pub crypto.PublicKey) (ekTemplateParams, error) {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		switch key.N.BitLen() {
		case 2048:
			return ekTemplateParams{gotpm.TPMAlgSHA256, 128}, nil
		case 3072, 4096:
			return ekTemplateParams{gotpm.TPMAlgSHA384, 256}, nil
		}
		return ekTemplateParams{}, &errs.Detail{Err: ErrTCGInvalidEKCert, Detail: fmt.Sprintf("no TCG EK template has an RSA-%d key", key.N.BitLen())}
	case *ecdsa.PublicKey:
		switch key.Curve.Params().Name {
		case "P-256":
			return ekTemplateParams{gotpm.TPMAlgSHA256, 128}, nil
		case "P-384":
			return ekTemplateParams{gotpm.TPMAlgSHA384, 256}, nil
		case "P-521":
			return ekTemplateParams{gotpm.TPMAlgSHA512, 256}, nil
		}
		return ekTemplateParams{}, &errs.Detail{Err: ErrTCGInvalidEKCert, Detail: fmt.Sprintf("no TCG EK template has a %s key", key.Curve.Params().Name)}
	default:
		return ekTemplateParams{}, &errs.Detail{Err: ErrTCGInvalidEKCert, Detail: fmt.Sprintf("no TCG EK template has a %T key", pub)}
	}
}

// ekTemplatePublic rebuilds the EK's TPMT_PUBLIC from its public key and its
// TCG EK template: a restricted decryption key with that template's name
// algorithm and AES-CFB symmetric definition.
func ekTemplatePublic(pub crypto.PublicKey) (*gotpm.TPMTPublic, error) {
	params, err := ekTemplateFor(pub)
	if err != nil {
		return nil, err
	}
	symmetric := gotpm.TPMTSymDefObject{
		Algorithm: gotpm.TPMAlgAES,
		KeyBits:   gotpm.NewTPMUSymKeyBits(gotpm.TPMAlgAES, params.aesBits),
		Mode:      gotpm.NewTPMUSymMode(gotpm.TPMAlgAES, gotpm.TPMAlgCFB),
	}
	attrs := gotpm.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		AdminWithPolicy:     true,
		Restricted:          true,
		Decrypt:             true,
	}

	switch key := pub.(type) {
	case *rsa.PublicKey:
		return &gotpm.TPMTPublic{
			Type:             gotpm.TPMAlgRSA,
			NameAlg:          params.nameAlg,
			ObjectAttributes: attrs,
			Parameters: gotpm.NewTPMUPublicParms(gotpm.TPMAlgRSA, &gotpm.TPMSRSAParms{
				Symmetric: symmetric,
				Scheme:    gotpm.TPMTRSAScheme{Scheme: gotpm.TPMAlgNull},
				KeyBits:   gotpm.TPMKeyBits(key.N.BitLen()),
				Exponent:  uint32(key.E), //nolint:gosec // an RSA public exponent fits in 32 bits
			}),
			Unique: gotpm.NewTPMUPublicID(gotpm.TPMAlgRSA, &gotpm.TPM2BPublicKeyRSA{Buffer: key.N.Bytes()}),
		}, nil
	case *ecdsa.PublicKey:
		var curve gotpm.TPMECCCurve
		switch key.Curve.Params().Name {
		case "P-256":
			curve = gotpm.TPMECCNistP256
		case "P-384":
			curve = gotpm.TPMECCNistP384
		default:
			curve = gotpm.TPMECCNistP521
		}
		ecdhKey, err := key.ECDH()
		if err != nil {
			return nil, &errs.Detail{Err: ErrTCGInvalidEKCert, Detail: fmt.Sprintf("%v", err)}
		}
		// The uncompressed point is 0x04 || X || Y, each padded to the
		// curve size, which is what TPMS_ECC_POINT carries.
		raw := ecdhKey.Bytes()
		size := (len(raw) - 1) / 2
		return &gotpm.TPMTPublic{
			Type:             gotpm.TPMAlgECC,
			NameAlg:          params.nameAlg,
			ObjectAttributes: attrs,
			Parameters: gotpm.NewTPMUPublicParms(gotpm.TPMAlgECC, &gotpm.TPMSECCParms{
				Symmetric: symmetric,
				Scheme:    gotpm.TPMTECCScheme{Scheme: gotpm.TPMAlgNull},
				CurveID:   curve,
				KDF:       gotpm.TPMTKDFScheme{Scheme: gotpm.TPMAlgNull},
			}),
			Unique: gotpm.NewTPMUPublicID(gotpm.TPMAlgECC, &gotpm.TPMSECCPoint{
				X: gotpm.TPM2BECCParameter{Buffer: raw[1 : 1+size]},
				Y: gotpm.TPM2BECCParameter{Buffer: raw[1+size:]},
			}),
		}, nil
	}
	return nil, &errs.Detail{Err: ErrTCGInvalidEKCert, Detail: fmt.Sprintf("no TCG EK template has a %T key", pub)}
}

// newEKCredentialChallenge builds a TPM2_MakeCredential challenge for the EK
// public key ekPub and the activation key named akName, in software, with
// the parameters of the EK's TCG template (ekTemplatePublic). It returns the
// TPM2B_ID_OBJECT, the TPM2B_ENCRYPTED_SECRET and the plain secret they
// protect. The construction is go-tpm's tpm2.CreateCredential.
func newEKCredentialChallenge(ekPub crypto.PublicKey, akName []byte) (credentialBlob, encryptedSecret, secret []byte, err error) {
	ekPublic, err := ekTemplatePublic(ekPub)
	if err != nil {
		return nil, nil, nil, err
	}
	encKey, err := gotpm.ImportEncapsulationKey(ekPublic)
	if err != nil {
		return nil, nil, nil, &errs.Detail{Err: ErrTCGInvalidEKCert, Detail: fmt.Sprintf("import EK: %v", err)}
	}
	secret = make([]byte, akCredentialSecretSize)
	if _, err := rand.Read(secret); err != nil {
		return nil, nil, nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: fmt.Sprintf("generate secret: %v", err)}
	}
	credentialBlob, encryptedSecret, err = gotpm.CreateCredential(rand.Reader, encKey, akName, secret)
	if err != nil {
		clear(secret)
		return nil, nil, nil, &errs.Detail{Err: ErrTCGMakeCredentialFailed, Detail: fmt.Sprintf("create credential: %v", err)}
	}
	return credentialBlob, encryptedSecret, secret, nil
}
