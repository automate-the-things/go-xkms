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

//go:build pkcs11

package pkcs11

import (
	"crypto/x509"
	"slices"
	"strings"

	"github.com/miekg/pkcs11"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// wrappedAESKeyBits is the size of the AES key wrapping.WrapRSAAES makes for
// each key it wraps.
const wrappedAESKeyBits = 256

// The identity OP-TEE's PKCS#11 trusted application gives its tokens in
// CK_TOKEN_INFO.
const (
	opteeManufacturer = "Linaro"
	opteeModel        = "OP-TEE TA"
)

// keyTransport records how a token takes and gives wrapped keys, by the
// mechanisms it lists, the flags it reports for them and, for what those do
// not say, its identity.
type keyTransport struct {
	oneStep    bool // unwraps with CKM_RSA_AES_KEY_WRAP
	twoSteps   bool // decrypts with CKM_RSA_PKCS_OAEP and unwraps with CKM_AES_KEY_WRAP_PAD
	oaepUnwrap bool // unwraps with CKM_RSA_PKCS_OAEP
	oaepWrap   bool // wraps with CKM_RSA_PKCS_OAEP

	// rsaPrivateOnly is set for a token that unwraps no private key but an
	// RSA one.
	rsaPrivateOnly bool
}

// probeKeyTransport asks the slot's token about the mechanisms of mechs that
// carry wrapped keys. The caller holds b.mu for writing.
func (b *Backend) probeKeyTransport(slot uint, mechs []*pkcs11.Mechanism) *keyTransport {
	flags := func(mechanism uint) uint {
		listed := slices.ContainsFunc(mechs, func(m *pkcs11.Mechanism) bool { return m.Mechanism == mechanism })
		if !listed {
			return 0
		}
		info, err := b.p11ctx.GetMechanismInfo(slot, []*pkcs11.Mechanism{pkcs11.NewMechanism(mechanism, nil)})
		if err != nil {
			return 0
		}
		return info.Flags
	}

	oaep := flags(pkcs11.CKM_RSA_PKCS_OAEP)
	return &keyTransport{
		oneStep:    flags(pkcs11.CKM_RSA_AES_KEY_WRAP)&pkcs11.CKF_UNWRAP != 0,
		twoSteps:   oaep&pkcs11.CKF_DECRYPT != 0 && flags(pkcs11.CKM_AES_KEY_WRAP_PAD)&pkcs11.CKF_UNWRAP != 0,
		oaepUnwrap: oaep&pkcs11.CKF_UNWRAP != 0,
		oaepWrap:   oaep&pkcs11.CKF_WRAP != 0,

		rsaPrivateOnly: b.unwrapsRSAPrivateOnly(slot),
	}
}

// unwrapsRSAPrivateOnly reports whether the slot's token is OP-TEE's, which
// unwraps a secret key or an RSA private key and answers CKR_GENERAL_ERROR for
// every other private key. Its mechanism list does not say so, and a failing
// token returns the same code, so the token is known by its identity. A token
// that does not answer is taken to have no such limit.
func (b *Backend) unwrapsRSAPrivateOnly(slot uint) bool {
	info, err := b.p11ctx.GetTokenInfo(slot)
	return err == nil &&
		strings.TrimSpace(info.ManufacturerID) == opteeManufacturer &&
		strings.TrimSpace(info.Model) == opteeModel
}

// unwrapsInOneStep reports whether the token takes the hybrid form with one
// C_UnwrapKey. A nil keyTransport is a token that was not asked, or did not
// answer: it is taken to have the two steps, RSA-OAEP and nothing else.
func (t *keyTransport) unwrapsInOneStep() bool {
	return t != nil && t.oneStep
}

// imports reports whether the token takes a key in any form.
func (t *keyTransport) imports() bool {
	return t == nil || t.oneStep || t.twoSteps || t.oaepUnwrap
}

// exports reports whether the token wraps a key with the algorithms ExportKey
// offers.
func (t *keyTransport) exports() bool {
	return t == nil || t.oaepWrap
}

// checkImport refuses a key of a type the token does not unwrap, whatever the
// algorithm, and an algorithm the token has no way to unwrap. An algorithm the
// backend does not know is left to the caller to refuse.
func (t *keyTransport) checkImport(attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) error {
	if t == nil {
		return nil
	}

	if t.rsaPrivateOnly && isNonRSAPrivateKey(attrs) {
		return &errs.Detail{
			Err:    backend.ErrOperationNotSupported,
			Detail: "this token unwraps only RSA private keys and secret keys",
		}
	}

	supported := true
	switch algorithm {
	case backend.WrappingAlgorithmRSAES_OAEP_SHA_1,
		backend.WrappingAlgorithmRSAES_OAEP_SHA_256:
		supported = t.oaepUnwrap
	case backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_1,
		backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256:
		supported = t.oneStep || t.twoSteps
	}
	if !supported {
		return &errs.Detail{
			Err:    backend.ErrOperationNotSupported,
			Detail: "the token has no mechanism to unwrap a key wrapped with " + algorithm.String(),
		}
	}
	return nil
}

// isNonRSAPrivateKey reports whether attrs describe a private key other than an
// RSA one. Attributes that name no algorithm at all describe neither kind and
// are left to the caller to refuse.
func isNonRSAPrivateKey(attrs *types.KeyAttributes) bool {
	if class, err := keyObjectClass(attrs); err == nil {
		return class == pkcs11.CKO_PRIVATE_KEY && attrs.KeyAlgorithm != x509.RSA
	}
	return attrs.KeyAlgorithm != x509.UnknownPublicKeyAlgorithm ||
		attrs.X25519Attributes != nil || attrs.QuantumAttributes != nil
}

// hybridOAEPParams returns the RSA-OAEP parameters wrapping.WrapRSAAES wraps
// the AES key with. The label is empty.
func hybridOAEPParams(algorithm backend.WrappingAlgorithm) (*pkcs11.OAEPParams, error) {
	switch algorithm {
	case backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_256:
		return pkcs11.NewOAEPParams(pkcs11.CKM_SHA256, pkcs11.CKG_MGF1_SHA256, pkcs11.CKZ_DATA_SPECIFIED, []byte{}), nil
	case backend.WrappingAlgorithmRSA_AES_KEY_WRAP_SHA_1:
		return pkcs11.NewOAEPParams(pkcs11.CKM_SHA_1, pkcs11.CKG_MGF1_SHA1, pkcs11.CKZ_DATA_SPECIFIED, []byte{}), nil
	default:
		return nil, &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: algorithm.String()}
	}
}

// rsaAESMechanism returns CKM_RSA_AES_KEY_WRAP with the parameters of an AES
// key wrapped with oaep. They hold a pointer to the RSA-OAEP parameters; the
// PKCS#11 binding lays both out in C memory for the length of one call and
// frees them when it returns, on success and on failure.
func rsaAESMechanism(oaep *pkcs11.OAEPParams) *pkcs11.Mechanism {
	return pkcs11.NewMechanism(pkcs11.CKM_RSA_AES_KEY_WRAP, &pkcs11.RSAAESKeyWrapParams{
		AESKeyBits: wrappedAESKeyBits,
		OAEPParams: *oaep,
	})
}
