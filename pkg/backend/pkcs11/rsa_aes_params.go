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
// carry wrapped keys. A query that fails says nothing about the token, so it
// fails the probe. The caller holds b.mu for writing.
func (b *Backend) probeKeyTransport(slot uint, mechs []*pkcs11.Mechanism) (*keyTransport, error) {
	flags := make(map[uint]uint)
	for _, mechanism := range []uint{pkcs11.CKM_RSA_PKCS_OAEP, pkcs11.CKM_RSA_AES_KEY_WRAP, pkcs11.CKM_AES_KEY_WRAP_PAD} {
		if !slices.ContainsFunc(mechs, func(m *pkcs11.Mechanism) bool { return m.Mechanism == mechanism }) {
			continue
		}
		info, err := b.p11ctx.GetMechanismInfo(slot, []*pkcs11.Mechanism{pkcs11.NewMechanism(mechanism, nil)})
		if err != nil {
			return nil, &errs.Wrapped{Msg: "failed to query a mechanism that moves keys", Err: err}
		}
		flags[mechanism] = info.Flags
	}
	rsaPrivateOnly, err := b.unwrapsRSAPrivateOnly(slot)
	if err != nil {
		return nil, err
	}

	oaep := flags[pkcs11.CKM_RSA_PKCS_OAEP]
	return &keyTransport{
		oneStep:    flags[pkcs11.CKM_RSA_AES_KEY_WRAP]&pkcs11.CKF_UNWRAP != 0,
		twoSteps:   oaep&pkcs11.CKF_DECRYPT != 0 && flags[pkcs11.CKM_AES_KEY_WRAP_PAD]&pkcs11.CKF_UNWRAP != 0,
		oaepUnwrap: oaep&pkcs11.CKF_UNWRAP != 0,
		oaepWrap:   oaep&pkcs11.CKF_WRAP != 0,

		rsaPrivateOnly: rsaPrivateOnly,
	}, nil
}

// importTransport returns how the token takes wrapped keys, which an import
// has to know before it chooses a way: one of them brings the AES key to host
// memory. It asks the token again when no probe has succeeded yet. The caller
// holds b.mu for writing.
func (b *Backend) importTransport() (*keyTransport, error) {
	if b.transport != nil {
		return b.transport, nil
	}
	if b.p11ctx == nil {
		return nil, ErrNotInitialized
	}

	slot, err := b.keySlotLocked()
	if err != nil {
		return nil, err
	}
	mechs, err := b.p11ctx.GetMechanismList(slot)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to query the token's mechanisms", Err: err}
	}
	transport, err := b.probeKeyTransport(slot, mechs)
	if err != nil {
		return nil, err
	}
	b.transport = transport
	return transport, nil
}

// unwrapsRSAPrivateOnly reports whether the slot's token is OP-TEE's, which
// unwraps a secret key or an RSA private key and answers CKR_GENERAL_ERROR for
// every other private key. Its mechanism list does not say so, and a failing
// token returns the same code, so the token is known by its identity.
func (b *Backend) unwrapsRSAPrivateOnly(slot uint) (bool, error) {
	info, err := b.p11ctx.GetTokenInfo(slot)
	if err != nil {
		return false, &errs.Wrapped{Msg: "failed to query the token's identity", Err: err}
	}
	return strings.TrimSpace(info.ManufacturerID) == opteeManufacturer &&
		strings.TrimSpace(info.Model) == opteeModel, nil
}

// checkImport refuses an import the token cannot take, and every import while
// it is not known how the token takes one. The caller holds b.mu for writing.
func (b *Backend) checkImport(attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) error {
	transport, err := b.importTransport()
	if err != nil {
		return err
	}
	return transport.checkImport(attrs, algorithm)
}

// imports reports whether the token takes a key in any form. A nil
// keyTransport is a token that was not asked, or did not answer: it is taken to
// import and to export, until a call finds out.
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
	if t.rsaPrivateOnly && isNonRSAPrivateKey(attrs) {
		return unsupportedImport("this token unwraps only RSA private keys and secret keys")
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
		return unsupportedImport("the token has no mechanism to unwrap a key wrapped with " + algorithm.String())
	}
	return nil
}

// unsupportedImport refuses an import for the reason in detail. The error
// matches both sentinels, as the refusal of an export does.
func unsupportedImport(detail string) error {
	return &errs.Detail{
		Err:    &errs.Joined{Lead: backend.ErrOperationNotSupported, Cause: backend.ErrImportNotSupported},
		Detail: detail,
	}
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
