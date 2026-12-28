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

package module

import (
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/quantum/slhdsa"
)

// This file holds what is particular to SLH-DSA (FIPS 205, PKCS#11 v3.2 §6.69):
// its twelve parameter sets, its CK_SIGN_ADDITIONAL_CONTEXT parameter, and the
// calls into pkg/quantum/slhdsa. Key generation, the signature entry points and
// the operation state are shared with ML-DSA.

// HedgeType is CK_HEDGE_TYPE (v3.2): whether a signature mixes fresh randomness
// into its nonce.
type HedgeType uint32

const (
	// CKH_HEDGE_PREFERRED asks for a hedged signature where the token can make one.
	CKH_HEDGE_PREFERRED HedgeType = 0x00000000

	// CKH_HEDGE_REQUIRED asks for a hedged signature or none.
	CKH_HEDGE_REQUIRED HedgeType = 0x00000001

	// CKH_DETERMINISTIC_REQUIRED asks for a deterministic signature or none.
	CKH_DETERMINISTIC_REQUIRED HedgeType = 0x00000002
)

// SignAdditionalContextParams is CK_SIGN_ADDITIONAL_CONTEXT, the optional
// parameter of CKM_SLH_DSA. Without it the context string is empty and hedging
// is preferred.
type SignAdditionalContextParams struct {
	// HedgeVariant selects hedged or deterministic signing.
	HedgeVariant HedgeType

	// Context is the FIPS 205 context string, 0 to 255 bytes. A signature
	// verifies only under the context it was made with.
	Context []byte
}

// slhdsaMinPublicKeySize and slhdsaMaxPublicKeySize bound the FIPS 205 public
// key sizes in bytes, the unit CK_MECHANISM_INFO uses for SLH-DSA (v3.2 §6.69).
const (
	slhdsaMinPublicKeySize = 32
	slhdsaMaxPublicKeySize = 64
)

// slhdsaSetByParameterSet reads a CKA_PARAMETER_SET value as a FIPS 205
// parameter set. Parameter set values are scoped per algorithm (v3.2 §2.3), so
// this table must never be consulted for a key of another type.
var slhdsaSetByParameterSet = map[ParameterSetType]slhdsa.ParameterSet{
	CKP_SLH_DSA_SHA2_128S:  slhdsa.SHA2_128s,
	CKP_SLH_DSA_SHAKE_128S: slhdsa.SHAKE_128s,
	CKP_SLH_DSA_SHA2_128F:  slhdsa.SHA2_128f,
	CKP_SLH_DSA_SHAKE_128F: slhdsa.SHAKE_128f,
	CKP_SLH_DSA_SHA2_192S:  slhdsa.SHA2_192s,
	CKP_SLH_DSA_SHAKE_192S: slhdsa.SHAKE_192s,
	CKP_SLH_DSA_SHA2_192F:  slhdsa.SHA2_192f,
	CKP_SLH_DSA_SHAKE_192F: slhdsa.SHAKE_192f,
	CKP_SLH_DSA_SHA2_256S:  slhdsa.SHA2_256s,
	CKP_SLH_DSA_SHAKE_256S: slhdsa.SHAKE_256s,
	CKP_SLH_DSA_SHA2_256F:  slhdsa.SHA2_256f,
	CKP_SLH_DSA_SHAKE_256F: slhdsa.SHAKE_256f,
}

// slhdsaParameterSetSpecs resolves the CKA_PARAMETER_SET stated alongside
// CKM_SLH_DSA_KEY_PAIR_GEN, one entry per set in slhdsaSetByParameterSet.
var slhdsaParameterSetSpecs = func() map[ParameterSetType]quantumKeyGenSpec {
	specs := make(map[ParameterSetType]quantumKeyGenSpec, len(slhdsaSetByParameterSet))
	for parameterSet := range slhdsaSetByParameterSet {
		specs[parameterSet] = quantumKeyGenSpec{
			family:       quantumFamilySLHDSA,
			parameterSet: parameterSet,
			keyType:      CKK_SLH_DSA,
		}
	}
	return specs
}()

// slhdsaOperation is what an SLH-DSA signature needs beyond the key bytes. It
// travels as the TypedParameter of a dispatch mechanism, from
// resolveSLHDSADispatchMechanism to QuantumSignInit and QuantumVerifyInit.
type slhdsaOperation struct {
	set     slhdsa.ParameterSet
	context []byte
}

// resolveSLHDSADispatchMechanism turns a caller's CKM_SLH_DSA into the
// mechanism the QuantumCryptoManager is initialized with, carrying the key's
// parameter set and the caller's context string.
//
// CKA_PARAMETER_SET is the only source of the set. Every key length is shared
// by at least four of the twelve sets, so an object without a readable set is
// refused rather than guessed at.
//
// signing selects whether the hedge variant matters: a verifier cannot tell
// how the nonce was made.
func resolveSLHDSADispatchMechanism(mechanism *Mechanism, keyObj *Object, signing bool) (*Mechanism, error) {
	// C_VerifySignatureInit resolves its key itself, without the key type
	// check the other *Init functions share, and a parameter set value read
	// from another key type names a different algorithm's set.
	if !mechanismAcceptsKeyType(mechanism.Type, keyObj.KeyType, keyObj.HasAttribute(CKA_KEY_TYPE)) {
		return nil, NewPKCS11Error(CKR_KEY_TYPE_INCONSISTENT)
	}

	parameterSet, ok := parameterSetFromAttributeValue(keyObj.GetAttribute(CKA_PARAMETER_SET))
	if !ok {
		return nil, NewPKCS11ErrorWithMessage(CKR_MECHANISM_PARAM_INVALID,
			"the SLH-DSA key names no parameter set")
	}
	set, ok := slhdsaSetByParameterSet[parameterSet]
	if !ok {
		return nil, NewPKCS11ErrorWithMessage(CKR_MECHANISM_PARAM_INVALID,
			"the SLH-DSA key names an unknown parameter set")
	}

	contextString, err := slhdsaContextString(mechanism, signing)
	if err != nil {
		return nil, err
	}
	return &Mechanism{
		Type:           mechanism.Type,
		TypedParameter: &slhdsaOperation{set: set, context: contextString},
	}, nil
}

// slhdsaContextString reads the optional CK_SIGN_ADDITIONAL_CONTEXT of a
// CKM_SLH_DSA mechanism. A parameter it cannot honour is an error: signing
// under another context than the one asked for would return CKR_OK for a
// signature the caller's peer rejects.
func slhdsaContextString(mechanism *Mechanism, signing bool) ([]byte, error) {
	if mechanism.TypedParameter == nil {
		if len(mechanism.Parameter) != 0 {
			return nil, NewPKCS11ErrorWithMessage(CKR_MECHANISM_PARAM_INVALID,
				"the CKM_SLH_DSA parameter is not a CK_SIGN_ADDITIONAL_CONTEXT")
		}
		return nil, nil
	}

	params, ok := mechanism.TypedParameter.(*SignAdditionalContextParams)
	if !ok || params == nil {
		return nil, NewPKCS11ErrorWithMessage(CKR_MECHANISM_PARAM_INVALID,
			"the CKM_SLH_DSA parameter is not a CK_SIGN_ADDITIONAL_CONTEXT")
	}
	if len(params.Context) > slhdsa.MaxContextSize {
		return nil, NewPKCS11ErrorFull(CKR_MECHANISM_PARAM_INVALID,
			"invalid SLH-DSA context string", slhdsa.ErrContextTooLong)
	}
	switch params.HedgeVariant {
	case CKH_HEDGE_PREFERRED, CKH_HEDGE_REQUIRED:
		// pkg/quantum/slhdsa hedges every signature.
	case CKH_DETERMINISTIC_REQUIRED:
		if signing {
			return nil, NewPKCS11ErrorWithMessage(CKR_MECHANISM_PARAM_INVALID,
				"deterministic SLH-DSA signing is not supported")
		}
	default:
		return nil, NewPKCS11ErrorWithMessage(CKR_MECHANISM_PARAM_INVALID,
			"unknown hedge variant")
	}
	return copyBytes(params.Context), nil
}

// slhdsaOperationFor returns the SLH-DSA state a dispatch mechanism carries,
// after checking the key material against the parameter set's size, or nil for
// an ML-DSA mechanism.
func slhdsaOperationFor(mech *Mechanism, keyLen int, keySize func(slhdsa.ParameterSet) int) (*slhdsaOperation, error) {
	if mech.Type != CKM_SLH_DSA {
		return nil, nil
	}
	op, ok := mech.TypedParameter.(*slhdsaOperation)
	if !ok || op == nil {
		return nil, NewPKCS11ErrorWithMessage(CKR_MECHANISM_PARAM_INVALID,
			"unable to resolve SLH-DSA parameter set")
	}
	if keyLen != keySize(op.set) {
		return nil, NewPKCS11ErrorWithMessage(CKR_KEY_SIZE_RANGE,
			"the key is not the size its SLH-DSA parameter set defines")
	}
	return op, nil
}

// slhdsaError gives a pkg/quantum/slhdsa failure the CK_RV its cause has;
// anything it does not recognize is fallback.
func slhdsaError(fallback CK_RV, message string, err error) error {
	switch {
	case errors.Is(err, slhdsa.ErrFIPSMode):
		return NewPKCS11ErrorFull(CKR_MECHANISM_INVALID, message, err)
	case errors.Is(err, slhdsa.ErrInvalidParameterSet):
		return NewPKCS11ErrorFull(CKR_PARAMETER_SET_NOT_SUPPORTED, message, err)
	default:
		return NewPKCS11ErrorFull(fallback, message, err)
	}
}

// GenerateSLHDSAKeyPair generates an SLH-DSA key pair for one of the twelve
// FIPS 205 parameter sets. SecretKey is the encoded private key, which the
// caller must wipe.
func (qcm *QuantumCryptoManager) GenerateSLHDSAKeyPair(set slhdsa.ParameterSet) (*QuantumKeyPair, error) {
	signer, err := slhdsa.New(set)
	if err != nil {
		return nil, slhdsaError(CKR_FUNCTION_FAILED, "failed to initialize SLH-DSA", err)
	}
	defer signer.Clean()

	publicKey, err := signer.GenerateKeyPair()
	if err != nil {
		return nil, slhdsaError(CKR_FUNCTION_FAILED, "failed to generate SLH-DSA key pair", err)
	}
	secretKey, err := signer.ExportSecretKey()
	if err != nil {
		return nil, slhdsaError(CKR_FUNCTION_FAILED, "failed to export SLH-DSA private key", err)
	}

	return &QuantumKeyPair{
		PublicKey:  publicKey,
		SecretKey:  secretKey,
		KeyType:    CKK_SLH_DSA,
		Mechanism:  CKM_SLH_DSA_KEY_PAIR_GEN,
		PublicSize: len(publicKey),
		SecretSize: len(secretKey),
	}, nil
}

// signSLHDSA signs data in pure form under the operation's context string.
func (qcm *QuantumCryptoManager) signSLHDSA(op *slhdsaOperation, secretKey, data []byte) ([]byte, error) {
	signer, err := slhdsa.Create(op.set, secretKey)
	if err != nil {
		return nil, slhdsaError(CKR_KEY_HANDLE_INVALID, "failed to create SLH-DSA signer", err)
	}
	defer signer.Clean()

	signature, err := signer.Sign(data, op.context)
	if err != nil {
		return nil, slhdsaError(CKR_FUNCTION_FAILED, "SLH-DSA signing failed", err)
	}
	return signature, nil
}

// verifySLHDSA verifies a pure-form signature under the operation's context
// string.
func (qcm *QuantumCryptoManager) verifySLHDSA(op *slhdsaOperation, publicKey, data, signature []byte) error {
	verifier, err := slhdsa.ParsePublicKey(op.set, publicKey)
	if err != nil {
		return slhdsaError(CKR_KEY_HANDLE_INVALID, "failed to create SLH-DSA verifier", err)
	}
	valid, err := verifier.Verify(data, signature, op.context)
	if err != nil {
		return slhdsaError(CKR_FUNCTION_FAILED, "SLH-DSA verification error", err)
	}
	if !valid {
		return NewPKCS11Error(CKR_SIGNATURE_INVALID)
	}
	return nil
}
