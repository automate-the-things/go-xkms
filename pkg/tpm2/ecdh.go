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

package tpm2

import (
	"fmt"
	"log/slog"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/ecpoint"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ECDHZGen performs ECDH key agreement using TPM2_ECDH_ZGen command.
// This implements the TPM 2.0 specification Part 3, Commands, section 14.5.
//
// The operation computes Z = [privateKey]Q where:
//   - privateKey is the ECC private key stored in the TPM
//   - Q is the peer's public key point
//   - Z is the shared secret point
//
// Per NIST SP 800-56A, the shared secret is the X coordinate of Z.
// The caller is responsible for applying an appropriate KDF to derive
// the final key material.
//
// Parameters:
//   - keyAttrs: Key attributes identifying the TPM-resident ECC private key.
//     The key must be an ECC key with the decrypt attribute set.
//   - peerPublicKey: The peer's public key point (X, Y coordinates)
//   - backend: Storage backend for loading the key blobs
//
// Returns:
//   - The X coordinate of the shared secret point, left-padded with zeros to
//     the curve's field size
//   - An error if the operation fails
//
// Errors:
//   - store.ErrInvalidKeyAttributes if keyAttrs is nil
//   - store.ErrInvalidPublicKey if peerPublicKey is nil
//   - TPM errors if the ECDH_ZGen command fails
func (tpm *TPM2) ECDHZGen(
	keyAttrs *types.KeyAttributes,
	peerPublicKey *tpm2.TPMSECCPoint,
	backend store.KeyBackend) ([]byte, error) {

	if keyAttrs == nil {
		return nil, store.ErrInvalidKeyAttributes
	}
	if peerPublicKey == nil {
		return nil, store.ErrInvalidPublicKey
	}

	keyAttrs, end, err := tpm.lockForKey(keyAttrs)
	if err != nil {
		return nil, err
	}
	defer end()

	// Load the ECC key into the TPM
	loadResponse, err := tpm.loadKeyPairLocked(keyAttrs, nil, backend)
	if err != nil {
		tpm.logger.Error("failed to load ECC key for ECDH",
			slog.String("cn", keyAttrs.CN),
			slog.String("error", err.Error()))
		return nil, &errs.Wrapped{Msg: "failed to load key", Err: err}
	}
	defer tpm.Flush(loadResponse.ObjectHandle)

	tpm.logger.Debug("tpm: ECDHZGen - loaded key",
		slog.String("handle", fmt.Sprintf("0x%x", loadResponse.ObjectHandle)))

	// The curve fixes the length of the shared secret (see sharedSecretX).
	_, public, err := tpm.ReadHandle(loadResponse.ObjectHandle)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to read key public area", Err: err}
	}

	// Create session for key authorization through the canonical selector.
	//
	// This used to hand-roll the choice and, for any platform-policy key, call
	// PlatformPolicySession(nil) -- the PCR branch -- unconditionally. A
	// platform-policy ECDH key carrying a PIN could therefore never use it:
	// the password branch of the PolicyOR was unreachable from here, so the
	// key was usable only while the PCRs were unchanged, with no recovery.
	//
	// objectSession selects the branch from the key's own authPolicy and
	// resolves the policy pin from the backend the key's blobs live in, so
	// ECDH keys behave like every other platform-policy key.
	auth, closer, err := tpm.objectSession(keyAttrs, backend, loadResponse.ObjectHandle)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create key session", Err: err}
	}
	defer func() {
		if err := closer(); err != nil {
			tpm.logger.Error("failed to close key session", slog.String("error", err.Error()))
		}
	}()

	// The shared secret leaves the TPM encrypted under a salted session of
	// its own: the key's authorization may be a policy session, which
	// cannot carry it.
	encSession, closeEncSession, err := tpm.encryptionSession(encryptOut)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create encryption session", Err: err}
	}
	defer tpm.closeSession(closeEncSession, "ECDH_ZGen encryption")

	// Execute ECDH_ZGen command
	// Per TCG TPM 2.0 specification Part 3, section 14.5:
	// TPM2_ECDH_ZGen uses the TPM-resident private key to perform
	// an ECDH operation with the provided public key point.
	response, err := tpm2.ECDHZGen{
		KeyHandle: tpm2.AuthHandle{
			Handle: loadResponse.ObjectHandle,
			Name:   loadResponse.Name,
			Auth:   auth,
		},
		InPoint: tpm2.New2B(*peerPublicKey),
	}.Execute(tpm.transport, encSession)

	if err != nil {
		tpm.logger.Error("TPM2_ECDH_ZGen failed",
			slog.String("cn", keyAttrs.CN),
			slog.String("error", err.Error()))
		return nil, &errs.Wrapped{Msg: "ECDH_ZGen failed", Err: err}
	}

	// Extract the shared secret point
	outPoint, err := response.OutPoint.Contents()
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get output point", Err: err}
	}

	// Per NIST SP 800-56A, the shared secret is the X coordinate
	sharedSecret, err := sharedSecretX(&public, outPoint)
	if err != nil {
		return nil, err
	}

	tpm.logger.Debug("tpm: ECDHZGen - computed shared secret",
		slog.Int("length", len(sharedSecret)))

	return sharedSecret, nil
}

// sharedSecretX returns the X coordinate of point at the field size of key's
// curve. A TPM may leave leading zero bytes out of a TPM2B_ECC_PARAMETER, and
// NIST SP 800-56A takes the shared secret at the full field size: without the
// padding about one agreement in 256 gives a key the peer does not derive.
func sharedSecretX(key *tpm2.TPMTPublic, point *tpm2.TPMSECCPoint) ([]byte, error) {
	detail, err := key.Parameters.ECCDetail()
	if err != nil {
		return nil, &errs.Joined{Lead: ErrECCPublicArea, Cause: err}
	}
	size, ok := eccFieldSize(detail.CurveID)
	if !ok {
		return nil, &errs.Detail{Err: ErrECCPublicArea, Detail: fmt.Sprintf("unknown curve 0x%04x", uint16(detail.CurveID))}
	}
	x := point.X.Buffer
	// Padding would turn a missing coordinate into a secret of zeros.
	if len(x) == 0 {
		return nil, &errs.Joined{Lead: ErrECCPublicArea, Detail: "shared secret", Cause: ecpoint.ErrInvalidPoint}
	}
	if len(x) > size {
		return nil, &errs.Joined{Lead: ErrECCPublicArea, Detail: "shared secret", Cause: ecpoint.ErrCoordinateTooLong}
	}
	secret := make([]byte, size)
	copy(secret[size-len(x):], x)
	return secret, nil
}

// eccFieldSize returns the byte length of a coordinate on curve, and whether
// the curve is known. It names the short Weierstrass curves of the TCG
// Algorithm Registry (TPM_ECC_CURVE) and does not ask for an elliptic.Curve:
// a TPM can agree on a curve Go does not implement.
func eccFieldSize(curve tpm2.TPMECCCurve) (int, bool) {
	switch curve {
	case tpm2.TPMECCNistP192:
		return 24, true
	case tpm2.TPMECCNistP224:
		return 28, true
	case tpm2.TPMECCNistP256, tpm2.TPMECCBNP256, tpm2.TPMECCSM2P256, tpm2.TPMECCBrainpoolP256R1:
		return 32, true
	case tpm2.TPMECCNistP384, tpm2.TPMECCBrainpoolP384R1:
		return 48, true
	case tpm2.TPMECCBrainpoolP512R1:
		return 64, true
	case tpm2.TPMECCNistP521:
		return 66, true
	case tpm2.TPMECCBNP638:
		return 80, true
	default:
		return 0, false
	}
}
