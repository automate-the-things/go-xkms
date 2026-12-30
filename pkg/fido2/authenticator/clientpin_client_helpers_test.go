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

package authenticator

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"

	"github.com/fxamacker/cbor/v2"
)

// The helpers below play the client (platform) side of the clientPIN protocols.

// generatePlatformKeyAgreement generates a platform ECDH key pair and returns
// the COSE public key and the derived shared secret with the authenticator
// using PIN protocol 1 (SHA-256 key derivation).
func (a *Authenticator) generatePlatformKeyAgreement() (platformCOSE []byte, sharedSecret []byte, err error) {
	// Generate platform ECDH key pair.
	platformPrivKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	// Encode platform public key as COSE.
	pubBytes := platformPrivKey.PublicKey().Bytes()
	xBytes := pubBytes[1:33]
	yBytes := pubBytes[33:65]

	coseKey := map[int]interface{}{
		coseKeyLabelKty: COSEKeyTypeEC2,
		coseKeyLabelAlg: COSEAlgECDHESHKDF256,
		coseKeyLabelCrv: COSECurveP256,
		coseKeyLabelX:   xBytes,
		coseKeyLabelY:   yBytes,
	}

	platformCOSE, err = cbor.Marshal(coseKey)
	if err != nil {
		return nil, nil, err
	}

	// Get authenticator's public key for ECDH.
	if a.pinState.protocol == nil {
		return nil, nil, ErrMissingKeyAgreement
	}

	authCOSE := a.pinState.protocol.publicKeyCOSE

	authXBytes := authCOSE[coseKeyLabelX].([]byte)
	authYBytes := authCOSE[coseKeyLabelY].([]byte)

	authPubBytes := make([]byte, 65)
	authPubBytes[0] = 0x04
	copy(authPubBytes[1:33], padCoordinate(authXBytes, 32))
	copy(authPubBytes[33:65], padCoordinate(authYBytes, 32))

	authPubKey, err := ecdh.P256().NewPublicKey(authPubBytes)
	if err != nil {
		return nil, nil, err
	}

	// Derive shared secret (V1: SHA-256 of raw ECDH output).
	rawSecret, err := platformPrivKey.ECDH(authPubKey)
	if err != nil {
		return nil, nil, err
	}

	hash := sha256.Sum256(rawSecret)
	return platformCOSE, hash[:], nil
}

// generatePlatformKeyAgreementV2 generates a platform ECDH key pair and returns
// the COSE public key and the HKDF-derived hmacKey and aesKey using PIN protocol 2.
func (a *Authenticator) generatePlatformKeyAgreementV2() (platformCOSE []byte, hmacKey []byte, aesKey []byte, err error) {
	// Generate platform ECDH key pair.
	platformPrivKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}

	// Encode platform public key as COSE.
	pubBytes := platformPrivKey.PublicKey().Bytes()
	xBytes := pubBytes[1:33]
	yBytes := pubBytes[33:65]

	coseKey := map[int]interface{}{
		coseKeyLabelKty: COSEKeyTypeEC2,
		coseKeyLabelAlg: COSEAlgECDHESHKDF256,
		coseKeyLabelCrv: COSECurveP256,
		coseKeyLabelX:   xBytes,
		coseKeyLabelY:   yBytes,
	}

	platformCOSE, err = cbor.Marshal(coseKey)
	if err != nil {
		return nil, nil, nil, err
	}

	// Get authenticator's public key for ECDH.
	if a.pinState.protocol == nil {
		return nil, nil, nil, ErrMissingKeyAgreement
	}

	authCOSE := a.pinState.protocol.publicKeyCOSE

	authXBytes := authCOSE[coseKeyLabelX].([]byte)
	authYBytes := authCOSE[coseKeyLabelY].([]byte)

	authPubBytes := make([]byte, 65)
	authPubBytes[0] = 0x04
	copy(authPubBytes[1:33], padCoordinate(authXBytes, 32))
	copy(authPubBytes[33:65], padCoordinate(authYBytes, 32))

	authPubKey, err := ecdh.P256().NewPublicKey(authPubBytes)
	if err != nil {
		return nil, nil, nil, err
	}

	// Derive raw ECDH shared secret.
	rawSecret, err := platformPrivKey.ECDH(authPubKey)
	if err != nil {
		return nil, nil, nil, err
	}

	// V2 kdf: raw ECDH x-coordinate directly into HKDF-SHA-256 (no SHA-256 pre-hash).
	// Reference: CTAP2.1 §6.5.6, python-fido2 reference implementation.
	hmacKey, err = hkdfDerive(rawSecret, "CTAP2 HMAC key")
	if err != nil {
		return nil, nil, nil, err
	}

	aesKey, err = hkdfDerive(rawSecret, "CTAP2 AES key")
	if err != nil {
		return nil, nil, nil, err
	}

	return platformCOSE, hmacKey, aesKey, nil
}

// encryptNewPIN encrypts a new PIN using the shared secret (V1).
// This simulates what a client would send for SetPIN/ChangePIN.
func encryptNewPIN(sharedSecret []byte, pin string) ([]byte, []byte, error) {
	// Pad PIN to 64 bytes.
	paddedPIN := make([]byte, EncryptedPINMinLength)
	copy(paddedPIN, pin)

	// Encrypt with AES-256-CBC, zero IV.
	block, err := aes.NewCipher(sharedSecret)
	if err != nil {
		return nil, nil, err
	}

	iv := make([]byte, AESBlockSize)
	mode := cipher.NewCBCEncrypter(block, iv)

	encryptedPIN := make([]byte, len(paddedPIN))
	mode.CryptBlocks(encryptedPIN, paddedPIN)

	// Generate pinUvAuthParam: HMAC-SHA-256(sharedSecret, newPinEnc)[:16].
	mac := hmac.New(sha256.New, sharedSecret)
	mac.Write(encryptedPIN)
	authParam := mac.Sum(nil)[:PINAuthSizeV1]

	return encryptedPIN, authParam, nil
}

// encryptNewPINV2 encrypts a new PIN using V2 protocol (random IV, full 32-byte HMAC).
// This simulates what a client would send for SetPIN/ChangePIN with protocol 2.
func encryptNewPINV2(hmacKey, aesKey []byte, pin string) ([]byte, []byte, error) {
	// Pad PIN to 64 bytes.
	paddedPIN := make([]byte, EncryptedPINMinLength)
	copy(paddedPIN, pin)

	// Generate random IV.
	iv := make([]byte, AESBlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, ErrCryptoError
	}

	// Encrypt with AES-256-CBC using random IV.
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, nil, ErrCryptoError
	}
	mode := cipher.NewCBCEncrypter(block, iv)
	ciphertext := make([]byte, len(paddedPIN))
	mode.CryptBlocks(ciphertext, paddedPIN)

	// Prepend IV to ciphertext. Explicit buffer rather than append(iv, ...):
	// iv is currently make()d at exactly AESBlockSize so append would
	// reallocate anyway, but that is a property of this function's allocation
	// rather than of the operation, and it stops being true the moment iv is
	// sliced from a larger buffer.
	encryptedPIN := make([]byte, 0, len(iv)+len(ciphertext))
	encryptedPIN = append(encryptedPIN, iv...)
	encryptedPIN = append(encryptedPIN, ciphertext...)

	// Full 32-byte HMAC.
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write(encryptedPIN)
	authParam := mac.Sum(nil)

	return encryptedPIN, authParam, nil
}

// encryptPINHash encrypts a PIN hash using the shared secret (V1).
// This simulates what a client would send for ChangePIN/GetPINToken.
func encryptPINHash(sharedSecret []byte, pin string) ([]byte, error) {
	pinHash := sha256.Sum256([]byte(pin))

	// Encrypt first 16 bytes of PIN hash with AES-256-CBC, zero IV.
	block, err := aes.NewCipher(sharedSecret)
	if err != nil {
		return nil, err
	}

	iv := make([]byte, AESBlockSize)
	mode := cipher.NewCBCEncrypter(block, iv)

	encrypted := make([]byte, PINHashSize)
	mode.CryptBlocks(encrypted, pinHash[:PINHashSize])

	return encrypted, nil
}

// encryptPINHashV2 encrypts a PIN hash using V2 protocol (random IV).
// This simulates what a client would send for ChangePIN/GetPINToken with protocol 2.
func encryptPINHashV2(aesKey []byte, pin string) ([]byte, error) {
	pinHash := sha256.Sum256([]byte(pin))

	// Generate random IV.
	iv := make([]byte, AESBlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, ErrCryptoError
	}

	// Encrypt first 16 bytes of PIN hash with AES-256-CBC using random IV.
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, ErrCryptoError
	}
	mode := cipher.NewCBCEncrypter(block, iv)
	encrypted := make([]byte, PINHashSize)
	mode.CryptBlocks(encrypted, pinHash[:PINHashSize])

	// Prepend IV to ciphertext.
	return append(iv, encrypted...), nil
}

// ecdsaPublicKeyToCOSE converts an ECDSA public key to COSE format, with the
// curve the key is on and whatever algorithm the caller names.
func ecdsaPublicKeyToCOSE(pub *ecdsa.PublicKey, algorithm int) ([]byte, error) {
	curve := COSECurveP256
	coordSize := 32

	switch pub.Curve {
	case elliptic.P384():
		curve = COSECurveP384
		coordSize = 48
	case elliptic.P521():
		curve = COSECurveP521
		coordSize = 66
	}

	return cbor.Marshal(encodeEC2Key(pub, algorithm, curve, coordSize))
}
