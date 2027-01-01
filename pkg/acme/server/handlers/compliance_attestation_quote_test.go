//go:build codec_json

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

package handlers

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBytesToBigInt_AllCases(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  int64
	}{
		{"zero", []byte{0}, 0},
		{"one", []byte{1}, 1},
		{"256", []byte{1, 0}, 256},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bytesToBigInt(tt.input)
			assert.Equal(t, tt.want, got.Int64())
		})
	}
}

func TestVerifyECDSAQuoteSignature_P384Curve90(t *testing.T) {
	// Test with P-384 curve (curveSize > 256)
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	quoted := []byte("test quoted data for P-384")

	// Create valid signature
	hash := sha256.Sum256(quoted)
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	require.NoError(t, err)

	// Create concatenated signature
	coordLen := 48 // P-384 has 384-bit coordinates = 48 bytes
	signature := make([]byte, coordLen*2)
	r.FillBytes(signature[:coordLen])
	s.FillBytes(signature[coordLen:])

	// Test with actual function - this will use SHA384 hash
	err = verifyECDSAQuoteSignature(quoted, 0, signature, &key.PublicKey)
	// May fail due to hash mismatch, but exercises the P-384 code path
	assert.Error(t, err) // Expected to fail since hash doesn't match
}

func TestVerifyECDSAQuoteSignature_P521Curve90(t *testing.T) {
	// Test with P-521 curve (curveSize > 384)
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)

	quoted := []byte("test quoted data for P-521")

	// Create invalid length signature to test ASN.1 fallback
	invalidSig := []byte("invalid signature data")

	err = verifyECDSAQuoteSignature(quoted, 0, invalidSig, &key.PublicKey)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid ECDSA signature length")
}

func TestVerifyECDSAQuoteSignature_ASN1Signature90(t *testing.T) {
	// Test with ASN.1 DER encoded signature
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	quoted := []byte("test quoted data for ASN.1")
	hash := sha256.Sum256(quoted)

	// Create ASN.1 DER signature
	asn1Sig, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
	require.NoError(t, err)

	// This should succeed via ASN.1 verification path
	err = verifyECDSAQuoteSignature(quoted, 0, asn1Sig, &key.PublicKey)
	assert.NoError(t, err)
}

func TestVerifyECDSAQuoteSignature_InvalidConcatenatedSignature90(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	quoted := []byte("test quoted data")

	// Create signature with correct length but invalid values
	coordLen := 32 // P-256 has 256-bit coordinates = 32 bytes
	signature := make([]byte, coordLen*2)
	for i := range signature {
		signature[i] = 0xFF // Invalid signature values
	}

	err = verifyECDSAQuoteSignature(quoted, 0, signature, &key.PublicKey)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "ECDSA signature verification failed")
}

func TestNewQuoteValidationHook_NoAttestationData90(t *testing.T) {
	hook := NewQuoteValidationHook(nil)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			ProdCaData: nil, // No attestation data
		},
	}

	// Should skip validation when no attestation data
	err := hook(ctx)
	assert.NoError(t, err)
}

func TestNewQuoteValidationHook_EmptyProdCaData90(t *testing.T) {
	hook := NewQuoteValidationHook(nil)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			ProdCaData: []byte{}, // Empty attestation data
		},
	}

	// Should skip validation when attestation data is empty
	err := hook(ctx)
	assert.NoError(t, err)
}

func TestNewQuoteValidationHook_InvalidProdCaData90(t *testing.T) {
	hook := NewQuoteValidationHook(nil)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			ProdCaData: []byte("invalid data that cannot be unpacked"),
		},
	}

	// Should return error for invalid attestation data
	err := hook(ctx)
	assert.Error(t, err)
	_, ok := err.(*AttestationError)
	assert.True(t, ok)
}

func TestBytesToBigInt90(t *testing.T) {
	// Test with known value
	bytes := []byte{0x01, 0x02, 0x03}
	result := bytesToBigInt(bytes)

	expected := big.NewInt(0x010203)
	assert.Equal(t, 0, result.Cmp(expected))
}

func TestBytesToBigInt_Empty90(t *testing.T) {
	bytes := []byte{}
	result := bytesToBigInt(bytes)

	assert.Equal(t, 0, result.Cmp(big.NewInt(0)))
}

// TestParseTPMSignatureRSAPSSGap tests parseTPMSignature with RSA-PSS algorithm
func TestParseTPMSignatureRSAPSSGap(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgRSAPSS)   // RSAPSS algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash
	binary.Write(&buf, binary.BigEndian, uint16(4))      // sig size
	buf.Write([]byte{0x01, 0x02, 0x03, 0x04})            // signature data

	alg, sigData, err := parseTPMSignature(buf.Bytes())
	assert.NoError(t, err)
	assert.Equal(t, TPMAlgRSAPSS, alg)
	assert.Equal(t, []byte{0x01, 0x02, 0x03, 0x04}, sigData)
}

// TestParseTPMSignatureECDSATruncatedR tests ECDSA with truncated R parameter
func TestParseTPMSignatureECDSATruncatedRGap(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgECDSA)    // ECDSA algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash

	// R parameter truncated - claims 100 bytes but not enough data
	binary.Write(&buf, binary.BigEndian, uint16(100)) // R size

	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidQuoteStructure, err)
}

// TestNewQuoteValidationHookNilTCGDataPush tests hook with nil TCGData
func TestNewQuoteValidationHookNilTCGDataPush(t *testing.T) {
	hook := NewQuoteValidationHook(nil)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData:  nil, // Nil TCG data
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip when TCGData is nil
}

// TestQuoteValidationErrorErrorStr tests QuoteValidationError.Error method
func TestQuoteValidationErrorErrorStr(t *testing.T) {
	err := &QuoteValidationError{Reason: "test reason"}
	errStr := err.Error()
	assert.Contains(t, errStr, "test reason")
}

// TestParseTPMSignatureInvalidECDSA tests parseTPMSignature with truncated ECDSA signature
func TestParseTPMSignatureInvalidECDSA(t *testing.T) {
	// Create truncated ECDSA signature
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgECDSA)    // sig algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x0004)) // hash
	// Missing R and S data
	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidQuoteStructure, err)
}

// TestParseTPMSignatureInvalidRSA tests parseTPMSignature with truncated RSA signature
func TestParseTPMSignatureInvalidRSA(t *testing.T) {
	// Create truncated RSA signature
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgRSASSA)   // sig algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // hash
	// Missing signature data
	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
}

// TestParseTPMSignatureUnknownAlgorithm tests parseTPMSignature with unknown algorithm
func TestParseTPMSignatureUnknownAlgorithm(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, uint16(0xFFFF)) // Unknown algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x0004)) // Some hash

	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidQuoteStructure, err)
}

// TestNewQuoteValidationHookNonTCGCSR tests that the hook skips non-TCG enrollments
func TestNewQuoteValidationHookNonTCGCSR(t *testing.T) {
	hook := NewQuoteValidationHook(nil)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: false,
		TCGData:  nil,
	}

	err := hook(ctx)
	assert.NoError(t, err)
}

// TestNewQuoteValidationHookEmptyProdCaData tests hook with empty ProdCaData
func TestNewQuoteValidationHookEmptyProdCaData(t *testing.T) {
	hook := NewQuoteValidationHook(nil)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			ProdCaData: nil, // Empty
		},
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip validation
}

// TestQuoteValidationErrorIs tests QuoteValidationError.Is method
func TestQuoteValidationErrorIs(t *testing.T) {
	err := &QuoteValidationError{Reason: "test error"}

	assert.True(t, err.Is(ErrQuoteInvalid))
	assert.False(t, err.Is(ErrEventLogParsingFailed))
}

// TestParseTPMSignatureValidRSA tests parseTPMSignature with valid RSA signature
func TestParseTPMSignatureValidRSA(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgRSASSA)   // RSASSA algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash
	binary.Write(&buf, binary.BigEndian, uint16(4))      // sig size
	buf.Write([]byte{0x01, 0x02, 0x03, 0x04})            // signature data

	alg, sigData, err := parseTPMSignature(buf.Bytes())
	assert.NoError(t, err)
	assert.Equal(t, TPMAlgRSASSA, alg)
	assert.Equal(t, []byte{0x01, 0x02, 0x03, 0x04}, sigData)
}

// TestParseTPMSignatureValidECDSA tests parseTPMSignature with valid ECDSA signature
func TestParseTPMSignatureValidECDSA(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgECDSA)    // ECDSA algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash

	// R parameter
	binary.Write(&buf, binary.BigEndian, uint16(2)) // R size
	buf.Write([]byte{0x01, 0x02})                   // R data

	// S parameter
	binary.Write(&buf, binary.BigEndian, uint16(2)) // S size
	buf.Write([]byte{0x03, 0x04})                   // S data

	alg, sigData, err := parseTPMSignature(buf.Bytes())
	assert.NoError(t, err)
	assert.Equal(t, TPMAlgECDSA, alg)
	assert.Equal(t, []byte{0x01, 0x02, 0x03, 0x04}, sigData)
}

// TestParseTPMSignatureTruncatedRSASigSize tests RSA with truncated signature size
func TestParseTPMSignatureTruncatedRSASigSize(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgRSASSA)   // RSASSA algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash
	binary.Write(&buf, binary.BigEndian, uint16(100))    // sig size claims 100 bytes
	buf.Write([]byte{0x01, 0x02})                        // but only 2 bytes provided

	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidQuoteStructure, err)
}

// TestParseTPMSignatureECDSATruncatedS tests ECDSA with truncated S parameter
func TestParseTPMSignatureECDSATruncatedS(t *testing.T) {
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, TPMAlgECDSA)    // ECDSA algorithm
	binary.Write(&buf, binary.BigEndian, uint16(0x000B)) // SHA256 hash

	// R parameter
	binary.Write(&buf, binary.BigEndian, uint16(2)) // R size
	buf.Write([]byte{0x01, 0x02})                   // R data

	// S parameter truncated
	binary.Write(&buf, binary.BigEndian, uint16(100)) // S size claims 100 bytes
	buf.Write([]byte{0x03})                           // but only 1 byte provided

	_, _, err := parseTPMSignature(buf.Bytes())
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidQuoteStructure, err)
}

// TestNewQuoteValidationHookNonTCGCSRPush tests quote validation hook for non-TCG CSR
func TestNewQuoteValidationHookNonTCGCSRPush(t *testing.T) {
	hook := NewQuoteValidationHook(nil)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: false, // Not a TCG CSR
		TCGData:  nil,
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip for non-TCG CSR
}

// TestNewQuoteValidationHookEmptyProdCaDataPush tests quote validation hook with empty ProdCaData
func TestNewQuoteValidationHookEmptyProdCaDataPush(t *testing.T) {
	hook := NewQuoteValidationHook(nil)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			ProdCaData: nil, // Empty ProdCaData
		},
	}

	err := hook(ctx)
	assert.NoError(t, err) // Should skip when no ProdCaData
}

func TestQuoteValidationErrorCoverage(t *testing.T) {
	err := &QuoteValidationError{
		Reason: "test reason",
	}

	assert.Contains(t, err.Error(), "test reason")
	assert.True(t, errors.Is(err, ErrQuoteInvalid))
}

func TestBytesToBigIntCoverage(t *testing.T) {
	result := bytesToBigInt([]byte{0x01, 0x02, 0x03})
	expected := big.NewInt(0x010203)
	assert.Equal(t, 0, result.Cmp(expected))
}

func TestVerifyRSAQuoteSignatureCoverage(t *testing.T) {
	// Generate RSA key
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	quoted := []byte("test quoted data")

	t.Run("invalid PKCS1v15 signature", func(t *testing.T) {
		err := verifyRSAQuoteSignature(quoted, TPMAlgRSASSA, []byte("invalid"), &rsaKey.PublicKey)
		assert.Error(t, err)
	})

	t.Run("invalid PSS signature", func(t *testing.T) {
		err := verifyRSAQuoteSignature(quoted, TPMAlgRSAPSS, []byte("invalid"), &rsaKey.PublicKey)
		assert.Error(t, err)
	})
}

func TestVerifyECDSAQuoteSignatureCoverage(t *testing.T) {
	t.Run("P-256 curve", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		quoted := []byte("test quoted data")

		// Invalid signature
		err = verifyECDSAQuoteSignature(quoted, 0, []byte("invalid"), &key.PublicKey)
		assert.Error(t, err)
	})

	t.Run("P-384 curve", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)

		quoted := []byte("test quoted data")
		err = verifyECDSAQuoteSignature(quoted, 0, []byte("invalid"), &key.PublicKey)
		assert.Error(t, err)
	})

	t.Run("P-521 curve", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		require.NoError(t, err)

		quoted := []byte("test quoted data")
		err = verifyECDSAQuoteSignature(quoted, 0, []byte("invalid"), &key.PublicKey)
		assert.Error(t, err)
	})
}

func TestParseTPMSignature_Handlers90(t *testing.T) {
	t.Run("RSA signature", func(t *testing.T) {
		buf := make([]byte, 0, 100)
		// Signature algorithm (2 bytes big-endian)
		sigAlg := make([]byte, 2)
		binary.BigEndian.PutUint16(sigAlg, TPMAlgRSASSA)
		buf = append(buf, sigAlg...)

		// Hash algorithm (2 bytes)
		hashAlg := make([]byte, 2)
		binary.BigEndian.PutUint16(hashAlg, TCGAlgSHA256)
		buf = append(buf, hashAlg...)

		// Signature size (2 bytes)
		sigSize := make([]byte, 2)
		binary.BigEndian.PutUint16(sigSize, 32)
		buf = append(buf, sigSize...)

		// Signature data
		sig := make([]byte, 32)
		buf = append(buf, sig...)

		alg, sigData, err := parseTPMSignature(buf)
		assert.NoError(t, err)
		assert.Equal(t, TPMAlgRSASSA, alg)
		assert.Len(t, sigData, 32)
	})

	t.Run("ECDSA signature", func(t *testing.T) {
		buf := make([]byte, 0, 100)
		// Signature algorithm
		sigAlg := make([]byte, 2)
		binary.BigEndian.PutUint16(sigAlg, TPMAlgECDSA)
		buf = append(buf, sigAlg...)

		// Hash algorithm
		hashAlg := make([]byte, 2)
		binary.BigEndian.PutUint16(hashAlg, TCGAlgSHA256)
		buf = append(buf, hashAlg...)

		// R size and value
		rSize := make([]byte, 2)
		binary.BigEndian.PutUint16(rSize, 32)
		buf = append(buf, rSize...)
		rBytes := make([]byte, 32)
		buf = append(buf, rBytes...)

		// S size and value
		sSize := make([]byte, 2)
		binary.BigEndian.PutUint16(sSize, 32)
		buf = append(buf, sSize...)
		sBytes := make([]byte, 32)
		buf = append(buf, sBytes...)

		alg, sigData, err := parseTPMSignature(buf)
		assert.NoError(t, err)
		assert.Equal(t, TPMAlgECDSA, alg)
		assert.Len(t, sigData, 64)
	})

	t.Run("too short", func(t *testing.T) {
		buf := make([]byte, 2)
		_, _, err := parseTPMSignature(buf)
		assert.Error(t, err)
	})

	t.Run("unsupported algorithm", func(t *testing.T) {
		buf := make([]byte, 4)
		binary.BigEndian.PutUint16(buf, 0xFFFF) // Unknown algorithm
		_, _, err := parseTPMSignature(buf)
		assert.Error(t, err)
	})

	t.Run("RSA too short", func(t *testing.T) {
		buf := make([]byte, 5) // Need at least 6 for RSA
		binary.BigEndian.PutUint16(buf, TPMAlgRSASSA)
		_, _, err := parseTPMSignature(buf)
		assert.Error(t, err)
	})

	t.Run("RSA signature data too short", func(t *testing.T) {
		buf := make([]byte, 8)
		binary.BigEndian.PutUint16(buf, TPMAlgRSASSA)
		binary.BigEndian.PutUint16(buf[2:], TCGAlgSHA256)
		binary.BigEndian.PutUint16(buf[4:], 100) // Claim 100 bytes
		// But only have 2 more bytes
		_, _, err := parseTPMSignature(buf)
		assert.Error(t, err)
	})

	t.Run("ECDSA R too short", func(t *testing.T) {
		buf := make([]byte, 8)
		binary.BigEndian.PutUint16(buf, TPMAlgECDSA)
		binary.BigEndian.PutUint16(buf[2:], TCGAlgSHA256)
		binary.BigEndian.PutUint16(buf[4:], 100) // R claims 100 bytes
		// Not enough data
		_, _, err := parseTPMSignature(buf)
		assert.Error(t, err)
	})

	t.Run("ECDSA S too short", func(t *testing.T) {
		buf := make([]byte, 0, 50)
		sigAlg := make([]byte, 2)
		binary.BigEndian.PutUint16(sigAlg, TPMAlgECDSA)
		buf = append(buf, sigAlg...)

		hashAlg := make([]byte, 2)
		buf = append(buf, hashAlg...)

		// R size and value (small)
		rSize := make([]byte, 2)
		binary.BigEndian.PutUint16(rSize, 2)
		buf = append(buf, rSize...)
		buf = append(buf, 0x01, 0x02)

		// S size claims large
		sSize := make([]byte, 2)
		binary.BigEndian.PutUint16(sSize, 100)
		buf = append(buf, sSize...)
		// No S data

		_, _, err := parseTPMSignature(buf)
		assert.Error(t, err)
	})
}

func TestParseRawPublicKey_Handlers90(t *testing.T) {
	t.Run("RSA PKCS1 public key", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		der := x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)

		key, err := parseRawPublicKey(der)
		assert.NoError(t, err)
		assert.NotNil(t, key)
	})

	t.Run("from certificate", func(t *testing.T) {
		// Create a self-signed cert
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(time.Hour),
		}

		certDER, err := x509.CreateCertificate(rand.Reader, template, template, &ecKey.PublicKey, ecKey)
		require.NoError(t, err)

		key, err := parseRawPublicKey(certDER)
		assert.NoError(t, err)
		assert.NotNil(t, key)
	})

	t.Run("invalid data", func(t *testing.T) {
		key, err := parseRawPublicKey([]byte("not a key"))
		assert.Error(t, err)
		assert.Nil(t, key)
	})
}

func TestNewQuoteValidationHook_Handlers90(t *testing.T) {
	t.Run("non-TCG enrollment skipped", func(t *testing.T) {
		hook := NewQuoteValidationHook([]byte("nonce"))
		err := hook(&PreIssuanceHookContext{
			IsTCGCSR: false,
		})
		assert.NoError(t, err)
	})

	t.Run("no prodcadata skipped", func(t *testing.T) {
		hook := NewQuoteValidationHook([]byte("nonce"))
		err := hook(&PreIssuanceHookContext{
			IsTCGCSR: true,
			TCGData: &TCGEnrollmentData{
				ProdCaData: nil,
			},
		})
		assert.NoError(t, err)
	})
}

func TestVerifyQuoteSignature_Handlers90(t *testing.T) {
	t.Run("empty quoted data", func(t *testing.T) {
		ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		err := verifyQuoteSignature(nil, []byte("sig"), &ecKey.PublicKey)
		assert.Error(t, err)
	})

	t.Run("empty signature", func(t *testing.T) {
		ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		err := verifyQuoteSignature([]byte("quoted"), nil, &ecKey.PublicKey)
		assert.Error(t, err)
	})

	t.Run("unsupported key type", func(t *testing.T) {
		err := verifyQuoteSignature([]byte("quoted"), []byte("sig"), "not a key")
		assert.Error(t, err)
	})
}

func TestParseTPMSignature_TPMCoverage(t *testing.T) {
	t.Run("returns error for data too short", func(t *testing.T) {
		_, _, err := parseTPMSignature([]byte{0x00, 0x14, 0x00})
		assert.ErrorIs(t, err, ErrInvalidQuoteStructure)
	})

	t.Run("parses RSASSA signature", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint16(TPMAlgRSASSA)) // sigAlg
		_ = binary.Write(&buf, binary.BigEndian, uint16(0x000B))       // hash (SHA-256)
		_ = binary.Write(&buf, binary.BigEndian, uint16(4))            // sig size
		buf.Write([]byte{0x01, 0x02, 0x03, 0x04})                      // signature

		alg, sig, _ := parseTPMSignature(buf.Bytes())
		assert.Equal(t, uint16(TPMAlgRSASSA), alg)
		assert.Equal(t, []byte{0x01, 0x02, 0x03, 0x04}, sig)
	})

	t.Run("parses RSAPSS signature", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint16(TPMAlgRSAPSS)) // sigAlg
		_ = binary.Write(&buf, binary.BigEndian, uint16(0x000B))       // hash
		_ = binary.Write(&buf, binary.BigEndian, uint16(8))            // sig size
		buf.Write(make([]byte, 8))                                     // signature

		alg, sig, _ := parseTPMSignature(buf.Bytes())
		assert.Equal(t, uint16(TPMAlgRSAPSS), alg)
		assert.Len(t, sig, 8)
	})

	t.Run("returns error for truncated RSA signature", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint16(TPMAlgRSASSA)) // sigAlg
		_ = binary.Write(&buf, binary.BigEndian, uint16(0x000B))       // hash
		_ = binary.Write(&buf, binary.BigEndian, uint16(100))          // says 100 bytes
		buf.Write(make([]byte, 10))                                    // only 10 bytes

		_, _, err := parseTPMSignature(buf.Bytes())
		assert.ErrorIs(t, err, ErrInvalidQuoteStructure)
	})

	t.Run("parses ECDSA signature", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint16(TPMAlgECDSA)) // sigAlg
		_ = binary.Write(&buf, binary.BigEndian, uint16(0x000B))      // hash
		_ = binary.Write(&buf, binary.BigEndian, uint16(32))          // R size
		buf.Write(make([]byte, 32))                                   // R
		_ = binary.Write(&buf, binary.BigEndian, uint16(32))          // S size
		buf.Write(make([]byte, 32))                                   // S

		alg, sig, _ := parseTPMSignature(buf.Bytes())
		assert.Equal(t, uint16(TPMAlgECDSA), alg)
		assert.Len(t, sig, 64) // R + S
	})

	t.Run("returns error for truncated ECDSA R value", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint16(TPMAlgECDSA)) // sigAlg
		_ = binary.Write(&buf, binary.BigEndian, uint16(0x000B))      // hash
		_ = binary.Write(&buf, binary.BigEndian, uint16(32))          // R size
		buf.Write(make([]byte, 10))                                   // Only 10 bytes

		_, _, err := parseTPMSignature(buf.Bytes())
		assert.ErrorIs(t, err, ErrInvalidQuoteStructure)
	})

	t.Run("returns error for truncated ECDSA S value", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint16(TPMAlgECDSA)) // sigAlg
		_ = binary.Write(&buf, binary.BigEndian, uint16(0x000B))      // hash
		_ = binary.Write(&buf, binary.BigEndian, uint16(32))          // R size
		buf.Write(make([]byte, 32))                                   // R (full)
		_ = binary.Write(&buf, binary.BigEndian, uint16(32))          // S size
		buf.Write(make([]byte, 10))                                   // S (truncated)

		_, _, err := parseTPMSignature(buf.Bytes())
		assert.ErrorIs(t, err, ErrInvalidQuoteStructure)
	})

	t.Run("returns error for unknown algorithm", func(t *testing.T) {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.BigEndian, uint16(0x9999)) // Unknown
		buf.Write(make([]byte, 10))

		_, _, err := parseTPMSignature(buf.Bytes())
		assert.ErrorIs(t, err, ErrInvalidQuoteStructure)
	})
}

func TestVerifyRSAQuoteSignature_TPMCoverage(t *testing.T) {
	t.Run("verifies valid PKCS1v15 signature", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		quoted := []byte("test quote data")
		hash := sha256.Sum256(quoted)
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		require.NoError(t, err)

		err = verifyRSAQuoteSignature(quoted, 0, signature, &key.PublicKey)
		assert.NoError(t, err)
	})

	t.Run("verifies valid PSS signature", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		quoted := []byte("test quote data")
		hash := sha256.Sum256(quoted)
		signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, hash[:], &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthAuto,
		})
		require.NoError(t, err)

		err = verifyRSAQuoteSignature(quoted, TPMAlgRSAPSS, signature, &key.PublicKey)
		assert.NoError(t, err)
	})

	t.Run("returns error for invalid signature", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		quoted := []byte("test quote data")
		invalidSig := []byte("invalid signature")

		err = verifyRSAQuoteSignature(quoted, 0, invalidSig, &key.PublicKey)
		assert.Error(t, err)
		var quoteErr *QuoteValidationError
		assert.True(t, errors.As(err, &quoteErr))
	})

	t.Run("returns error for tampered data", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		quoted := []byte("test quote data")
		hash := sha256.Sum256(quoted)
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		require.NoError(t, err)

		// Tamper with the data
		tamperedQuote := []byte("tampered quote data")

		err = verifyRSAQuoteSignature(tamperedQuote, 0, signature, &key.PublicKey)
		assert.Error(t, err)
	})
}

func TestVerifyECDSAQuoteSignature_TPMCoverage(t *testing.T) {
	t.Run("verifies valid P-256 signature with ASN.1 encoding", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		quoted := []byte("test quote data")
		hash := sha256.Sum256(quoted)
		signature, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
		require.NoError(t, err)

		err = verifyECDSAQuoteSignature(quoted, 0, signature, &key.PublicKey)
		assert.NoError(t, err)
	})

	t.Run("verifies valid P-384 signature with ASN.1 encoding", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)

		quoted := []byte("test quote data")
		hash := sha512.Sum384(quoted)
		signature, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
		require.NoError(t, err)

		err = verifyECDSAQuoteSignature(quoted, 0, signature, &key.PublicKey)
		assert.NoError(t, err)
	})

	t.Run("verifies valid P-521 signature with ASN.1 encoding", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		require.NoError(t, err)

		quoted := []byte("test quote data")
		hash := sha512.Sum512(quoted)
		signature, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
		require.NoError(t, err)

		err = verifyECDSAQuoteSignature(quoted, 0, signature, &key.PublicKey)
		assert.NoError(t, err)
	})

	t.Run("returns error for invalid signature", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		quoted := []byte("test quote data")
		invalidSig := []byte("invalid signature")

		err = verifyECDSAQuoteSignature(quoted, 0, invalidSig, &key.PublicKey)
		assert.Error(t, err)
		var quoteErr *QuoteValidationError
		assert.True(t, errors.As(err, &quoteErr))
	})

	t.Run("returns error for wrong length concatenated signature", func(t *testing.T) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		quoted := []byte("test quote data")
		// Create wrong-length concatenated signature
		wrongSig := make([]byte, 65) // Should be 64 for P-256

		err = verifyECDSAQuoteSignature(quoted, 0, wrongSig, &key.PublicKey)
		assert.Error(t, err)
	})
}

func TestParseRawPublicKey_TPMCoverage(t *testing.T) {
	t.Run("returns error for invalid data", func(t *testing.T) {
		_, err := parseRawPublicKey([]byte("invalid key data"))
		assert.Error(t, err)
		assert.ErrorIs(t, err, ErrUnsupportedKeyType)
	})

	t.Run("parses PKCS1 RSA public key", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		pkcs1Bytes := x509.MarshalPKCS1PublicKey(&key.PublicKey)

		parsedKey, err := parseRawPublicKey(pkcs1Bytes)
		require.NoError(t, err)

		rsaKey, ok := parsedKey.(*rsa.PublicKey)
		assert.True(t, ok)
		assert.Equal(t, key.N, rsaKey.N)
		assert.Equal(t, key.E, rsaKey.E)
	})

	t.Run("parses public key from certificate", func(t *testing.T) {
		// Create a self-signed certificate
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)

		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
		}

		certBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		require.NoError(t, err)

		parsedKey, err := parseRawPublicKey(certBytes)
		require.NoError(t, err)

		ecKey, ok := parsedKey.(*ecdsa.PublicKey)
		assert.True(t, ok)
		assert.Equal(t, &key.PublicKey, ecKey,
			"the parsed key must equal the certificate's public key")
	})
}

func TestVerifyQuoteSignature_TPMCoverage(t *testing.T) {
	t.Run("returns error for empty quoted data", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		err = verifyQuoteSignature(nil, []byte("sig"), &key.PublicKey)
		assert.Error(t, err)
		var quoteErr *QuoteValidationError
		assert.True(t, errors.As(err, &quoteErr))
		assert.Contains(t, quoteErr.Reason, "missing quoted data")
	})

	t.Run("returns error for empty signature", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		err = verifyQuoteSignature([]byte("quoted"), nil, &key.PublicKey)
		assert.Error(t, err)
		var quoteErr *QuoteValidationError
		assert.True(t, errors.As(err, &quoteErr))
		assert.Contains(t, quoteErr.Reason, "missing quoted data or signature")
	})

	t.Run("returns error for unsupported key type", func(t *testing.T) {
		type unsupportedKey struct{}

		err := verifyQuoteSignature([]byte("quoted"), []byte("sig"), unsupportedKey{})
		assert.Error(t, err)
		var quoteErr *QuoteValidationError
		assert.True(t, errors.As(err, &quoteErr))
		assert.Contains(t, quoteErr.Reason, "unsupported public key type")
	})

	t.Run("uses raw signature when TPM signature parsing fails", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		quoted := []byte("test quote data")
		hash := sha256.Sum256(quoted)
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		require.NoError(t, err)

		// Pass raw signature (not wrapped in TPMT_SIGNATURE)
		err = verifyQuoteSignature(quoted, signature, &key.PublicKey)
		assert.NoError(t, err)
	})
}
