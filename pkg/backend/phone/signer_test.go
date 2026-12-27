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

package phone

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
)

func TestPhoneSigner_Public(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	sender := &mockSender{}
	b := newTestBackend(t, sender)

	signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)

	pub := signer.Public()
	if pub == nil {
		t.Fatal("expected non-nil public key")
	}

	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected *ecdsa.PublicKey, got %T", pub)
	}
	if !ecPub.Equal(&key.PublicKey) {
		t.Error("public key does not match original")
	}
}

func TestPhoneSigner_Sign_Success(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	expectedSig := []byte("mock-signature-bytes")

	sender := &mockSender{
		sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			if req.Method != pairingproto.MethodLocalSign {
				t.Errorf("expected method %s, got %s", pairingproto.MethodLocalSign, req.Method)
			}
			return mockSuccessResponse(pairingproto.LocalSignResult{
				Signature: expectedSig,
				Algorithm: "ES256",
			}), nil
		},
	}

	b := newTestBackend(t, sender)

	signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)

	digest := []byte("data-to-sign-hash-32-bytes-long!")
	sig, err := signer.SignMessage(rand.Reader, digest, crypto.SHA256)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if string(sig) != string(expectedSig) {
		t.Errorf("expected signature %v, got %v", expectedSig, sig)
	}
}

func TestPhoneSigner_Sign_RPCError(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	sender := &mockSender{
		sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			return mockErrorResponse(pairingproto.ErrorCodeBiometricFailed, "biometric failed"), nil
		},
	}

	b := newTestBackend(t, sender)
	signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)

	_, err = signer.SignMessage(rand.Reader, []byte("digest"), crypto.SHA256)
	if !errors.Is(err, ErrSigningFailed) {
		t.Errorf("expected ErrSigningFailed, got %v", err)
	}
}

// TestPhoneSigner_Sign_KeepsPhoneRefusal proves a phone's PIN, session and
// rate-limit refusals of a signing request reach the caller: the error still
// matches ErrSigningFailed, and also the refusal's own sentinel, so the
// caller can ask for a PIN, renegotiate the session or retry later.
func TestPhoneSigner_Sign_KeepsPhoneRefusal(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	cases := []struct {
		name string
		code int
		want error
	}{
		{"key generation failed", pairingproto.ErrorCodeKeyGenerationFailed, pairingproto.ErrKeyGenerationFailed},
		{"encryption failed", pairingproto.ErrorCodeEncryptionFailed, pairingproto.ErrEncryptionFailed},
		{"strongbox unavailable", pairingproto.ErrorCodeStrongBoxUnavailable, pairingproto.ErrStrongBoxUnavailable},
		{"export failed", pairingproto.ErrorCodeExportFailed, pairingproto.ErrExportFailed},
		{"device attestation required", pairingproto.ErrorCodeDeviceAttestationRequired, pairingproto.ErrDeviceAttestationRequired},
		{"pin required", pairingproto.ErrorCodePINRequired, pairingproto.ErrPINRequired},
		{"pin incorrect", pairingproto.ErrorCodePINIncorrect, pairingproto.ErrPINIncorrect},
		{"pin locked", pairingproto.ErrorCodePINLocked, pairingproto.ErrPINLocked},
		{"session expired", pairingproto.ErrorCodeSessionExpired, pairingproto.ErrSessionExpired},
		{"rate limited", pairingproto.ErrorCodeRateLimited, pairingproto.ErrRateLimited},
		{"signing failed", pairingproto.ErrorCodeSigningFailed, pairingproto.ErrSigningFailed},
		{"vault locked", pairingproto.ErrorCodeVaultLocked, pairingproto.ErrVaultLocked},
		{"not paired", pairingproto.ErrorCodeNotPaired, pairingproto.ErrNotPaired},
		{"biometric not enrolled", pairingproto.ErrorCodeVerifyUserNotEnrolled, pairingproto.ErrUserVerificationNotEnrolled},
		{"biometric lockout", pairingproto.ErrorCodeVerifyUserLockout, pairingproto.ErrUserVerificationLockout},
		{"vault not initialized", pairingproto.ErrorCodeVaultNotInitialized, pairingproto.ErrVaultNotInitialized},
		{"vault credential rejected", pairingproto.ErrorCodeVaultCredentialRejected, pairingproto.ErrVaultCredentialRejected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &mockSender{
				sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
					return mockErrorResponse(tc.code, tc.name), nil
				},
			}
			b := newTestBackend(t, sender)
			signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)

			_, err := signer.SignMessage(rand.Reader, []byte("digest"), crypto.SHA256)
			if !errors.Is(err, ErrSigningFailed) {
				t.Errorf("expected ErrSigningFailed, got %v", err)
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("expected %v, got %v", tc.want, err)
			}
		})
	}
}

// TestPhoneSigner_Sign_ExistingCodesStaySigningFailed pins the error contract
// the codes known before the phone-only block had: a signing refusal with one
// of them is ErrSigningFailed alone, as it always was, and does not also
// match the code's own backend error.
func TestPhoneSigner_Sign_ExistingCodesStaySigningFailed(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	cases := []struct {
		name  string
		code  int
		other error
	}{
		{"key not found", pairingproto.ErrorCodeKeyNotFound, ErrKeyNotFound},
		{"user cancelled", pairingproto.ErrorCodeUserCancelled, ErrUserCancelled},
		{"biometric failed", pairingproto.ErrorCodeBiometricFailed, ErrBiometricFailed},
		{"operation timeout", pairingproto.ErrorCodeOperationTimeout, ErrOperationTimeout},
		{"attestation failed", pairingproto.ErrorCodeAttestFailed, ErrAttestationFailed},
		{"internal error", pairingproto.ErrorCodeInternalError, ErrInvalidResponse},
		{"invalid params", pairingproto.ErrorCodeInvalidParams, ErrProtocolError},
		{"unknown code", -31999, ErrProtocolError},
		// The vault-only codes the phone does not reuse (-32046 to -32053).
		{"vault invalid credential", pairingproto.ErrorCodeVaultInvalidCredential, pairingproto.ErrVaultInvalidCredential},
		{"vault factor not found", pairingproto.ErrorCodeVaultFactorNotFound, pairingproto.ErrVaultFactorNotFound},
		{"vault last factor", pairingproto.ErrorCodeVaultLastFactor, pairingproto.ErrVaultLastFactor},
		{"vault recovery factor", pairingproto.ErrorCodeVaultRecoveryFactor, pairingproto.ErrVaultRecoveryFactor},
		{"vault passkey exists", pairingproto.ErrorCodeVaultPasskeyExists, pairingproto.ErrVaultPasskeyExists},
		{"vault key exists", pairingproto.ErrorCodeVaultKeyExists, pairingproto.ErrVaultKeyExists},
		{"vault relying party mismatch", pairingproto.ErrorCodeVaultRelyingPartyMismatch, pairingproto.ErrVaultRelyingPartyMismatch},
		{"vault passkey unavailable", pairingproto.ErrorCodeVaultPasskeyUnavailable, pairingproto.ErrVaultPasskeyUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sender := &mockSender{
				sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
					return mockErrorResponse(tc.code, tc.name), nil
				},
			}
			b := newTestBackend(t, sender)
			signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)

			_, err := signer.SignMessage(rand.Reader, []byte("digest"), crypto.SHA256)
			if err != ErrSigningFailed {
				t.Errorf("expected ErrSigningFailed alone, got %v", err)
			}
			if errors.Is(err, tc.other) {
				t.Errorf("did not expect %v to match %v", err, tc.other)
			}
		})
	}
}

// TestPhoneSigner_Sign_AlgorithmMismatch checks that a phone answering an
// RS512 request with an RS256 signature is refused as an algorithm refusal,
// rather than returned for the caller to label with the algorithm it asked
// for.
func TestPhoneSigner_Sign_AlgorithmMismatch(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	for _, answered := range []string{"RS256", ""} {
		sender := &mockSender{
			sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
				return mockSuccessResponse(pairingproto.LocalSignResult{
					Signature: []byte("rs256-signature"),
					Algorithm: answered,
				}), nil
			},
		}

		b := newTestBackend(t, sender)
		signer := newPhoneSigner(b, "test-key", "RS512", &key.PublicKey)

		sig, err := signer.SignMessage(rand.Reader, make([]byte, 64), crypto.SHA512)
		if !errors.Is(err, backend.ErrInvalidAlgorithm) {
			t.Errorf("answered %q: expected backend.ErrInvalidAlgorithm, got %v", answered, err)
		}
		if sig != nil {
			t.Errorf("answered %q: expected no signature, got %q", answered, sig)
		}
	}
}

// TestPhoneSigner_Sign_DeviceRefusesAlgorithm checks that the phone's own
// unsupported-algorithm reply reaches the caller as an algorithm refusal,
// with the phone's cause still reachable.
func TestPhoneSigner_Sign_DeviceRefusesAlgorithm(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	sender := &mockSender{
		sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			return mockErrorResponse(pairingproto.ErrorCodeUnsupportedAlg, "unsupported algorithm"), nil
		},
	}

	b := newTestBackend(t, sender)
	signer := newPhoneSigner(b, "test-key", "RS512", &key.PublicKey)

	_, err = signer.SignMessage(rand.Reader, make([]byte, 64), crypto.SHA512)
	if !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Errorf("expected backend.ErrInvalidAlgorithm, got %v", err)
	}
	if !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Errorf("expected the phone's ErrUnsupportedAlgorithm to stay reachable, got %v", err)
	}
}

func TestPhoneSigner_Sign_TransportError(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	sender := &mockSender{
		sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			return nil, errors.New("connection dropped")
		},
	}

	b := newTestBackend(t, sender)
	signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)

	_, err = signer.SignMessage(rand.Reader, []byte("digest"), crypto.SHA256)
	if !errors.Is(err, ErrSigningFailed) {
		t.Errorf("expected ErrSigningFailed, got %v", err)
	}
}

func TestPhoneSigner_Sign_BackendClosed(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	sender := &mockSender{}
	b := newTestBackend(t, sender)
	signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)

	_ = b.Close()

	_, err = signer.SignMessage(rand.Reader, []byte("digest"), crypto.SHA256)
	if !errors.Is(err, ErrSigningFailed) {
		t.Errorf("expected ErrSigningFailed (wrapping ErrBackendClosed), got %v", err)
	}
}

// TestPhoneSigner_Sign_NoReplyStaysSigningFailed proves a failure before
// any phone reply (a dropped link, a timeout, a closed backend) answers
// ErrSigningFailed alone, as it did before phone refusals were kept: only
// a refusal the phone sent rides beside it.
func TestPhoneSigner_Sign_NoReplyStaysSigningFailed(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	for _, cause := range []error{context.DeadlineExceeded, pairingproto.ErrSessionExpired} {
		t.Run(cause.Error(), func(t *testing.T) {
			sender := &mockSender{
				sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
					return nil, cause
				},
			}
			b := newTestBackend(t, sender)
			signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)

			_, err := signer.SignMessage(rand.Reader, []byte("digest"), crypto.SHA256)
			if err != ErrSigningFailed {
				t.Errorf("expected bare ErrSigningFailed, got %v", err)
			}
		})
	}

	t.Run("backend closed", func(t *testing.T) {
		b := newTestBackend(t, &mockSender{})
		signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)
		_ = b.Close()

		_, err := signer.SignMessage(rand.Reader, []byte("digest"), crypto.SHA256)
		if err != ErrSigningFailed {
			t.Errorf("expected bare ErrSigningFailed, got %v", err)
		}
	})
}

// TestPhoneSigner_Sign_SenderUnsupportedAlgorithm proves an
// unsupported-algorithm error a Sender returns reaches the caller as that
// error, beside the shared backend.ErrInvalidAlgorithm, and not as a bare
// ErrSigningFailed.
func TestPhoneSigner_Sign_SenderUnsupportedAlgorithm(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	sender := &mockSender{
		sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			return nil, fmt.Errorf("transport: %w", ErrUnsupportedAlgorithm)
		},
	}
	b := newTestBackend(t, sender)
	signer := newPhoneSigner(b, "test-key", "ES256", &key.PublicKey)

	_, err = signer.SignMessage(rand.Reader, []byte("digest"), crypto.SHA256)
	if !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Errorf("expected ErrUnsupportedAlgorithm, got %v", err)
	}
	if !errors.Is(err, backend.ErrInvalidAlgorithm) {
		t.Errorf("expected backend.ErrInvalidAlgorithm, got %v", err)
	}
	if errors.Is(err, ErrSigningFailed) {
		t.Errorf("expected no ErrSigningFailed, got %v", err)
	}
}

func TestPhoneSigner_ImplementsCryptoSigner(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("failed to marshal public key: %v", err)
	}

	sender := &mockSender{
		sendFunc: func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			switch req.Method {
			case pairingproto.MethodLocalGetKeyInfo:
				return mockSuccessResponse(pairingproto.LocalGetKeyInfoResult{
					KeyInfo: pairingproto.KeyInfo{
						KeyID:     "test-key",
						Algorithm: "ES256",
					},
				}), nil
			case pairingproto.MethodLocalGetPublicKey:
				return mockSuccessResponse(pairingproto.LocalGetPublicKeyResult{
					PublicKey: pubDER,
					Algorithm: "ES256",
				}), nil
			default:
				return nil, errors.New("unexpected method")
			}
		},
	}

	b := newTestBackend(t, sender)
	attrs := ecdsaP256Attrs("test-key")

	// Verify GenerateKey returns something that implements crypto.Signer.
	privKey, err := b.GetKey(context.Background(), attrs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, ok := privKey.(crypto.Signer); !ok {
		t.Fatal("GetKey result does not implement crypto.Signer")
	}
}
