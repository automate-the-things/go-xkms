//go:build tpm_simulator

package tpm2

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"sync"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tpmBackedPassword seals pin on h's TPM and returns the password that
// unseals it there on every read.
func tpmBackedPassword(t *testing.T, h *simHarness, cn, pin string) types.Password {
	t.Helper()
	source := sealedKeyAttrs(t, h, cn, false, mustPassword(t, []byte("source-pin")))
	source.SealData = types.NewSealData([]byte(pin))
	_, err := h.TPM.SealKey(source, h.Backend, true)
	require.NoError(t, err)

	password := NewPlatformPassword(h.Logger, h.TPM,
		sealedKeyAttrs(t, h, cn, false, mustPassword(t, []byte("source-pin"))), h.Backend)
	require.Equal(t, []byte(pin), password.Bytes(), "the TPM-backed password must resolve")
	return password
}

// signWith signs a fixed digest with the key attrs names.
func signWith(h *simHarness, attrs *types.KeyAttributes) error {
	digest := sha256.Sum256([]byte("payload"))
	_, err := h.TPM.Sign(rand.Reader, digest[:], &store.SignerOpts{
		KeyAttributes: attrs,
		Backend:       h.Backend,
	})
	return err
}

// TestOperationLock_TPMBackedPasswordDoesNotWaitForItself runs the key
// operations with a key password the same TPM unseals. Resolving it is an
// operation of its own, so one that resolved it while holding the operation
// lock would never return.
func TestOperationLock_TPMBackedPasswordDoesNotWaitForItself(t *testing.T) {
	h := newSimHarness(t, nil)
	password := tpmBackedPassword(t, h, "slots-pin-source", "tpm-backed-pin")
	keyAttrs := func() *types.KeyAttributes {
		attrs := childKeyAttrs(t, h, "slots-signing", x509.ECDSA, types.KeyTypeSigning)
		attrs.Password = password
		return attrs
	}

	withinDeadline(t, "CreateECDSA", func() error {
		_, err := h.TPM.CreateECDSA(keyAttrs(), h.Backend, true)
		return err
	})
	withinDeadline(t, "Sign", func() error { return signWith(h, keyAttrs()) })
	withinDeadline(t, "CertifyKey", func() error {
		_, err := h.TPM.CertifyKey(keyAttrs(), []byte("slots-nonce"), h.Backend)
		return err
	})
	withinDeadline(t, "DeleteKey", func() error { return h.TPM.DeleteKey(keyAttrs(), h.Backend) })
	require.Zero(t, loadedSessionCount(t, h.TPM.transport), "no operation may leave a session loaded")
}

// TestOperationLock_OperationsInsideOperationsReturn covers the operations
// that use the TPM's random source or another operation of the same TPM.
func TestOperationLock_OperationsInsideOperationsReturn(t *testing.T) {
	h := newSimHarness(t, func(config *Config) { config.UseEntropy = true })
	iak, err := h.TPM.IAKAttributes()
	require.NoError(t, err)
	withinDeadline(t, "MakeCredential", func() error {
		_, _, _, err := h.TPM.MakeCredential(iak.TPMAttributes.Name, nil)
		return err
	})

	secret := sealedKeyAttrs(t, h, "slots-generated-secret", false, mustPassword(t, []byte("pin")))
	withinDeadline(t, "SealKey", func() error {
		_, err := h.TPM.SealKey(secret, h.Backend, true)
		return err
	})
	withinDeadline(t, "DeleteKey", func() error {
		return h.TPM.DeleteKey(sealedKeyAttrs(t, h, "slots-generated-secret", false,
			mustPassword(t, []byte("pin"))), h.Backend)
	})

	require.Zero(t, loadedSessionCount(t, h.TPM.transport), "no operation may leave a session loaded")
}

// TestOperationLock_CallerHoldingASessionIsNotBlocked proves that the lock
// ends with the call that hands a session out: its holder can run another
// operation before it closes the session.
func TestOperationLock_CallerHoldingASessionIsNotBlocked(t *testing.T) {
	h := newSimHarness(t, nil)

	_, closer, err := h.TPM.NonceSession(nil)
	require.NoError(t, err)
	withinDeadline(t, "RandomBytes", func() error {
		_, err := h.TPM.RandomBytes(16)
		return err
	})
	require.NoError(t, closer())
	require.Zero(t, loadedSessionCount(t, h.TPM.transport))
}

// TestOperationLock_AttestationAndNVShareTheSessionSlots runs quote, certify,
// an NV read and signing at the same time. Together they need more sessions
// than the three a TPM guarantees.
func TestOperationLock_AttestationAndNVShareTheSessionSlots(t *testing.T) {
	const rounds = 8

	h := newSimHarness(t, nil)
	counter := definePlatformBoundCounter(t, h)
	signing := childKeyAttrs(t, h, "slots-parallel", x509.ECDSA, types.KeyTypeSigning)
	_, err := h.TPM.CreateECDSA(signing, h.Backend, true)
	require.NoError(t, err)
	certified := childKeyAttrs(t, h, "slots-parallel", x509.ECDSA, types.KeyTypeSigning)

	operations := map[string]func() error{
		"quote": func() error {
			_, err := h.TPM.Quote([]uint{0, 7}, []byte("slots-quote-nonce"))
			return err
		},
		"certify": func() error {
			_, err := h.TPM.CertifyKey(certified, []byte("slots-certify-nonce"), h.Backend)
			return err
		},
		"nv read": func() error {
			_, err := h.TPM.NVReadCounter(counter)
			return err
		},
		"sign": func() error { return signWith(h, signing) },
	}

	withinDeadline(t, "parallel operations", func() error {
		var wg sync.WaitGroup
		for name, operation := range operations {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for round := range rounds {
					assert.NoError(t, operation(), fmt.Sprintf("%s, round %d", name, round))
				}
			}()
		}
		wg.Wait()
		return nil
	})
	require.Zero(t, loadedSessionCount(t, h.TPM.transport), "no operation may leave a session loaded")
}

// TestOperationLock_ObjectLoadersShareTheObjectSlots runs the operations that
// load a public area or a hash sequence, and hold no session, at the same time
// as a signature and key deletions. Together they need more transient objects
// than the three a TPM guarantees.
func TestOperationLock_ObjectLoadersShareTheObjectSlots(t *testing.T) {
	const rounds = 8

	verify := map[EnrollmentStrategy]func(*TPM2, *TCG_CSR_IDEVID) error{
		EnrollmentStrategyIAK: func(tpm *TPM2, csr *TCG_CSR_IDEVID) error {
			_, _, err := tpm.VerifyTCG_CSR_IAK(csr, x509.SHA256WithRSAPSS)
			return err
		},
		EnrollmentStrategyIAK_IDEVID_SINGLE_PASS: func(tpm *TPM2, csr *TCG_CSR_IDEVID) error {
			_, _, err := tpm.VerifyTCG_CSR_IDevID(csr, x509.SHA256WithRSAPSS)
			return err
		},
	}
	for strategy, verifyCSR := range verify {
		t.Run(string(strategy), func(t *testing.T) {
			h := newIdentityHarness(t, strategy, false)
			csr := h.csr(t)
			ekCert, iakPub := credentialChallengeInputs(t, h.simHarness)
			_, err := h.TPM.EKAttributes()
			require.NoError(t, err)

			signing := childKeyAttrs(t, h.simHarness, "slots-object-sign", x509.ECDSA, types.KeyTypeSigning)
			_, err = h.TPM.CreateECDSA(signing, h.Backend, true)
			require.NoError(t, err)
			doomed := make([]*types.KeyAttributes, rounds)
			for round := range doomed {
				doomed[round] = childKeyAttrs(t, h.simHarness, fmt.Sprintf("slots-object-delete-%d", round),
					x509.ECDSA, types.KeyTypeSigning)
				_, err := h.TPM.CreateECDSA(doomed[round], h.Backend, true)
				require.NoError(t, err)
			}

			message := bytes.Repeat([]byte("slots"), 1024)
			want := sha256.Sum256(message)
			hashAttrs := &types.KeyAttributes{TPMAttributes: &types.TPMAttributes{HashAlg: tpm2.TPMAlgSHA256}}
			checkDigest := func(digest, _ []byte, err error) error {
				if err == nil && !bytes.Equal(want[:], digest) {
					return fmt.Errorf("digest %x, want %x", digest, want)
				}
				return err
			}

			operations := map[string]func(round int) error{
				"hash sequence": func(int) error { return checkDigest(h.TPM.HashSequence(hashAttrs, message)) },
				"long hash":     func(int) error { return checkDigest(h.TPM.Hash(hashAttrs, message)) },
				"parse public key": func(int) error {
					_, err := h.TPM.ParsePublicKey(iakPub)
					return err
				},
				"make credential": func(int) error {
					_, _, _, err := h.TPM.MakeCredentialWithExternalEK(ekCert, iakPub, nil)
					return err
				},
				"verify CSR": func(int) error { return verifyCSR(h.TPM, csr) },
				"sign":       func(int) error { return signWith(h.simHarness, signing) },
				"delete key": func(round int) error { return h.TPM.DeleteKey(doomed[round], h.Backend) },
			}

			held := loadedHandles(t, h.TPM.transport)
			withinDeadline(t, "parallel object loaders", func() error {
				var wg sync.WaitGroup
				for name, operation := range operations {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for round := range rounds {
							assert.NoError(t, operation(round), fmt.Sprintf("%s, round %d", name, round))
						}
					}()
				}
				wg.Wait()
				return nil
			})
			require.Equal(t, held, loadedHandles(t, h.TPM.transport),
				"no operation may leave an object or a session loaded")
		})
	}
}
