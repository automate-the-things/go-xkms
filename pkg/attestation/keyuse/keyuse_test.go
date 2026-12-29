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

package keyuse_test

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/keyuse"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// sample is evidence that verifies against its maker's root.
type sample struct {
	ev       keyuse.Evidence
	enrolled keyuse.EnrolledKey
}

// samples returns good evidence of each format, all from one maker.
func samples(t *testing.T, maker *authority) map[string]sample {
	t.Helper()
	key := newKey(t)
	auth := newAuthenticator(t, true)
	maker.provision(t, auth)
	reg := register(t, auth, clientData(t, "webauthn.create"))
	return map[string]sample{
		keyuse.FormatPIV: {
			pivEvidence(t, maker.newCard(t), key.Public(), slotPolicy(pinAlways)),
			keyuse.EnrolledKey{PublicKey: key.Public()},
		},
		keyuse.FormatWebAuthn: {reg.evidence(t), reg.enrolled()},
	}
}

func TestEvidence_ResultNamesTheRootAndTheTime(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	v := newVerifier(t, makerRoots(newMaker(t, "Another Maker Root").cert, maker.cert))

	for format, s := range samples(t, maker) {
		t.Run(format, func(t *testing.T) {
			before := time.Now()
			got, err := v.Verify(t.Context(), s.ev, s.enrolled)
			require.NoError(t, err)
			require.True(t, got.NeedsPIN)
			require.Equal(t, truststore.Fingerprint(maker.cert), got.RootFingerprint)
			require.False(t, got.VerifiedAt.Before(before))
			require.False(t, got.VerifiedAt.After(time.Now()))
		})
	}
}

func TestEvidence_UntrustedMakerRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	errStore := errors.New("test: the store cannot be read")

	for format, s := range samples(t, maker) {
		// The maker's root in the evidence itself vouches for nothing.
		withRoot := s.ev
		withRoot.Chain = append(append([][]byte(nil), s.ev.Chain...), maker.cert.Raw)

		for name, tc := range map[string]struct {
			roots *roots
			ev    keyuse.Evidence
			cause error
		}{
			"no root filed":                 {makerRoots(), s.ev, nil},
			"another maker of one name":     {makerRoots(newMaker(t, "Test Maker Root").cert), s.ev, nil},
			"the root is in the evidence":   {makerRoots(), withRoot, nil},
			"the store cannot be read":      {&roots{err: errStore}, s.ev, errStore},
			"roots come beside a failure":   {&roots{byPurpose: makerRoots(maker.cert).byPurpose, err: errStore}, s.ev, errStore},
			"a nil entry instead of a root": {makerRoots(nil), s.ev, nil},
		} {
			t.Run(format+"/"+name, func(t *testing.T) {
				got, err := newVerifier(t, tc.roots).Verify(t.Context(), tc.ev, s.enrolled)
				require.ErrorIs(t, err, keyuse.ErrUntrustedMaker)
				require.Nil(t, got)
				if tc.cause != nil {
					require.ErrorIs(t, err, tc.cause)
				}
			})
		}
	}
}

func TestEvidence_RootOfAnotherPurposeRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	good := samples(t, maker)

	for _, purpose := range []truststore.CertPurpose{
		truststore.PurposeGeneral, truststore.PurposeTPMManufacturer, truststore.PurposeAndroidHardware,
		truststore.PurposeUserCA, truststore.PurposeBootstrapCA, truststore.PurposeIDevIDIssuer,
		truststore.PurposeImageSigner, truststore.PurposeVMVendor, truststore.PurposeSynced,
	} {
		v := newVerifier(t, rootsFor(purpose, maker.cert))
		for format, s := range good {
			t.Run(string(purpose)+"/"+format, func(t *testing.T) {
				_, err := v.Verify(t.Context(), s.ev, s.enrolled)
				require.ErrorIs(t, err, keyuse.ErrUntrustedMaker)
			})
		}
	}
}

// TestEvidence_RemovedRootNoLongerVerifies: the roots are read on each call.
func TestEvidence_RemovedRootNoLongerVerifies(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	store := makerRoots(maker.cert)
	v := newVerifier(t, store)

	for format, s := range samples(t, maker) {
		t.Run(format, func(t *testing.T) {
			store.byPurpose[truststore.PurposeAuthenticatorMaker] = []*x509.Certificate{maker.cert}
			_, err := v.Verify(t.Context(), s.ev, s.enrolled)
			require.NoError(t, err)

			store.byPurpose[truststore.PurposeAuthenticatorMaker] = nil
			_, err = v.Verify(t.Context(), s.ev, s.enrolled)
			require.ErrorIs(t, err, keyuse.ErrUntrustedMaker)
		})
	}
}

func TestEvidence_UnknownFormatRefused(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	v := newVerifier(t, makerRoots(maker.cert))
	s := samples(t, maker)[keyuse.FormatPIV]

	for _, format := range []string{"", "PIV", "tpm"} {
		ev := s.ev
		ev.Format = format
		_, err := v.Verify(t.Context(), ev, s.enrolled)
		require.ErrorIs(t, err, keyuse.ErrUnknownFormat, "format %q", format)
	}
}

func TestVerify_CanceledContext(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	s := samples(t, maker)[keyuse.FormatPIV]
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	got, err := newVerifier(t, makerRoots(maker.cert)).Verify(ctx, s.ev, s.enrolled)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, got)
}

// readHook is a store without a read under a context. It runs onRead in each
// read.
type readHook struct {
	*roots
	onRead func()
}

func (h readHook) CertificatesByPurpose(purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	h.onRead()
	return h.roots.CertificatesByPurpose(purpose)
}

// contextStore is a store that reads under a context, as truststore.DAOStore
// does. Its read without one fails the test.
type contextStore struct {
	t       *testing.T
	anchors func(ctx context.Context, purpose truststore.CertPurpose) ([]*x509.Certificate, error)
}

func (c contextStore) CertificatesByPurpose(truststore.CertPurpose) ([]*x509.Certificate, error) {
	c.t.Error("the roots are read without the caller's context")
	return nil, nil
}

func (c contextStore) Anchors(ctx context.Context, purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
	return c.anchors(ctx, purpose)
}

// lateContext ends after its error was asked for once.
type lateContext struct {
	context.Context
	asked int
}

func (c *lateContext) Err() error {
	c.asked++
	if c.asked > 1 {
		return context.Canceled
	}
	return nil
}

func TestVerify_ReadsUnderTheCallersContext(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	type key struct{}
	ctx := context.WithValue(t.Context(), key{}, "the caller's")
	v := newVerifier(t, contextStore{t: t, anchors: func(ctx context.Context, purpose truststore.CertPurpose) ([]*x509.Certificate, error) {
		require.Equal(t, "the caller's", ctx.Value(key{}))
		return makerRoots(maker.cert).CertificatesByPurpose(purpose)
	}})

	for format, s := range samples(t, maker) {
		t.Run(format, func(t *testing.T) {
			got, err := v.Verify(ctx, s.ev, s.enrolled)
			require.NoError(t, err)
			require.Equal(t, truststore.Fingerprint(maker.cert), got.RootFingerprint)
		})
	}
}

func TestVerify_ContextCanceledBeforeTheRead(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	reads := 0
	v := newVerifier(t, readHook{makerRoots(maker.cert), func() { reads++ }})

	for format, s := range samples(t, maker) {
		t.Run(format, func(t *testing.T) {
			got, err := v.Verify(&lateContext{Context: t.Context()}, s.ev, s.enrolled)
			require.Equal(t, context.Canceled, err)
			require.Nil(t, got)
			require.Zero(t, reads)
		})
	}
}

func TestVerify_ContextCanceledDuringTheRead(t *testing.T) {
	maker := newMaker(t, "Test Maker Root")
	good := makerRoots(maker.cert)

	for format, s := range samples(t, maker) {
		for name, store := range map[string]func(cancel func()) truststore.PurposeLister{
			"a read without a context": func(cancel func()) truststore.PurposeLister {
				return readHook{good, cancel}
			},
			"a read under a context": func(cancel func()) truststore.PurposeLister {
				return contextStore{t: t, anchors: func(ctx context.Context, _ truststore.CertPurpose) ([]*x509.Certificate, error) {
					cancel()
					return nil, ctx.Err()
				}}
			},
		} {
			t.Run(format+"/"+name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				got, err := newVerifier(t, store(cancel)).Verify(ctx, s.ev, s.enrolled)
				require.Equal(t, context.Canceled, err)
				require.Nil(t, got)
			})
		}
	}
}

func TestNewVerifier_NilRoots(t *testing.T) {
	for name, store := range map[string]truststore.PurposeLister{
		"nil":                  nil,
		"a nil pointer inside": (*truststore.DAOStore)(nil),
	} {
		t.Run(name, func(t *testing.T) {
			v, err := keyuse.NewVerifier(store)
			require.ErrorIs(t, err, keyuse.ErrNoTrustRoots)
			require.Nil(t, v)
		})
	}
}
