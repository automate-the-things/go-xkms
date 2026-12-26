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
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// go-xkms#3264: Load provisions the TPM endorsement intermediate of a
// hierarchy that gains it. A provisioning that fails can be repeated.

// newGainedEndorsementFixture is an initialized hierarchy that has never had
// its configured TPM endorsement intermediate: neither certificate nor key.
func newGainedEndorsementFixture(t *testing.T) *partialFixture {
	t.Helper()
	f := newPartialFixture(t, true)
	f.deleteCert(t, partialEndorseCN)
	f.deleteKey(t, partialEndorseCN)
	return f
}

// useBackend routes every key of c to b.
func useBackend(c *CA, b xkms.Backend) {
	c.keyStore = b
	c.keystoreMap = map[types.StoreType]xkms.Backend{types.StoreSoftware: b}
}

// endorsementPublic is the stored endorsement key's public key, nil when no
// such key is stored.
func (f *partialFixture) endorsementPublic(t *testing.T) crypto.PublicKey {
	t.Helper()
	key, err := f.backend.GetKey(context.Background(), f.keyAttrs(t, partialEndorseCN))
	if err != nil {
		require.ErrorIs(t, err, backendpkg.ErrKeyNotFound)
		return nil
	}
	signer, ok := key.(crypto.Signer)
	require.True(t, ok)
	return signer.Public()
}

// storeHookCertStore runs hook in place of storing the endorsement
// certificate.
type storeHookCertStore struct {
	certstore.CertStore
	hook func(*x509.Certificate) error
}

func (s *storeHookCertStore) StoreCertificate(cert *x509.Certificate) error {
	if cert.Subject.CommonName == partialEndorseCN {
		return s.hook(cert)
	}
	return s.CertStore.StoreCertificate(cert)
}

// failingSerials fails every serial.
type failingSerials struct {
	SerialGenerator
	err error
}

func (g *failingSerials) Generate(context.Context) (*big.Int, error) { return nil, g.err }

// deleteRecordingBackend records the context state of each DeleteKey, and
// fails it with err when set.
type deleteRecordingBackend struct {
	xkms.Backend
	err     error
	deleted []string
	ctxErrs []error
}

func (b *deleteRecordingBackend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	b.deleted = append(b.deleted, attrs.CN)
	b.ctxErrs = append(b.ctxErrs, ctx.Err())
	if b.err != nil {
		return b.err
	}
	return b.Backend.DeleteKey(ctx, attrs)
}

// siblingKeyBackend loses every key generation to a sibling that stores the
// key first.
type siblingKeyBackend struct {
	xkms.Backend
}

func (b *siblingKeyBackend) GenerateRSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if _, err := b.Backend.GenerateRSA(ctx, attrs); err != nil {
		return nil, err
	}
	return nil, backendpkg.ErrKeyAlreadyExists
}

func (b *siblingKeyBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if _, err := b.Backend.GenerateECDSA(ctx, attrs); err != nil {
		return nil, err
	}
	return nil, backendpkg.ErrKeyAlreadyExists
}

// TestCA_Load_FailedEndorsementProvisioningCanBeRepeated: whichever step
// fails after the endorsement key was created, Load returns that step's
// error and leaves no key, so the next Load provisions the issuer.
func TestCA_Load_FailedEndorsementProvisioningCanBeRepeated(t *testing.T) {
	failure := errors.New("provisioning step down")
	for name, fail := range map[string]func(c *CA){
		"certificate store": func(c *CA) {
			c.certStore = &storeHookCertStore{CertStore: c.certStore, hook: func(*x509.Certificate) error { return failure }}
		},
		"audit write": func(c *CA) {
			c.auditLogger = &cnFailingAudit{failingAuditLoggerCA: failingAuditLoggerCA{Err: failure}, cn: partialEndorseCN}
		},
		"serial": func(c *CA) { c.serialGen = &failingSerials{SerialGenerator: c.serialGen, err: failure} },
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newGainedEndorsementFixture(t)
			before := f.state(t)

			failed := f.instance()
			fail(failed)
			require.ErrorIs(t, failed.Load(ctx), failure)
			assert.False(t, failed.IsInitialized())
			assert.Nil(t, f.endorsementPublic(t), "the key of a failed provisioning must be deleted")
			assert.Equal(t, before, f.state(t))

			loaded := f.instance()
			require.NoError(t, loaded.Load(ctx))
			cert, err := f.cs.GetCertificate(partialEndorseCN)
			require.NoError(t, err)
			assert.Equal(t, cert.Raw, loaded.endorsementCert.Raw)

			again := f.instance()
			require.NoError(t, again.Load(ctx))
			assert.Equal(t, cert.Raw, again.endorsementCert.Raw, "the endorsement certificate is issued once")
		})
	}
}

// TestCA_Load_EndorsementCleanupOutlivesCancellation: a Load cancelled while
// it provisions still deletes the key it created.
func TestCA_Load_EndorsementCleanupOutlivesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := newGainedEndorsementFixture(t)
	c := f.instance()
	backend := &deleteRecordingBackend{Backend: f.backend}
	useBackend(c, backend)
	c.certStore = &storeHookCertStore{CertStore: f.cs, hook: func(*x509.Certificate) error {
		cancel()
		return ctx.Err()
	}}

	require.ErrorIs(t, c.Load(ctx), context.Canceled)
	assert.Equal(t, []string{partialEndorseCN}, backend.deleted)
	assert.Equal(t, []error{nil}, backend.ctxErrs, "the deletion must not use the cancelled context")
	assert.Nil(t, f.endorsementPublic(t))
}

// TestCA_Load_EndorsementCleanupFailureIsReported: a key that cannot be
// deleted is reported with the failure that left it, and the next Load names
// the interrupted provisioning and its recovery.
func TestCA_Load_EndorsementCleanupFailureIsReported(t *testing.T) {
	storeErr, deleteErr := errors.New("certificate store down"), errors.New("key store down")
	f := newGainedEndorsementFixture(t)
	c := f.instance()
	useBackend(c, &deleteRecordingBackend{Backend: f.backend, err: deleteErr})
	c.certStore = &storeHookCertStore{CertStore: f.cs, hook: func(*x509.Certificate) error { return storeErr }}

	err := c.Load(context.Background())
	require.ErrorIs(t, err, storeErr)
	require.ErrorIs(t, err, deleteErr)
	require.NotNil(t, f.endorsementPublic(t))

	err = f.instance().Load(context.Background())
	require.ErrorIs(t, err, ErrCAIncomplete)
	assert.Contains(t, err.Error(), "interrupted")
	assert.Contains(t, err.Error(), "remove that key")
	assert.Contains(t, err.Error(), "backup")
}

// TestCA_Load_EndorsementCleanupKeepsForeignKeys: Load deletes only a key it
// created, and never one a stored certificate certifies.
func TestCA_Load_EndorsementCleanupKeepsForeignKeys(t *testing.T) {
	ctx := context.Background()
	storeErr := errors.New("certificate store down")

	t.Run("key stored before the call", func(t *testing.T) {
		f := newPartialFixture(t, true)
		f.deleteCert(t, partialEndorseCN)
		before := f.endorsementPublic(t)
		require.NotNil(t, before)
		c := f.instance()
		backend := &deleteRecordingBackend{Backend: f.backend}
		useBackend(c, backend)
		require.ErrorIs(t, c.Load(ctx), ErrCAIncomplete)
		assert.Empty(t, backend.deleted)
		assert.Equal(t, before, f.endorsementPublic(t))
	})

	t.Run("key created by a sibling during the call", func(t *testing.T) {
		f := newGainedEndorsementFixture(t)
		c := f.instance()
		backend := &deleteRecordingBackend{Backend: &siblingKeyBackend{Backend: f.backend}}
		useBackend(c, backend)
		c.certStore = &storeHookCertStore{CertStore: f.cs, hook: func(*x509.Certificate) error { return storeErr }}
		require.ErrorIs(t, c.Load(ctx), storeErr)
		assert.Empty(t, backend.deleted)
		assert.NotNil(t, f.endorsementPublic(t))
	})

	t.Run("certificate stored although the store reported a failure", func(t *testing.T) {
		f := newGainedEndorsementFixture(t)
		c := f.instance()
		c.certStore = &storeHookCertStore{CertStore: f.cs, hook: func(cert *x509.Certificate) error {
			return errors.Join(f.cs.StoreCertificate(cert), storeErr)
		}}
		require.ErrorIs(t, c.Load(ctx), storeErr)
		assert.NotNil(t, f.endorsementPublic(t))
		require.NoError(t, f.instance().Load(ctx))
	})
}

// TestCA_ConcurrentLoadProvisionsOneEndorsementIssuer: a second instance's
// Load that starts while the first has stored the endorsement key but not
// yet the certificate waits for it; both succeed with one certificate.
func TestCA_ConcurrentLoadProvisionsOneEndorsementIssuer(t *testing.T) {
	ctx := context.Background()
	f := newGainedEndorsementFixture(t)
	first, second := f.instance(), f.instance()
	secondDone := make(chan error, 1)
	first.certStore = &storeHookCertStore{CertStore: f.cs, hook: func(cert *x509.Certificate) error {
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			secondDone <- second.Load(ctx)
		}()
		// Without the shared lock the second Load ends here, on the
		// half-done state; with it, it waits for the first to return.
		select {
		case <-finished:
		case <-time.After(250 * time.Millisecond):
		}
		return f.cs.StoreCertificate(cert)
	}}

	require.NoError(t, first.Load(ctx))
	require.NoError(t, <-secondDone)
	assert.Equal(t, first.endorsementCert.Raw, second.endorsementCert.Raw)
}

// adoptFailingBackend holds no key record and fails to adopt the remote key,
// or, with adopts set, to read it back.
type adoptFailingBackend struct {
	xkms.Backend
	adopts bool
	err    error
}

func (b *adoptFailingBackend) AdoptKey(context.Context, *types.KeyAttributes, crypto.PublicKey) error {
	if b.adopts {
		return nil
	}
	return b.err
}

func (b *adoptFailingBackend) GetKey(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, b.err
}

// TestCA_Init_KeyAccessFailureWrapsItsCause: every key lookup of Init hands
// back the backend's own error under ErrKeyRetrievalFailed.
func TestCA_Init_KeyAccessFailureWrapsItsCause(t *testing.T) {
	ctx := context.Background()
	cause := &errs.Wrapped{Msg: "key store", Err: context.DeadlineExceeded}
	failing := func(f *partialFixture, cn string) *CA {
		c := f.instance()
		useBackend(c, &cnFailingBackend{Backend: f.backend, cn: cn, err: cause})
		return c
	}
	for name, run := range map[string]func(t *testing.T, f *partialFixture) error{
		"preflight": func(_ *testing.T, f *partialFixture) error { return failing(f, partialRootCN).Init(ctx) },
		"root creation": func(_ *testing.T, f *partialFixture) error {
			return failing(f, partialRootCN).createRootCertificate(ctx)
		},
		"intermediate key": func(_ *testing.T, f *partialFixture) error { return failing(f, partialIssuingCN).Init(ctx) },
		"pinned root": func(_ *testing.T, f *partialFixture) error {
			f.cfg.ExpectedRootSPKI = "00"
			return failing(f, partialRootCN).createRootCertificate(ctx)
		},
		"adoption": func(t *testing.T, f *partialFixture) error {
			attrs := f.keyAttrs(t, partialRootCN)
			attrs.Custody = types.KeyCustodyModeExternal
			_, _, err := adoptExternalCAKey(ctx, &adoptFailingBackend{Backend: f.backend, err: cause}, attrs, nil)
			return err
		},
		"adopted key": func(t *testing.T, f *partialFixture) error {
			attrs := f.keyAttrs(t, partialRootCN)
			attrs.Custody = types.KeyCustodyModeExternal
			_, _, err := adoptExternalCAKey(ctx, &adoptFailingBackend{Backend: f.backend, adopts: true, err: cause}, attrs, nil)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := run(t, newPartialFixture(t, false))
			require.ErrorIs(t, err, ErrKeyRetrievalFailed)
			assert.ErrorIs(t, err, context.DeadlineExceeded)
		})
	}
}

// TestCA_InitReleasesKeyPasswords: an Init that creates a whole hierarchy of
// password-protected keys, secondary keys included, leaves no locked
// password buffer behind. Not parallel: it measures the process-wide
// allocator.
func TestCA_InitReleasesKeyPasswords(t *testing.T) {
	ctx := context.Background()
	build := func() *CA {
		f := newPartialFixture(t, false)
		for i := range f.cfg.Identity {
			f.cfg.Identity[i] = passwordProtectedIdentity(t, f.cfg.Identity[i], "init-key-password")
		}
		c := f.instance()
		multi := f.cfg.Identity[0]
		multi.Keys = []*types.KeyConfig{multi.Keys[0], multi.Keys[0]}
		c.inputIdentity = &multi
		return c
	}
	// Warm up once so lazily created state is not counted as a leak.
	require.NoError(t, build().Init(ctx))
	alloc, err := enclave.ProcessAllocator()
	require.NoError(t, err)

	instances := make([]*CA, 5)
	for i := range instances {
		instances[i] = build()
	}
	before := alloc.InUse()
	for _, c := range instances {
		require.NoError(t, c.Init(ctx))
		require.NoError(t, c.SecondaryKeyInitError())
	}
	after := alloc.InUse()
	require.LessOrEqual(t, after, before, "%d Init calls grew locked bytes from %d to %d", len(instances), before, after)
}
