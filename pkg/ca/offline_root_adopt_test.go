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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// unownedKeyModel is a cloud key store after an upgrade from a release
// whose keys carried no owner: the keys named in unowned answer
// ErrKeyNotAdopted until AdoptKey claims them. remote is the public key the
// cloud holds for a name when it differs from the stored key (a substituted
// key); AdoptKey checks expected against it before it claims anything.
type unownedKeyModel struct {
	types.KeyProvider

	mu      sync.Mutex
	unowned map[string]bool
	remote  map[string]crypto.PublicKey
	adopted []string
	// failing is the error the store answers for a name it cannot read.
	failing map[string]error
}

var _ types.KeyAdopter = (*unownedKeyModel)(nil)

func (m *unownedKeyModel) isUnowned(cn string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.unowned[cn]
}

func (m *unownedKeyModel) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if err := m.failing[attrs.CN]; err != nil {
		return nil, err
	}
	if m.isUnowned(attrs.CN) {
		return nil, fmt.Errorf("cloud: %q has no owner: %w", attrs.CN, backendpkg.ErrKeyNotAdopted)
	}
	return m.KeyProvider.GetKey(ctx, attrs)
}

func (m *unownedKeyModel) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if err := m.failing[attrs.CN]; err != nil {
		return nil, err
	}
	if m.isUnowned(attrs.CN) {
		return nil, fmt.Errorf("cloud: %q has no owner: %w", attrs.CN, backendpkg.ErrKeyNotAdopted)
	}
	return m.KeyProvider.Signer(ctx, attrs)
}

func (m *unownedKeyModel) AdoptKey(ctx context.Context, attrs *types.KeyAttributes, expected crypto.PublicKey) error {
	if !m.isUnowned(attrs.CN) {
		return nil
	}
	m.mu.Lock()
	pub, substituted := m.remote[attrs.CN]
	m.mu.Unlock()
	if !substituted {
		signer, err := m.KeyProvider.Signer(ctx, attrs)
		if err != nil {
			return err
		}
		pub = signer.Public()
	}
	if expected != nil {
		want, ok := expected.(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !want.Equal(pub) {
			return fmt.Errorf("cloud: %q is not the expected key: %w", attrs.CN, backendpkg.ErrKeyNotAdopted)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.unowned, attrs.CN)
	m.adopted = append(m.adopted, attrs.CN)
	return nil
}

// newUnownedCA builds a CA over the fixture's stores whose keys are read
// through model.
func (f *offlineRootFixture) newUnownedCA(t *testing.T, model *unownedKeyModel) *CA {
	t.Helper()
	backend, err := xkms.New(&xkms.BackendConfig{Backend: model, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	config := *f.config
	config.Identity = append([]Identity(nil), f.config.Identity...)
	iface, err := NewFromMultiIdentityConfig(&MultiIdentityParams{
		Config:           &config,
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		RevocationStore:  f.revocations,
		CertStore:        f.stores.certs,
		UnloggedIssuance: true,
	})
	require.NoError(t, err)
	instance, ok := iface.(*CA)
	require.True(t, ok)
	return instance
}

// importedOfflineHierarchy runs Init and imports both signed children, so
// the stores hold a finished offline-root CA.
func importedOfflineHierarchy(t *testing.T) *offlineRootFixture {
	t.Helper()
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())
	return f
}

// TestOfflineRoot_LoadAdoptsUnownedKeys (go-xkms#3292 review round 7): an
// offline-root CA whose intermediate keys were made before keys carried
// their owner loads after the upgrade. Load's walk adopts each key against
// its stored certificate; a substituted cloud key is refused and left
// unclaimed; a read-only walk claims nothing.
func TestOfflineRoot_LoadAdoptsUnownedKeys(t *testing.T) {
	ctx := context.Background()

	newModel := func(t *testing.T, f *offlineRootFixture) *unownedKeyModel {
		t.Helper()
		sw, err := software.NewBackend(&software.Config{KeyStorage: f.stores.keys})
		require.NoError(t, err)
		return &unownedKeyModel{
			KeyProvider: sw,
			unowned:     map[string]bool{offlineIssuingCN: true, offlineEKCN: true},
			remote:      map[string]crypto.PublicKey{},
		}
	}

	t.Run("certified keys adopted", func(t *testing.T) {
		f := importedOfflineHierarchy(t)
		model := newModel(t, f)
		loaded := f.newUnownedCA(t, model)
		require.NoError(t, loaded.Load(ctx))
		assert.True(t, loaded.IsInitialized())
		assert.ElementsMatch(t, []string{offlineIssuingCN, offlineEKCN}, model.adopted)

		_, err := loaded.IssueCertificate(ctx, &CertificateRequest{
			TenantID: testTenant,
			Subject:  Subject{CommonName: "leaf.example.com"},
			SANS:     &SubjectAlternativeNames{DNS: []string{"leaf.example.com"}},
			Valid:    30,
		})
		require.NoError(t, err, "the adopted issuing key signs")

		// The next start finds the keys owned and adopts nothing more.
		require.NoError(t, f.newUnownedCA(t, model).Load(ctx))
		assert.Len(t, model.adopted, 2)
	})

	t.Run("substituted key refused unclaimed", func(t *testing.T) {
		f := importedOfflineHierarchy(t)
		model := newModel(t, f)
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		model.remote[offlineIssuingCN] = other.Public()

		err = f.newUnownedCA(t, model).Load(ctx)
		require.ErrorIs(t, err, ErrKeyCertMismatch)
		assert.True(t, model.isUnowned(offlineIssuingCN), "a refused key keeps no owner")
		assert.NotContains(t, model.adopted, offlineIssuingCN)
	})

	// Trust before ownership (go-xkms#3292 review round 8): a stored
	// certificate that Load refuses (here issued by another root, current
	// or expired) leaves the key unclaimed.
	for name, edit := range map[string]func(*x509.Certificate){
		"certificate from another root adopts nothing":         nil,
		"expired certificate from another root adopts nothing": expireCert,
	} {
		t.Run(name, func(t *testing.T) {
			f := importedOfflineHierarchy(t)
			model := newModel(t, f)
			stored, err := f.stores.certs.GetCertificate(offlineIssuingCN)
			require.NoError(t, err)
			stranger := newOfflineRoot(t, offlineRootCN)
			planted := stranger.reissue(t, stored, edit)
			require.NoError(t, f.stores.certs.StoreCertificate(planted))
			// The store refuses an expired certificate: one stored while
			// valid expires in place.
			if edit != nil {
				time.Sleep(time.Until(planted.NotAfter) + 100*time.Millisecond)
			}

			err = f.newUnownedCA(t, model).Load(ctx)
			require.ErrorIs(t, err, ErrIssuedCARefused)
			assert.True(t, model.isUnowned(offlineIssuingCN), "a refused certificate's key keeps no owner")
			assert.NotContains(t, model.adopted, offlineIssuingCN)
		})
	}

	t.Run("read-only walk claims nothing", func(t *testing.T) {
		f := importedOfflineHierarchy(t)
		model := newModel(t, f)
		loaded := f.newUnownedCA(t, model)
		loaded.mu.Lock()
		loaded.rootCert = f.root.cert
		_, err := loaded.resumeOfflineHierarchy(ctx, false)
		loaded.mu.Unlock()
		require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted)
		require.ErrorIs(t, err, ErrKeyRetrievalFailed)
		assert.Empty(t, model.adopted)
		assert.True(t, model.isUnowned(offlineIssuingCN))
	})
}

// TestOfflineRoot_WalkKeepsTheKeyFailure (go-xkms#3292): at each of the four
// key lookups of the offline walk, a key with no owner and a key that cannot
// be read stay what they are, with the backend's error in the chain. Only a
// key the backend reports as not stored is called missing.
func TestOfflineRoot_WalkKeepsTheKeyFailure(t *testing.T) {
	ctx := context.Background()
	unreadable := errors.New("cloud: request throttled")

	lookups := map[string]func(t *testing.T) *offlineRootFixture{
		"stored certificate": importedOfflineHierarchy,
		"expired certificate": func(t *testing.T) *offlineRootFixture {
			f := importedOfflineHierarchy(t)
			stored, err := f.stores.certs.GetCertificate(offlineIssuingCN)
			require.NoError(t, err)
			expiring := f.root.reissue(t, stored, expireCert)
			require.NoError(t, f.stores.certs.StoreCertificate(expiring))
			time.Sleep(time.Until(expiring.NotAfter) + 100*time.Millisecond)
			return f
		},
		"awaited certificate": func(t *testing.T) *offlineRootFixture {
			f := newOfflineRootFixture(t)
			f.initWaiting(t)
			return f
		},
		"certificate below an imported child": func(t *testing.T) *offlineRootFixture {
			f := newPolicyFixture(t)
			completePolicyHierarchy(t, f, false)
			return f
		},
	}
	for name, build := range lookups {
		t.Run(name, func(t *testing.T) {
			f := build(t)
			// A read-only walk, which adopts nothing and makes no key.
			walk := func(failure error) error {
				sw, err := software.NewBackend(&software.Config{KeyStorage: f.stores.keys})
				require.NoError(t, err)
				instance := f.newUnownedCA(t, &unownedKeyModel{
					KeyProvider: sw,
					failing:     map[string]error{offlineIssuingCN: failure},
				})
				instance.mu.Lock()
				defer instance.mu.Unlock()
				instance.rootCert = f.root.cert
				_, err = instance.resumeOfflineHierarchy(ctx, false)
				return err
			}

			for _, failure := range []error{backendpkg.ErrKeyNotAdopted, unreadable} {
				err := walk(fmt.Errorf("cloud: %q: %w", offlineIssuingCN, failure))
				require.ErrorIs(t, err, failure)
				require.ErrorIs(t, err, ErrKeyRetrievalFailed)
				assert.NotErrorIs(t, err, ErrCAIncomplete, "a key that is there is not missing")
				assert.NotErrorIs(t, err, ErrKeyStoreRequired)
			}

			err := walk(fmt.Errorf("cloud: %q: %w", offlineIssuingCN, backendpkg.ErrKeyNotFound))
			require.ErrorIs(t, err, backendpkg.ErrKeyNotFound)
			require.ErrorIs(t, err, ErrCAIncomplete)
			require.ErrorIs(t, err, ErrKeyStoreRequired)
			assert.NotErrorIs(t, err, ErrKeyRetrievalFailed)
		})
	}
}

// expireCert makes a certificate expire a moment after it is stored.
func expireCert(c *x509.Certificate) {
	c.NotBefore = time.Now().Add(-48 * time.Hour)
	c.NotAfter = time.Now().Add(time.Second)
}

// reissue signs a copy of cert's subject and public key with r, after edit
// adjusts the template.
func (r *offlineRoot) reissue(t *testing.T, cert *x509.Certificate, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               cert.Subject,
		NotBefore:             cert.NotBefore,
		NotAfter:              cert.NotAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              cert.KeyUsage,
		UnknownExtKeyUsage:    cert.UnknownExtKeyUsage,
		SubjectKeyId:          cert.SubjectKeyId,
	}
	if edit != nil {
		edit(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, r.cert, cert.PublicKey, r.key)
	require.NoError(t, err)
	out, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return out
}
