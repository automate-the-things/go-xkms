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
	"math/big"
	"testing"
	"time"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"
)

// notAdoptedBackend answers every Signer with ErrKeyNotAdopted, as a cloud
// backend does for a pre-upgrade key, and counts the AdoptKey calls.
type notAdoptedBackend struct {
	xkms.Backend
	adopts int
}

func (b *notAdoptedBackend) Signer(context.Context, *types.KeyAttributes) (crypto.Signer, error) {
	return nil, backendpkg.ErrKeyNotAdopted
}

func (b *notAdoptedBackend) AdoptKey(context.Context, *types.KeyAttributes, crypto.PublicKey) error {
	b.adopts++
	return nil
}

// A stored endorsement intermediate certificate that the root did not sign
// is refused before the intermediate's key is adopted, so a certificate Load
// refuses never changes the cloud key's owner (go-xkms#3292 review round 9,
// finding 10).
func TestLoadEndorsementIssuer_InvalidCertificateIsNotAdopted(t *testing.T) {
	ctx := context.Background()
	testCA, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
	identity := testCA.config.EndorsementIdentity()
	require.NotNil(t, identity)
	stored, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)

	// The same certificate, with the intermediate's own key, signed by a
	// key that is not the root's.
	forger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := *stored
	template.SerialNumber = big.NewInt(time.Now().UnixNano())
	parent := *testCA.rootCert
	parent.PublicKey = forger.Public()
	der, err := x509.CreateCertificate(rand.Reader, &template, &parent, stored.PublicKey, forger)
	require.NoError(t, err)
	forged, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.NoError(t, testCA.certStore.StoreCertificate(forged))

	attrs, owned, err := testCA.openCAKeyAttributes(ctx, identity)
	require.NoError(t, err)
	owned.clear()
	orig, err := testCA.resolveCAKeyBackend(attrs)
	require.NoError(t, err)
	probe := &notAdoptedBackend{Backend: orig}
	if testCA.identityKeystores == nil {
		testCA.identityKeystores = map[string]map[types.StoreType]xkms.Backend{}
	}
	testCA.identityKeystores[attrs.CN] = map[types.StoreType]xkms.Backend{attrs.StoreType: probe}

	err = testCA.loadEndorsementIssuer(ctx, nil)
	require.ErrorIs(t, err, ErrEndorsementIssuerInvalid)
	require.Zero(t, probe.adopts, "a certificate Load refuses adopts no key")
}

// go-xkms#3264, #3292: a key made before keys carried their owner
// (ErrKeyNotAdopted) is a stored key. Without its certificate Load reports a
// partly stored CA rather than an unreadable key or an empty store, and Init
// never takes it over as a key of its own.
func TestCA_NotAdoptedKeyCountsAsStored(t *testing.T) {
	ctx := context.Background()
	notAdopted := func(f *partialFixture, cn string) *CA {
		c := f.instance()
		useBackend(c, &cnFailingBackend{Backend: f.backend, cn: cn, err: backendpkg.ErrKeyNotAdopted})
		return c
	}
	t.Run("root key", func(t *testing.T) {
		f := newPartialFixture(t, true)
		for _, identity := range f.cfg.Identity {
			f.deleteCert(t, identity.Subject.CommonName)
		}
		err := notAdopted(f, partialRootCN).Load(ctx)
		require.ErrorIs(t, err, ErrCAIncomplete)
		require.NotErrorIs(t, err, ErrCertificateNotFound)
		require.ErrorContains(t, err, "root key is stored")
	})
	t.Run("endorsement key", func(t *testing.T) {
		f := newPartialFixture(t, true)
		f.deleteCert(t, partialEndorseCN)
		err := notAdopted(f, partialEndorseCN).Load(ctx)
		require.ErrorIs(t, err, ErrCAIncomplete)
		require.ErrorContains(t, err, "certificate is missing while its key is stored")
	})
	t.Run("root creation", func(t *testing.T) {
		f := newPartialFixture(t, false)
		_, err := notAdopted(f, partialRootCN).createCAKey(ctx, f.keyAttrs(t, partialRootCN))
		require.ErrorIs(t, err, ErrCAStateExists)
		require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted)
	})
}
