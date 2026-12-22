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

package appraisal

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// TestEndorsementKinds_ComeFromTheFormatRegistry pins plan 2819 slice 1: an
// Appraiser given a format registry stores endorsements of the root purposes
// its entries declare, beside reference-signer, and refuses a kind no entry
// declares; a format registered after the Appraiser was built adds its kind.
func TestEndorsementKinds_ComeFromTheFormatRegistry(t *testing.T) {
	reg := format.NewRegistry()
	require.NoError(t, reg.Register(LaunchLogEntry())) // ak-root, ek-root
	store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(newFaultKV())})
	require.NoError(t, err)
	app, err := NewAppraiser(store, WithFormats(reg))
	require.NoError(t, err)

	ca, err := appraisaltest.NewAuthority("device root")
	require.NoError(t, err)
	put := func(kind EndorsementKind) error {
		_, err := app.PutEndorsement(t.Context(), "acme", &PutEndorsementRequest{Name: "root", Kind: kind, CertificatePEM: ca.CertificatePEM()})
		return err
	}

	for _, kind := range []EndorsementKind{EndorsementReferenceSigner, EndorsementAKRoot, EndorsementEKRoot} {
		assert.NoError(t, put(kind), kind)
	}

	// No registered format declares android-root or a new purpose.
	for _, kind := range []EndorsementKind{EndorsementAndroidRoot, "test-root"} {
		err := put(kind)
		require.ErrorIs(t, err, ErrEndorsementInvalid, kind)
		assert.Contains(t, err.Error(), "reference-signer, ak-root, ek-root")
	}

	// A format registered at run time adds its root purpose, and a root
	// purpose is a CA certificate, never a pinned key.
	require.NoError(t, reg.Register(format.Entry{
		Name: "test-tee", Class: "test-tee", RootPurposes: []string{"test-root"},
		Claims: map[string]claims.Class{"key_origin": claims.ClassVerified},
	}))
	require.NoError(t, put("test-root"))
	pub, err := ca.PublicKeyPEM()
	require.NoError(t, err)
	_, err = app.PutEndorsement(t.Context(), "acme", &PutEndorsementRequest{Name: "key", Kind: "test-root", PublicKeyPEM: pub})
	require.ErrorIs(t, err, ErrEndorsementInvalid)
	assert.Contains(t, err.Error(), "CA certificate")
}

// An Appraiser given no format registry stores the shipped formats' root
// purposes, and one given a nil registry is refused rather than read as
// the shipped formats.
func TestEndorsementKinds_WithoutARegistry(t *testing.T) {
	store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(newFaultKV())})
	require.NoError(t, err)
	app, err := NewAppraiser(store)
	require.NoError(t, err)
	assert.Equal(t, []EndorsementKind{EndorsementAKRoot, EndorsementAndroidRoot, EndorsementEKRoot}, app.rootKinds())

	_, err = NewAppraiser(store, WithFormats(nil))
	var cfg *ConfigError
	require.ErrorAs(t, err, &cfg)
	assert.Equal(t, "formats", cfg.Field)
}
