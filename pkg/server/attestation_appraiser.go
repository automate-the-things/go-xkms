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

package server

import (
	"context"
	"crypto"
	"errors"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// errNoResultKeyStore is returned when attestation.results names a key but
// xkmsd has no key store to find it in.
var errNoResultKeyStore = errors.New("no xkms key store")

// errResultKeyNotFound is returned when the configured backend holds no
// system key of the configured key id.
var errResultKeyNotFound = errors.New("no system key of that id in the backend")

// resultKeyResolver resolves attestation.results' key reference in svc's
// key store: the named backend (empty: the default backend), then the
// system key of that id in it, whose backend crypto.Signer signs every
// result. The private key never leaves the backend.
func resultKeyResolver(ctx context.Context, svc *xkms.XKMSService) config.ResultKeyResolver {
	return func(backendName, keyID string) (crypto.Signer, error) {
		if svc == nil {
			return nil, errNoResultKeyStore
		}
		var (
			b   xkms.Backend
			err error
		)
		if backendName == "" {
			b, err = svc.LookupDefaultBackend()
		} else {
			b, err = svc.LookupBackend(backendName)
		}
		if err != nil {
			return nil, err
		}
		keys, err := b.ListKeys(ctx)
		if err != nil {
			return nil, err
		}
		for _, attrs := range keys {
			if attrs != nil && attrs.CN == keyID && (attrs.TenantID == "" || qrdbsdk.IsSystemTenant(attrs.TenantID)) {
				return b.Signer(ctx, attrs)
			}
		}
		return nil, errResultKeyNotFound
	}
}

// buildAttestationAppraiser composes the attestation Verifier xkmsd serves:
// the tenant-scoped endorsement, reference-value and signing-key store over
// the appraisal database on the server's datastore, and the Appraiser over
// it. Without it every endorsement, reference-value and appraise call
// answers ErrNotConfigured.
func (s *Server) buildAttestationAppraiser(svc *xkms.XKMSService) (*appraisal.Appraiser, error) {
	daos, err := s.daoFactory(appraisal.DatabaseName)
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "attestation appraisal storage", Err: err}
	}
	// svc, initialized with the key store before this call, holds each
	// tenant's repository signing keys: the composition makes it the
	// appraiser's signing-key source.
	// attestation.results, when set, names by reference the key store key
	// the Verifier signs its per-layer attestation results with; a key it
	// cannot resolve stops startup rather than failing every appraisal.
	var issuer appraisal.ResultIssuer
	resultIssuer, err := s.config.Attestation.ResultIssuer(resultKeyResolver(context.Background(), svc))
	if err != nil {
		return nil, &ErrServiceInit{Service: "attestation result issuer", Err: err}
	}
	if resultIssuer != nil {
		issuer = resultIssuer
	}
	appraiser, err := compose.BuildAttestationAppraiser(daos, svc, issuer)
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "attestation appraisal storage", Err: err}
	}
	return appraiser, nil
}
