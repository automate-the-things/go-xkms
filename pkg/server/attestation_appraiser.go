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
	"fmt"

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

// errResultKeyStoresMissing is returned when attestation.results names a
// key in a service another server built that carries no key-version or
// key-policy store while this server has one: the key's admission records
// are not where its key material is.
var errResultKeyStoresMissing = errors.New("the shared xkms service carries no key-version or key-policy store")

// resultKeyResolver resolves attestation.results' key reference in svc's
// key store: the named backend (empty: the default backend), then the
// system key of that id in it. The signer it returns is the service's
// admitted signer (xkms.XKMSService.SystemKeySigner), never the backend's
// own: every result signature resolves the key again and is admitted by its
// key state and key policy, so a results key disabled, revoked or outside
// its policy after startup signs no further result. A key that does not
// resolve at startup is an error. The private key never leaves the backend.
func resultKeyResolver(ctx context.Context, svc *xkms.XKMSService) config.ResultKeyResolver {
	return func(backendName, keyID string) (crypto.Signer, error) {
		if svc == nil {
			return nil, errNoResultKeyStore
		}
		signer, err := svc.SystemKeySigner(ctx, backendName, keyID)
		if errors.Is(err, xkms.ErrKeyNotFound) {
			return nil, fmt.Errorf("%w: %w", errResultKeyNotFound, err)
		}
		return signer, err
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
	// The results key resolves in svc, the service this server publishes,
	// under the key-version and key-policy stores pairResultKeyStores pairs
	// with svc's key material.
	if s.config.Attestation != nil && s.config.Attestation.Results != nil {
		if err := s.pairResultKeyStores(svc); err != nil {
			// The same sentinel every other refused attestation.results
			// section carries (config.AttestationConfig.ResultIssuer).
			return nil, &ErrServiceInit{Service: "attestation result issuer", Err: fmt.Errorf("%w: %w", config.ErrAttestationResults, err)}
		}
	}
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

// pairResultKeyStores readies svc's key-version and key-policy stores for
// the attestation.results key probe, so the key resolves under the
// admission records that belong with svc's key material. Without them key
// admission skips the persisted policy and state, and resolution assumes
// version 1, so a restart would sign the probe with a disabled key or
// refuse a rotated key whose first version is retired.
//
// When this server built svc (initializeBackends), svc's key material is
// this server's backends: this server's stores are wired into it.
// stores.Wire sets them again later in New; the setters are idempotent.
//
// A service this server did not build is never changed: its key material
// belongs with the stores it already carries, and the servers using it read
// them concurrently, so the key resolves under those stores. One that lacks
// a store this server has holds no admission records the key could be
// checked against: errResultKeyStoresMissing refuses the start rather than
// admit the key unchecked. nil svc (no key store) has nothing to ready.
func (s *Server) pairResultKeyStores(svc *xkms.XKMSService) error {
	if svc == nil {
		return nil
	}
	if svc != s.initializedService {
		if (s.keyVersions != nil && svc.KeyVersionStore() == nil) || (s.keyPolicies != nil && svc.KeyPolicyStore() == nil) {
			return errResultKeyStoresMissing
		}
		return nil
	}
	if s.keyVersions != nil {
		svc.SetKeyVersionStore(s.keyVersions)
	}
	if s.keyPolicies != nil {
		svc.SetKeyPolicyStore(s.keyPolicies)
	}
	return nil
}
