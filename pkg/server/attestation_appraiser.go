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
	// The results key resolves in resultKeyService's service: the one this
	// server publishes, carrying this server's key-version and key-policy
	// stores. A failure below puts back the stores a service the server
	// did not build held.
	keySvc := svc
	if s.config.Attestation != nil && s.config.Attestation.Results != nil {
		keySvc = s.resultKeyService(svc)
	}
	built := false
	defer func() {
		if restore := s.restoreResultKeyStores; !built && restore != nil {
			s.restoreResultKeyStores = nil
			restore()
		}
	}()
	var issuer appraisal.ResultIssuer
	resultIssuer, err := s.config.Attestation.ResultIssuer(resultKeyResolver(context.Background(), keySvc))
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
	built = true
	return appraiser, nil
}

// resultKeyService returns the service attestation.results' key resolves
// and signs in: svc, the process-wide service this server publishes its
// keys through, so the issuer signs with the key the server serves under
// that id. This server's key-version and key-policy stores are wired into
// svc first: without them key admission skips the persisted policy and
// state, and resolution assumes version 1, so a restart would sign the
// probe with a disabled key or refuse a rotated key whose first version is
// retired. stores.Wire sets them again later in New; the setters are
// idempotent.
//
// When svc was already there before this server (another component built
// it), resultKeyService records the stores svc held in
// s.restoreResultKeyStores, so a construction that fails before New wires
// svc puts them back. nil svc (no key store) stays nil.
func (s *Server) resultKeyService(svc *xkms.XKMSService) *xkms.XKMSService {
	if svc == nil {
		return nil
	}
	if svc != s.initializedService && s.restoreResultKeyStores == nil {
		prevVersions, prevPolicies := svc.KeyVersionStore(), svc.KeyPolicyStore()
		versions, policies := s.keyVersions, s.keyPolicies
		s.restoreResultKeyStores = func() {
			if versions != nil && svc.KeyVersionStore() == versions {
				svc.SetKeyVersionStore(prevVersions)
			}
			if policies != nil && svc.KeyPolicyStore() == policies {
				svc.SetKeyPolicyStore(prevPolicies)
			}
		}
	}
	if s.keyVersions != nil {
		svc.SetKeyVersionStore(s.keyVersions)
	}
	if s.keyPolicies != nil {
		svc.SetKeyPolicyStore(s.keyPolicies)
	}
	return svc
}
