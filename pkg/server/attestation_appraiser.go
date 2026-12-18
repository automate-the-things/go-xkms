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
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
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

// endorsementIssuerSource is a CA holding a TPM endorsement intermediate.
type endorsementIssuerSource interface {
	EndorsementIssuerCertificate() (*x509.Certificate, error)
}

// endorsementIntermediate is the initialized CA's TPM endorsement
// intermediate, or nil when the server has no initialized CA or its
// hierarchy has none.
// The attestation appraiser classes an EK issued under it as
// platform-rooted.
func (s *Server) endorsementIntermediate() (*x509.Certificate, error) {
	src, ok := s.ca.(endorsementIssuerSource)
	if !ok {
		return nil, nil
	}
	cert, err := src.EndorsementIssuerCertificate()
	// A CA not yet initialized holds no intermediate to give.
	if errors.Is(err, ca.ErrNotInitialized) {
		return nil, nil
	}
	if errors.Is(err, ca.ErrEndorsementIssuerNotConfigured) && (s.config.CA == nil || s.config.CA.EndorsementIdentity() == nil) {
		return nil, nil
	}
	return cert, err
}

// setEndorsementIntermediate gives appraiser the CA's TPM endorsement
// intermediate, when it has one. A configured intermediate the CA did not
// load stops startup rather than classing no EK as platform-rooted.
func (s *Server) setEndorsementIntermediate(appraiser *appraisal.Appraiser) error {
	cert, err := s.endorsementIntermediate()
	if err != nil {
		return err
	}
	if cert != nil && appraiser != nil {
		appraisal.WithEndorsementIntermediate(cert)(appraiser)
	}
	return nil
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
	// The platform trust-root store, opened before this call, is
	// authoritative over the tenant's ak-root and ek-root endorsements: a
	// root it has withdrawn anchors nothing.
	var extra []appraisal.Option
	if s.trustRoots != nil {
		extra = append(extra, appraisal.WithPlatformRoots(s.trustRoots))
	}
	appraiser, err := compose.BuildAttestationAppraiser(daos, svc, issuer, extra...)
	if err != nil {
		return nil, &ErrStorageCreate{Resource: "attestation appraisal storage", Err: err}
	}
	return appraiser, nil
}
