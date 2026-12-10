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

package xkms

import (
	"context"
	"errors"
	"fmt"

	pkgca "github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// ErrEmbeddedCAUnsupported is returned when a CA cannot serve the service's CA operations.
var ErrEmbeddedCAUnsupported = errors.New("xkms: CA does not implement the service CA provider")

// SetServiceCA attaches ca to svc as the CA its issue, revoke and CRL operations use.
func SetServiceCA(svc *XKMSService, ca TrustedCA) error {
	caProvider, ok := ca.(provider.CA)
	if !ok {
		return ErrEmbeddedCAUnsupported
	}
	svc.SetCA(caProvider)
	return nil
}

// DefaultRootValidityYears is the default validity, in years, of a root CA certificate.
const DefaultRootValidityYears = pkgca.DefaultRootValidityYears

// NewLocalTrustedCA opens the root CA kept in store, creating its root on first use.
func NewLocalTrustedCA(ctx context.Context, store StorageBackend, commonName string) (TrustedCA, error) {
	sub := func(prefix string) (StorageBackend, error) {
		return NewStoragePrefixBackend(store, prefix)
	}
	keys, err := sub("ca/keys/")
	if err != nil {
		return nil, err
	}
	keyCerts, err := sub("ca/keycerts/")
	if err != nil {
		return nil, err
	}
	db, err := sub("ca/db/")
	if err != nil {
		return nil, err
	}
	revocations, err := sub("ca/revocations/")
	if err != nil {
		return nil, err
	}
	serials, err := sub("ca/serials/")
	if err != nil {
		return nil, err
	}

	backend, err := NewSoftwareBackend(&SoftwareBackendConfig{KeyStorage: keys})
	if err != nil {
		return nil, err
	}
	keystore, err := pkgxkms.New(&pkgxkms.BackendConfig{Backend: backend, CertStorage: keyCerts})
	if err != nil {
		return nil, err
	}
	daos, err := NewBackendDAOFactory(db)
	if err != nil {
		return nil, err
	}
	certStore, err := NewCertStore(&CertStoreConfig{DAOs: daos})
	if err != nil {
		return nil, err
	}

	root, err := pkgca.NewParentCA(&pkgca.Params{
		Identity: []pkgca.Identity{{
			Subject:       pkgca.Subject{CommonName: commonName},
			Valid:         pkgca.DefaultRootValidityYears,
			Keys:          pkgca.DefaultKeyConfig(),
			IsRoot:        true,
			MaxPathLength: 1,
		}},
		KeyStore:  keystore,
		CertStore: certStore,
		Profiles:  pkgca.NewDefaultProfileRegistry(),
		BackendForStore: func(string, StoreType) (pkgxkms.Backend, error) {
			return keystore, nil
		},
		RevocationStore: revocations,
		SerialGen:       pkgca.NewSerialGenerator(pkgca.NewBackendStorage(serials)),
	})
	if err != nil {
		return nil, err
	}

	// Only a missing root means first use. Any other lookup error (a
	// transient read failure, a corrupt record, a store not yet readable)
	// is returned: Init there would replace the existing root and orphan
	// its key and every certificate it issued.
	_, lookupErr := certStore.GetCertificate(commonName)
	switch {
	case lookupErr == nil:
		err = root.Load(ctx)
	case errors.Is(lookupErr, ErrCertNotFound):
		err = root.Init(ctx)
	default:
		return nil, fmt.Errorf("look up local CA root %q: %w", commonName, lookupErr)
	}
	if err != nil {
		return nil, err
	}
	return root, nil
}
