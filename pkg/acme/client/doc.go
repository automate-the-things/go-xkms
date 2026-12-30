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

// Package client provides a library entry point for the go-xkms ACME Certificate Authority.
//
// It is an ACME RFC-8555 compliant Certificate Authority with support
// for Trusted Computing specifications and multi-tenancy via go-qrdb.
//
// # Quick Start
//
// Basic usage with all components:
//
//	import (
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/client"
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
//	    "github.com/jeremyhahn/go-xkms/pkg/ca"
//	    "github.com/jeremyhahn/go-xkms/pkg/datastore"
//	)
//
//	// Load the CA. ca.New returns a ca.TrustedCA; the ACME server needs the
//	// TCG certificate profiles too, which ca.TCGCA adds.
//	loadedCA, err := ca.New(caParams)
//	if err != nil {
//	    return err
//	}
//	if err := loadedCA.Load(ctx); err != nil {
//	    return err
//	}
//	myCA, ok := loadedCA.(ca.TCGCA)
//	if !ok {
//	    return errors.New("the CA does not issue TCG certificates")
//	}
//
//	// Open the datastore and create the ACME storage on it
//	ds, err := datastore.Open(ctx, cfg, logger)
//	if err != nil {
//	    return err
//	}
//	storageFactory, err := objstore.NewFactory(ds.DAOFactory())
//	if err != nil {
//	    return err
//	}
//
//	// Create TrustedCA instance
//	tca, err := client.New(
//	    client.WithCA(myCA),
//	    client.WithStorageFactory(storageFactory),
//	    client.WithConfig(config),
//	)
//	if err != nil {
//	    return err
//	}
//
//	// Serve until ctx is cancelled
//	return tca.Serve(ctx)
//
// # Multi-Tenant Mode with go-qrdb
//
// For multi-tenant deployments with authentication:
//
//	import (
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/client"
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
//	    "github.com/jeremyhahn/go-xkms/pkg/datastore"
//	)
//
//	// Parent application opens the shared datastore
//	ds, _ := datastore.Open(ctx, cfg, logger)
//	storageFactory, _ := objstore.NewTenantAwareFactory(ds.DAOFactory())
//
//	// Pass to TrustedCA
//	tca, err := client.New(
//	    client.WithQRDB(ds.Client()),
//	    client.WithCA(myCA),
//	    client.WithStorageFactory(storageFactory),
//	    client.WithMultiTenant(),
//	)
//
// # Supported Challenge Types
//
// TrustedCA supports the following ACME challenge types:
//   - http-01: HTTP challenge (RFC 8555)
//   - dns-01: DNS challenge (RFC 8555)
//   - device-attest-01: TPM device attestation
//   - endorse-01: EK certificate issuance for TPMs without manufacturer certificates
//
// # Architecture
//
// TrustedCA integrates:
//   - ACME server for certificate issuance
//   - Admin API for management operations
//   - go-qrdb for authentication and storage
//   - Multi-tenant support with per-tenant CAs and policies
package client
