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
// Basic usage with all components. params describes the CA, cfg is
// the server configuration that names the datastore, logger is a *slog.Logger
// and config holds the advertised URL https://acme.example.com:
//
//	import (
//	    "context"
//	    "crypto/elliptic"
//	    "crypto/x509"
//	    "log"
//
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/client"
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
//	    "github.com/jeremyhahn/go-xkms/pkg/ca"
//	    "github.com/jeremyhahn/go-xkms/pkg/datastore"
//	    "github.com/jeremyhahn/go-xkms/pkg/types"
//	)
//
//	ctx, cancel := context.WithCancel(context.Background())
//	defer cancel()
//
//	// Create the CA. ca.NewHierarchicalCA returns a ca.TrustedCA; the ACME
//	// server needs the TCG certificate profiles too, which ca.TCGCA adds.
//	authority, err := ca.NewHierarchicalCA(params)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	myCA, ok := authority.(ca.TCGCA)
//	if !ok {
//	    log.Fatalf("%T cannot back a TrustedCA", authority)
//	}
//	// Init creates a new CA; for a CA that is already stored, call Load.
//	if err := myCA.Init(ctx); err != nil {
//	    log.Fatal(err)
//	}
//
//	// Open the datastore and create the ACME storage on it
//	ds, err := datastore.Open(ctx, cfg, logger)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	storageFactory, err := objstore.NewFactory(ds.DAOFactory())
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// Provision the listener certificate, once: its common name and a
//	// subject alternative name are the host of the advertised URL. The CA
//	// generates the key in its keystore, and Serve finds both there.
//	const host = "acme.example.com"
//	issued, err := myCA.IssueCertificate(ctx, &ca.CertificateRequest{
//	    TenantID: "acme", // the tenant the certificate is recorded for
//	    KeyAttributes: &types.KeyAttributes{
//	        CN:            host,
//	        KeyType:       types.KeyTypeTLS,
//	        StoreType:     types.StoreSoftware,
//	        KeyAlgorithm:  x509.ECDSA,
//	        ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
//	    },
//	    Subject: ca.Subject{CommonName: host},
//	    SANS:    &ca.SubjectAlternativeNames{DNS: []string{host}},
//	    Valid:   90,
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//	if err := myCA.ImportCertificate(ctx, issued.Certificate); err != nil {
//	    log.Fatal(err)
//	}
//
//	// Create TrustedCA instance
//	tca, err := client.New(
//	    client.WithCA(myCA),
//	    client.WithStorageFactory(storageFactory),
//	    client.WithConfig(config),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	// Serve until ctx ends. It returns an error when the CA holds no
//	// certificate for the advertised host or cannot open its key.
//	if err := tca.Serve(ctx); err != nil {
//	    log.Fatal(err)
//	}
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
