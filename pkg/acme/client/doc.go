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
// Basic usage with all components. params describes the CA, daos is the
// database of the ACME storage and config holds the advertised URL
// https://acme.example.com:
//
//	import (
//		"context"
//		"crypto/elliptic"
//		"crypto/x509"
//		"fmt"
//
//		qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
//		"github.com/jeremyhahn/go-xkms/pkg/acme/client"
//		"github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
//		"github.com/jeremyhahn/go-xkms/pkg/ca"
//		"github.com/jeremyhahn/go-xkms/pkg/types"
//	)
//
//	// serveACME runs an ACME server for https://acme.example.com until ctx ends.
//	func serveACME(ctx context.Context, params *ca.MultiIdentityParams, daos *qrdbsdk.DAOFactory, config *client.TrustedCAConfig) error {
//		// Create CA and storage
//		authority, err := ca.NewHierarchicalCA(params)
//		if err != nil {
//			return err
//		}
//		myCA, ok := authority.(ca.TCGCA)
//		if !ok {
//			return fmt.Errorf("%T cannot back a TrustedCA", authority)
//		}
//		if err := myCA.Init(ctx); err != nil {
//			return err
//		}
//		storageFactory, err := objstore.NewFactory(daos)
//		if err != nil {
//			return err
//		}
//
//		// Provision the listener certificate, once: its common name and a
//		// subject alternative name are the host of the advertised URL. The CA
//		// generates the key in its keystore, and Serve finds both there. Serve
//		// opens the key with the software keystore password of the CA's issuing
//		// identity, so a CA configured with one protects the key with it.
//		const host = "acme.example.com"
//		var password types.Password
//		if keystores := myCA.IssuingIdentity().Keystores; keystores != nil && keystores.Software != nil {
//			password, err = types.NewPasswordFromSecretValue(ctx, keystores.Software.Password)
//			if err != nil {
//				return err
//			}
//		}
//		issued, err := myCA.IssueCertificate(ctx, &ca.CertificateRequest{
//			TenantID: "acme", // the tenant the certificate is recorded for
//			KeyAttributes: &types.KeyAttributes{
//				CN:            host,
//				KeyType:       types.KeyTypeTLS,
//				StoreType:     types.StoreSoftware,
//				KeyAlgorithm:  x509.ECDSA,
//				ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
//				Password:      password,
//			},
//			Subject: ca.Subject{CommonName: host},
//			SANS:    &ca.SubjectAlternativeNames{DNS: []string{host}},
//			Valid:   90,
//		})
//		if password != nil {
//			password.Clear()
//		}
//		if err != nil {
//			return err
//		}
//		if err := myCA.ImportCertificate(ctx, issued.Certificate); err != nil {
//			return err
//		}
//
//		// Create TrustedCA instance
//		tca, err := client.New(
//			client.WithCA(myCA),
//			client.WithStorageFactory(storageFactory),
//			client.WithConfig(config),
//		)
//		if err != nil {
//			return err
//		}
//
//		// Serve until ctx ends. It returns an error when the CA holds no
//		// certificate for the advertised host or cannot open its key.
//		return tca.Serve(ctx)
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
