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
// Basic usage with all components. The caller supplies ctx, the CA parameters
// caParams (*ca.Params), the go-xkms configuration cfg (*config.Config of
// pkg/config), a logger (*slog.Logger) and the ACME server's configuration
// config (*client.TrustedCAConfig), which holds the advertised URL
// https://acme.example.com:
//
//	import (
//	    "crypto/elliptic"
//	    "crypto/x509"
//	    "errors"
//	    "net"
//
//	    http01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/http-01"
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/client"
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/common"
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
//	    "github.com/jeremyhahn/go-xkms/pkg/ca"
//	    "github.com/jeremyhahn/go-xkms/pkg/datastore"
//	    "github.com/jeremyhahn/go-xkms/pkg/types"
//	    acmesdk "github.com/jeremyhahn/go-xkms/sdk/go/acme"
//	)
//
//	// Load the CA; a new one is created once, with Init in place of Load.
//	// ca.New, like ca.NewHierarchicalCA, returns a ca.TrustedCA; the ACME
//	// server needs the TCG certificate profiles too, which ca.TCGCA adds.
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
//	    return err
//	}
//	if err := myCA.ImportCertificate(ctx, issued.Certificate); err != nil {
//	    return err
//	}
//
//	// Open the datastore and create the ACME storage on it
//	ds, err := datastore.Open(ctx, cfg, logger)
//	if err != nil {
//	    return err
//	}
//	defer ds.Close()
//	storageFactory, err := objstore.NewFactory(ds.DAOFactory())
//	if err != nil {
//	    return err
//	}
//
//	// Register a verifier for each challenge type the server offers. An
//	// order gets no challenge of a type that has none. The challenge client
//	// refuses to contact reserved addresses.
//	challengeClient := acmesdk.NewACMEChallengeClient(acmesdk.ACMEChallengeClientConfig{})
//	challengeMap := map[string]common.ChallengeVerifierFunc{
//	    common.ChallengeTypeHTTP01: func(_ *net.Resolver, _ common.CertificateAuthority,
//	        domain, port, token, keyAuth string) error {
//	        return http01.Verify(challengeClient, domain, port, token, keyAuth)
//	    },
//	}
//
//	// Create TrustedCA instance
//	tca, err := client.New(
//	    client.WithCA(myCA),
//	    client.WithStorageFactory(storageFactory),
//	    client.WithChallengeMap(challengeMap),
//	    client.WithConfig(config),
//	)
//	if err != nil {
//	    return err
//	}
//
//	// Serve until ctx ends. It returns an error when the CA holds no
//	// certificate for the advertised host or cannot open its key.
//	return tca.Serve(ctx)
//
// # Multi-Tenant Mode with go-qrdb
//
// For multi-tenant deployments with authentication and authorization, with
// ctx, cfg, logger, config and myCA as in the quick start.
//
// The authorizer asks go-qrdb's role-based access control whether a caller of
// the admin API holds the permission a route needs. It is made from the RBAC
// client of the datastore's go-qrdb client. Without WithAuthorizer the admin
// API still authenticates its callers but checks no permission. The example
// sets no WithAuthClient, so those callers authenticate with a TLS client
// certificate; WithAuthClient selects JWT authentication instead.
//
//	import (
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/client"
//	    "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
//	    "github.com/jeremyhahn/go-xkms/pkg/auth"
//	    "github.com/jeremyhahn/go-xkms/pkg/datastore"
//	)
//
//	// Parent application opens the shared datastore
//	ds, err := datastore.Open(ctx, cfg, logger)
//	if err != nil {
//	    return err
//	}
//	defer ds.Close()
//	storageFactory, err := objstore.NewTenantAwareFactory(ds.DAOFactory())
//	if err != nil {
//	    return err
//	}
//	authorizer := auth.NewAuthorizer(ds.Client().RBAC())
//
//	// Pass to TrustedCA
//	tca, err := client.New(
//	    client.WithQRDB(ds.Client()),
//	    client.WithAuthorizer(authorizer),
//	    client.WithCA(myCA),
//	    client.WithStorageFactory(storageFactory),
//	    client.WithConfig(config),
//	    client.WithMultiTenant(),
//	)
//	if err != nil {
//	    return err
//	}
//	return tca.Serve(ctx)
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
