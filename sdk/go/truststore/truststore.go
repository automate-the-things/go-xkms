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

// Package truststore is the SDK re-export of the attestation trust store
// (pkg/attestation/truststore). Client binaries import this package instead
// of pkg/* so they depend only on the SDK.
package truststore

import (
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

const (
	PurposeGeneral         = truststore.PurposeGeneral
	PurposeTPMManufacturer = truststore.PurposeTPMManufacturer
	PurposeAndroidHardware = truststore.PurposeAndroidHardware
	PurposeUserCA          = truststore.PurposeUserCA
	PurposeBootstrapCA     = truststore.PurposeBootstrapCA
	PurposeIDevIDIssuer    = truststore.PurposeIDevIDIssuer
	PurposeImageSigner     = truststore.PurposeImageSigner
	PurposeVMVendor        = truststore.PurposeVMVendor
	PurposeSynced          = truststore.PurposeSynced
)

type (
	AddCertificateOptions = truststore.AddCertificateOptions
	CertMetadata          = truststore.CertMetadata
	CertPurpose           = truststore.CertPurpose
	// DAOStore is the persisted trust-root store on a qrdb DAO.
	DAOStore        = truststore.DAOStore
	FileStore       = truststore.FileStore
	FileStoreConfig = truststore.FileStoreConfig
	ImportResult    = truststore.ImportResult
	OSCertStore     = truststore.OSCertStore
	// RootListPosition is the position of the signed trust-root list a
	// purpose holds: the type a platform store's PlatformRootSnapshot
	// returns, and an appraisal reports.
	RootListPosition = truststore.RootListPosition
	TrustStore       = truststore.TrustStore
)

var (
	BootstrapImportOptions = truststore.BootstrapImportOptions
	ClassifyCertificate    = truststore.ClassifyCertificate
	Fingerprint            = truststore.Fingerprint
	IsAnchorPurpose        = truststore.IsAnchorPurpose
	IsValidPurpose         = truststore.IsValidPurpose
	LoadEmbeddedRoots      = truststore.LoadEmbeddedRoots
	NewBackendStore        = truststore.NewBackendStore
	// NewDAOStore opens a DAOStore on a qrdb DAO factory.
	NewDAOStore    = truststore.NewDAOStore
	NewFileStore   = truststore.NewFileStore
	NewOSCertStore = truststore.NewOSCertStore
	ParsePurpose   = truststore.ParsePurpose

	ErrCertificateExists   = truststore.ErrCertificateExists
	ErrCertificateNotFound = truststore.ErrCertificateNotFound
	ErrInvalidCertificate  = truststore.ErrInvalidCertificate
	ErrPermissionDenied    = truststore.ErrPermissionDenied
	ErrRemoveFailed        = truststore.ErrRemoveFailed
)
