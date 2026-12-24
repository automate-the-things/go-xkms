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
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// EmbeddedServiceConfig configures an in-process XKMS service for embedded-mode
// clients (no network). It replaces the pkg/* bootstrap that xkmsctl and xkey
// previously assembled by hand, so client binaries depend only on sdk/go.
type EmbeddedServiceConfig struct {
	// KeyDir is the filesystem root for key and certificate storage. Key
	// material lives under KeyDir and certificates under KeyDir/certs.
	KeyDir string

	// BackendName registers the embedded software backend under this name and
	// makes it the default backend. Defaults to "software".
	BackendName string

	// KeyStorage optionally overrides where the software backend keeps key
	// material. When nil, a plain file backend under KeyDir is used. A caller
	// that wants the key material encrypted at rest passes a barrier-backed
	// storage.Backend here (e.g. from pkg/pkcs11/localseal), so the embedded
	// service consumes go-qrdb's barrier rather than any bespoke sealer.
	// The attestation Verifier's endorsements and reference values live
	// under KeyDir/attestation.
	KeyStorage StorageBackend

	// KeyUseAudit is the go-qrdb audit sink every key-use decision is
	// written to, supplied by the host. When nil, none is installed and every
	// key use fails closed with ErrKeyUseAuditNotConfigured; a key use never
	// runs unaudited. A host that keeps its trail in process passes a go-qrdb
	// ring buffer (qrdbsdk.NewAuditRingBuffer); one that keeps it past the
	// process passes qrdbsdk.NewAuditFileLogger.
	KeyUseAudit qrdbsdk.NodeAuditLogger

	// KeyVersions is the key-version store the service rotates and states
	// keys through. Nil leaves key versions unconfigured.
	KeyVersions *KeyVersionStore

	// KeyPolicies is the key-policy store the service enforces policies,
	// rotation policies and safety limits from. Nil leaves them unconfigured.
	KeyPolicies *KeyPolicyStore

	// AuditLogger is the sink every audited service decision goes to (the
	// authorization decisions the service makes itself, such as users:invite
	// on CreateUser). Nil leaves auditing off. The service never closes it.
	AuditLogger QRDBNodeAuditLogger

	// DEKs is the go-qrdb tenant DEK keyring client SafetyReport counts the
	// caller's live DEK versions through (a go-qrdb Client's DEK()). Nil
	// reports no DEKs.
	DEKs DEKClient
}

// embeddedPublished runs the moment NewEmbeddedService has published the
// package singleton, where another goroutine's pkgxkms.Get can first see
// it; tests replace it to make a first use there.
var embeddedPublished = func() {}

// NewEmbeddedService builds and initializes the in-process XKMS service with a
// file-backed software backend, returning the servicer. Pass the result to
// NewEmbedded to obtain a Client, or use NewEmbeddedClient for the one-call
// form. This initializes the process-wide XKMS service singleton.
//
// The software backend is constructed via the existing SDK NewSoftwareBackend
// constructor; storage comes from the SDK file backend — no pkg/* imports are
// required of callers.
func NewEmbeddedService(cfg EmbeddedServiceConfig) (XKMSServicer, error) {
	keyStorage := cfg.KeyStorage
	if keyStorage == nil {
		var err error
		keyStorage, err = NewFileStorageBackend(cfg.KeyDir)
		if err != nil {
			return nil, err
		}
	}
	certStorage, err := NewFileStorageBackend(cfg.KeyDir + "/certs")
	if err != nil {
		return nil, err
	}

	backend, err := NewSoftwareBackend(&SoftwareBackendConfig{KeyStorage: keyStorage})
	if err != nil {
		return nil, err
	}

	keystore, err := pkgxkms.New(&pkgxkms.BackendConfig{
		Backend:     backend,
		CertStorage: certStorage,
	})
	if err != nil {
		return nil, err
	}

	// The appraisal store is the last fallible storage setup; build it before
	// the service singleton is published so a failure leaves none behind.
	appraisalStore, appraisalResults, err := newEmbeddedAttestationStore(cfg.KeyDir + "/attestation")
	if err != nil {
		return nil, err
	}

	name := cfg.BackendName
	if name == "" {
		name = string(ServiceBackendSoftware)
	}

	// Reset any prior singleton, then initialize with the embedded backend.
	pkgxkms.Reset()
	if err := pkgxkms.Initialize(&pkgxkms.ServiceConfig{
		Backends:       map[string]pkgxkms.Backend{name: keystore},
		DefaultBackend: name,
		// Only this process reaches the embedded servicer, so a key use
		// by an identity that names no subject is audited under the local
		// service principal. One with no identity at all is refused with
		// auth.ErrUnauthenticated before it is recorded.
		LocalService: true,
		// The host's sink is part of the construction, so the singleton is
		// never visible without it; with none, every key use fails closed
		// with ErrKeyUseAuditNotConfigured.
		KeyUseAudit: cfg.KeyUseAudit,
		// The version and policy stores are part of the construction too,
		// so no key use (a revoked key's included) runs before they are
		// in place.
		KeyVersions: cfg.KeyVersions,
		KeyPolicies: cfg.KeyPolicies,
	}); err != nil {
		return nil, err
	}
	embeddedPublished()

	svc, err := pkgxkms.Get()
	if err != nil {
		pkgxkms.Reset()
		return nil, err
	}
	if cfg.AuditLogger != nil {
		svc.SetAuditLogger(cfg.AuditLogger)
	}
	if cfg.DEKs != nil {
		svc.SetDEKStatusSource(cfg.DEKs)
	}
	appraiser, err := NewAttestationAppraiser(appraisalStore, WithAttestationSigningKeySource(svc), WithAttestationResults(appraisalResults))
	if err != nil {
		pkgxkms.Reset()
		return nil, err
	}
	svc.SetAttestationAppraiser(appraiser)
	return svc, nil
}

// newEmbeddedAttestationStore builds the persistent appraisal store under dir
// that the attestation Verifier's Appraiser uses, the way xkmsd does.
func newEmbeddedAttestationStore(dir string) (*AttestationAppraisalStore, *AttestationResults, error) {
	backend, err := NewFileStorageBackend(dir)
	if err != nil {
		return nil, nil, err
	}
	daos, err := NewBackendDAOFactory(backend)
	if err != nil {
		return nil, nil, err
	}
	store, err := NewAttestationAppraisalStore(AttestationAppraisalStoreConfig{DAOs: daos})
	if err != nil {
		return nil, nil, err
	}
	// Results are kept in the same database, as xkmsd keeps them
	// (compose.BuildAttestationAppraiser), so a result an appraisal
	// returned is still found after the service reopens.
	resultStore, err := NewAttestationDAOResultStore(daos)
	if err != nil {
		return nil, nil, err
	}
	results, err := NewAttestationResults(resultStore)
	if err != nil {
		return nil, nil, err
	}
	return store, results, nil
}

// NewEmbeddedClient is a one-call convenience that builds the embedded service
// and returns a Client wired to the in-process transport.
func NewEmbeddedClient(cfg EmbeddedServiceConfig) (Client, error) {
	svc, err := NewEmbeddedService(cfg)
	if err != nil {
		return nil, err
	}
	return NewEmbedded(svc)
}
