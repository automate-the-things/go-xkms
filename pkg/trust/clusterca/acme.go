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

package clusterca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	clusterenroll "github.com/jeremyhahn/go-qrdb/sdk/go/clusterenroll"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"

	acmeclient "github.com/jeremyhahn/go-xkms/pkg/acme/client"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// tpmProvider is the surface a backend must expose for enroll-01: access to
// the underlying TrustedPlatformModule and to the store its key blobs live
// in. The tpm2 backend satisfies it.
type tpmProvider interface {
	TPM() pkgtpm2.TrustedPlatformModule
	KeyBackend() store.KeyBackend
}

// provisionTrustedCA resolves the node identity issued by the TrustedCA, in
// ACME-attested and local-CA mode: cached material when still valid,
// otherwise first-node in-process issuance or (ACME only) joiner enrollment.
// offlineRequestsDir and offlineIssuedDir, under the data directory, hold the
// waiting state of a first node under an offline root: the signing request
// of each child of the root, and the certificates the offline root signed
// for them, which the next start imports.
const (
	offlineRequestsDir = "offline-ca-requests"
	offlineIssuedDir   = "offline-ca-issued"
)

func (p *Provisioner) provisionTrustedCA(ctx context.Context) (*Result, error) {
	if leafChainPEM, anchorPEM, ok := p.loadCachedIdentity(); ok {
		res, err := p.resultFromCache(ctx, leafChainPEM, anchorPEM)
		if err == nil {
			p.logger.Info("cluster identity restored from cache", "data_dir", p.opts.DataDir)
			return res, nil
		}
		p.logger.Warn("cached cluster identity unusable; re-provisioning", "error", err)
	}

	if p.opts.Bootstrap.HasFlags() {
		return p.enrollJoiner(ctx)
	}
	return p.provisionFirstNode(ctx)
}

// resultFromCache rebuilds the node identity from cached PEM material,
// verifying the chain, SPIFFE SAN, remaining validity, and that the cached
// leaf still matches this node's backend-held key.
func (p *Provisioner) resultFromCache(ctx context.Context, leafChainPEM, anchorPEM []byte) (*Result, error) {
	leaf, intermediates, err := parseChainPEM(leafChainPEM)
	if err != nil {
		return nil, err
	}
	if needsRenewal(leaf, time.Now()) {
		return nil, &errs.Message{Msg: fmt.Sprintf("clusterca: cached node certificate expires %s (inside renewal window)", leaf.NotAfter)}
	}
	path, err := p.verifyLeafAgainstAnchor(leaf, append(intermediates, anchorIntermediates(anchorPEM)...), anchorPEM)
	if err != nil {
		return nil, err
	}

	signer, nodeKey, err := p.cachedNodeSigner(ctx)
	if err != nil {
		return nil, err
	}
	if !publicKeysEqual(leaf.PublicKey, signer.Public()) {
		return nil, &ErrAnchorMismatch{Reason: "cached certificate public key does not match the backend-held node key"}
	}

	tlsCert, err := signerCertificate(certsToPEM(leaf), path, signer)
	if err != nil {
		return nil, err
	}
	return p.finishACME(tlsCert, anchorPEM, nodeKey)
}

// cachedNodeSigner restores the signer for the transport key a cached leaf was
// issued for, the same key provisioning used: the TPM-resident IDevID key of a
// node that joined through ACME enroll-01 (enrollJoiner), otherwise the named
// node key on the configured backend (provisionFirstNode). It only loads the
// key; a missing key fails rather than generating a new one.
func (p *Provisioner) cachedNodeSigner(ctx context.Context) (crypto.Signer, *NodeKey, error) {
	backend, err := p.nodeKeyBackend()
	if err != nil {
		return nil, nil, err
	}
	if p.opts.Bootstrap.HasFlags() {
		signer, err := idevidSigner(backend, p.keyBackendName())
		return signer, nil, err
	}
	kp := backend.KeyProvider()
	attrs := p.nodeKeyAttributes(kp)
	signer, err := kp.Signer(ctx, attrs)
	if err != nil {
		return nil, nil, &errs.Wrapped{Msg: "clusterca: node signer", Err: err}
	}
	return signer, &NodeKey{Provider: kp, Attributes: attrs}, nil
}

// keyBackendName returns the configured key backend, defaulting to software.
func (p *Provisioner) keyBackendName() string {
	if p.opts.KeyBackend == "" {
		return "software"
	}
	return p.opts.KeyBackend
}

// nodeKeyBackend resolves the backend that holds the node transport key.
func (p *Provisioner) nodeKeyBackend() (xkms.Backend, error) {
	name := p.keyBackendName()
	backend, err := p.opts.NodeKeyBackends(name)
	if err != nil {
		return nil, &ErrKeyBackendUnavailable{KeyBackend: name, Err: err}
	}
	return backend, nil
}

// resolveBackend resolves a named key backend through the Backends seam,
// failing with ErrKeyBackendUnavailable when the seam cannot supply it.
func (p *Provisioner) resolveBackend(name string) (xkms.Backend, error) {
	backend, err := p.opts.Backends(name)
	if err != nil {
		return nil, &ErrKeyBackendUnavailable{KeyBackend: name, Err: err}
	}
	return backend, nil
}

// firstNodeMode names the first-node issuance mode for error reports:
// ACME-attested, or local-CA when ACME is not configured.
func (p *Provisioner) firstNodeMode() string {
	if p.opts.ACME == nil {
		return localCAMode
	}
	return "acme first-node"
}

// finishACME assembles the Result and, on the founding node of a multi-node
// cluster, starts the anchor-only Noise advertiser, on first issuance and on a
// cached restart alike.
func (p *Provisioner) finishACME(tlsCert *tls.Certificate, anchorPEM []byte, nodeKey *NodeKey) (*Result, error) {
	// Raft trusts only the bundle's self-signed roots; intermediates travel
	// in each node's presented chain (#3426). The advertiser still serves the
	// whole bundle: joiners build their presented chain from it.
	res := &Result{
		MTLS: &qrdbnode.RaftMTLSConfig{
			CACert:      anchorRootsPEM(anchorPEM),
			Certificate: tlsCert,
		},
		NodeKey: nodeKey,
	}
	if p.advertisesAnchor() {
		adv, err := clusterenroll.StartAnchorAdvertiser(anchorPEM, p.opts.Advertise, p.opts.DataDir, p.logger)
		if err != nil {
			return nil, err
		}
		res.Advertiser = adv
	}
	return res, nil
}

// advertisesAnchor reports whether this node serves the trust anchor to
// joiners: the founding node (no join-side bootstrap flags) of a multi-member
// cluster. It follows the node's role, not whether the identity was just
// issued, so a founding node advertises again when it restarts on its cached
// identity.
func (p *Provisioner) advertisesAnchor() bool {
	return !p.opts.Bootstrap.HasFlags() && len(p.opts.Members) > 1
}

// ---------------------------------------------------------------------------
// First node
// ---------------------------------------------------------------------------

// provisionFirstNode issues this node's transport certificate in-process
// from the TrustedCA — the running instance when the composition root has
// one, else a bootstrap instance pre-staged from CAConfig — and advertises
// the trust anchor for joiners.
func (p *Provisioner) provisionFirstNode(ctx context.Context) (*Result, error) {
	issuer := p.opts.CA
	if issuer == nil {
		bootstrapCA, err := p.stageBootstrapCA(ctx)
		if err != nil {
			return nil, err
		}
		issuer = bootstrapCA
	}

	anchorPEM, err := issuer.CABundle()
	if err != nil {
		return nil, &errs.Wrapped{Msg: "clusterca: trust anchor bundle", Err: err}
	}

	// Node transport key on the configured backend (any backend; hardware
	// keys never leave the device).
	backend, err := p.nodeKeyBackend()
	if err != nil {
		return nil, err
	}
	kp := backend.KeyProvider()
	signer, err := p.nodeSigner(ctx, kp)
	if err != nil {
		return nil, err
	}
	nodeKey := &NodeKey{Provider: kp, Attributes: p.nodeKeyAttributes(kp)}

	leaf, issuers, err := p.issueNodeLeaf(ctx, issuer, anchorPEM, signer)
	if err != nil {
		return nil, err
	}

	// The presented chain carries the issuer and every ancestor below the
	// root, so peers that trust only the root verify it (#3426).
	chain, err := p.verifyLeafAgainstAnchor(leaf, append(anchorIntermediates(anchorPEM), issuers...), anchorPEM)
	if err != nil {
		return nil, err
	}

	if err := p.cacheIdentity(certsToPEM(append([]*x509.Certificate{leaf}, chain...)...), anchorPEM); err != nil {
		return nil, err
	}

	// When we pre-staged the CA (no running CA was supplied), persist the FULL
	// CA certificate set so the runtime CA can adopt it before Load. The anchor
	// bundle alone is insufficient — Load verifies every configured intermediate,
	// not just the selected issuing one.
	if p.opts.CAConfig != nil {
		if err := p.persistStagedCACerts(ctx, issuer); err != nil {
			return nil, err
		}
	}

	tlsCert, err := signerCertificate(certsToPEM(leaf), chain, signer)
	if err != nil {
		return nil, err
	}

	p.logger.Info("first-node cluster identity issued from TrustedCA",
		"cluster_ca_cn", p.opts.ClusterCACN,
		"key_backend", p.keyBackendName(),
		"spiffe", p.expectedNodeURI())
	return p.finishACME(tlsCert, anchorPEM, nodeKey)
}

// issueNodeLeaf builds a CSR over the node key and signs it — from the named
// cluster identity when ClusterCACN is set (and the issuer supports
// per-identity issuance), else the issuer's default issuing identity. The
// certificate carries the SPIFFE node SAN and the key-provenance OID. It
// returns the leaf and the issuer certificates known beside anchorPEM, the
// issuer's CA bundle: the named identity's issuerCertificates, read before the
// leaf is signed, or the default identity's own certificate.
func (p *Provisioner) issueNodeLeaf(ctx context.Context, issuer CAIssuer, anchorPEM []byte, signer crypto.Signer) (*x509.Certificate, []*x509.Certificate, error) {
	nodeURI := p.expectedNodeURI()
	uri, err := url.Parse(nodeURI)
	if err != nil {
		return nil, nil, &errs.Wrapped{Msg: fmt.Sprintf("clusterca: invalid node URI %q", nodeURI), Err: err}
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: fmt.Sprintf("raft-node-%d", p.opts.NodeID)},
		URIs:    []*url.URL{uri},
	}, signer)
	if err != nil {
		return nil, nil, &errs.Wrapped{Msg: "clusterca: create node CSR", Err: err}
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	// The node's transport certificate belongs to the system tenant.
	opts := &ca.SignOptions{
		TenantID:    qrdbsdk.SystemTenantID,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}

	// Stamp the verified key-provenance OID (tp-keyStore): the CA records
	// where this node's key lives so relying parties can ratchet policy.
	if ext, extErr := ca.CreateTPKeyStoreExtension(p.keyBackendName()); extErr == nil {
		opts.ExtraExtensions = append(opts.ExtraExtensions, ext)
	}

	var issuers []*x509.Certificate
	if p.opts.ClusterCACN != "" {
		identityIssuer, ok := issuer.(ca.IdentityIssuer)
		if !ok {
			return nil, nil, &ErrMissingOption{Field: "CA (must support per-identity issuance for ClusterCACN)", Mode: p.firstNodeMode()}
		}
		clusterSigner, clusterCert, err := identityIssuer.IssuerForIdentity(ctx, p.opts.ClusterCACN)
		if err != nil {
			return nil, nil, err
		}
		opts.Signer = clusterSigner
		opts.IssuerCert = clusterCert
		issuers, err = issuerCertificates(ctx, issuer, clusterCert, anchorPEM, uri)
		if err != nil {
			return nil, nil, err
		}
	} else if cert, err := issuer.CACertificate(); err == nil && cert != nil {
		issuers = []*x509.Certificate{cert}
	}

	leaf, err := issuer.SignCSR(ctx, csrPEM, opts)
	if err != nil {
		return nil, nil, &errs.Wrapped{Msg: "clusterca: sign node leaf", Err: err}
	}
	return leaf, issuers, nil
}

// certificateReader is implemented by a CA that reads the certificates it
// stores by name, as the pkg/ca CA does.
type certificateReader interface {
	Certificate(ctx context.Context, attrs *types.KeyAttributes) (*x509.Certificate, error)
}

// certificateStorer is implemented by a CA that gives access to its certificate
// store, as the pkg/ca CA does. Its Certificate answers from the certificates it
// loaded at start, so a renewal imported since then is only in the store.
type certificateStorer interface {
	CertStore() certstore.CertStore
}

// issuerCertificates returns the certificates a node certificate signed by cert
// can chain through: cert, its other certificates in anchorPEM, and all their
// parents up to the self-signed roots. anchorPEM is the default issuer's chain,
// so it can lack a sibling of that issuer and the sibling's own parents, or
// hold only an expired certificate of a renewed parent; the CA's stored
// certificates are candidates as well. It fails when no path through them
// reaches a root of anchorPEM for both sides of mutual TLS and for a node named
// nodeURI, before a leaf is signed that this node could not present. The error
// then names each parent the store did not supply; with a usable path, such a
// parent is not needed.
func issuerCertificates(ctx context.Context, issuer CAIssuer, cert *x509.Certificate, anchorPEM []byte, nodeURI *url.URL) ([]*x509.Certificate, error) {
	bundled, err := ca.ParsePEMCertificateChain(anchorPEM)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "clusterca: trust anchor bundle", Err: err}
	}
	known := []*x509.Certificate{cert}
	for _, other := range bundled {
		if !other.Equal(cert) && bytes.Equal(other.RawSubject, cert.RawSubject) && publicKeysEqual(other.PublicKey, cert.PublicKey) {
			known = append(known, other)
		}
	}

	var failures []error
	for i := 0; i < len(known); i++ {
		if selfSigned(known[i]) {
			continue
		}
		parents, err := parentCertificates(ctx, issuer, known[i], bundled)
		if err != nil {
			failures = append(failures, &errs.Wrapped{Msg: fmt.Sprintf("issuer %q of certificate %q",
				known[i].Issuer.CommonName, known[i].Subject.CommonName), Err: err})
		}
		for _, parent := range parents {
			if !slices.ContainsFunc(known, parent.Equal) {
				known = append(known, parent)
			}
		}
	}

	if err := verifyNodePath(cert, known, bundled, nodeURI); err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("clusterca: cluster CA %q has no usable path to its root", cert.Subject.CommonName),
			Err: errors.Join(append(failures, err)...)}
	}
	return known, nil
}

// verifyNodePath checks that a node certificate for nodeURI signed by the key of
// cert has a path through known to a root of bundled for both sides of mutual
// TLS. Certificate verification applies name constraints to the names of a leaf,
// so it runs on a stand-in for the node certificate. A temporary key signs the
// stand-in and takes the place of the key of cert in copies of its certificates:
// the CA key signs nothing. The copies keep their signed bytes, so their own
// signatures verify as before.
func verifyNodePath(cert *x509.Certificate, known, bundled []*x509.Certificate, nodeURI *url.URL) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	rekeyed := func(c *x509.Certificate) *x509.Certificate {
		if !bytes.Equal(c.RawSubject, cert.RawSubject) || !publicKeysEqual(c.PublicKey, cert.PublicKey) {
			return c
		}
		standIn := *c
		standIn.PublicKeyAlgorithm, standIn.PublicKey = x509.ECDSA, key.Public()
		return &standIn
	}

	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		URIs:      []*url.URL{nodeURI},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}, rekeyed(cert), key.Public(), key)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}

	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), CurrentTime: now}
	for _, c := range bundled {
		if selfSigned(c) {
			opts.Roots.AddCert(rekeyed(c))
		}
	}
	for _, c := range known {
		opts.Intermediates.AddCert(rekeyed(c))
	}
	_, err = mutualTLSPaths(leaf, opts)
	return err
}

// parentCertificates returns the certificates whose key signed cert: all of
// bundled, and those the CA has under the issuer's name, the one it loaded and
// the one in its certificate store. The error says why one of these is missing;
// the parents found are returned with it.
func parentCertificates(ctx context.Context, issuer CAIssuer, cert *x509.Certificate, bundled []*x509.Certificate) ([]*x509.Certificate, error) {
	signed := func(candidate *x509.Certificate) bool {
		return bytes.Equal(candidate.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(candidate) == nil
	}
	var parents []*x509.Certificate
	for _, candidate := range bundled {
		if signed(candidate) {
			parents = append(parents, candidate)
		}
	}
	reader, ok := issuer.(certificateReader)
	if !ok {
		return parents, &errs.Message{Msg: "the CA does not read stored certificates"}
	}
	loaded, err := reader.Certificate(ctx, &types.KeyAttributes{CN: cert.Issuer.CommonName})
	if err != nil {
		return parents, err
	}
	candidates := []*x509.Certificate{loaded}
	var unread error
	if storer, ok := issuer.(certificateStorer); ok && storer.CertStore() != nil {
		stored, err := storer.CertStore().GetCertificate(cert.Issuer.CommonName)
		if err != nil {
			unread = &errs.Wrapped{Msg: "read the certificate store", Err: err}
		}
		candidates = append(candidates, stored)
	}
	found := false
	for _, candidate := range candidates {
		if candidate != nil && signed(candidate) {
			parents = append(parents, candidate)
			found = true
		}
	}
	if !found {
		return parents, errors.Join(&errs.Message{Msg: "the stored certificate of that name did not sign it"}, unread)
	}
	return parents, unread
}

// selfSigned reports whether cert is a root: its names match and its own key
// verifies its signature. Equal names alone also fit an intermediate that the
// previous key of the same CA signed during a key rollover.
func selfSigned(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(cert) == nil
}

// stageBootstrapCA constructs the TrustedCA from CAConfig over in-memory cert
// and serial stores and initializes it. Init generates the identity keys
// directly into their FINAL keystores (the injected key backend — software /
// TPM / HSM, all persistent) via the CA's own routing, so no key material is
// ever copied. The (public) CA certificates it produces are carried forward
// to the runtime CA through the anchor bundle written to the node cache; the
// runtime CA's initializeCA imports them and Load()s, so Init never runs a
// second time.
//
// The bootstrap cert/serial stores are deliberately in-memory (not disk): the
// node certificate and trust-anchor bundle persist via cacheIdentity, and the
// growth guard below fails closed if a first-boot pre-stage is attempted when
// identity keys already exist — so the persistent state that matters survives
// a restart while the transient bootstrap CA instance does not.
func (p *Provisioner) stageBootstrapCA(ctx context.Context) (CAIssuer, error) {
	if p.opts.CAConfig == nil {
		return nil, &ErrMissingOption{Field: "CAConfig", Mode: p.firstNodeMode()}
	}
	rootIdentity := p.opts.CAConfig.RootIdentity()
	if rootIdentity == nil {
		return nil, &ErrMissingOption{Field: "CAConfig.Identity", Mode: p.firstNodeMode()}
	}

	keystoreBackend, err := p.resolveBackend(string(rootIdentity.GetStoreType()))
	if err != nil {
		return nil, err
	}

	// Guard against forking a second root: identity keys already present with
	// no cached node certificate is the grown-from-standalone shape, which
	// must fail closed (see ErrExistingCAWithoutStagedCerts). An offline
	// root has no key on the node, so there is none to fork: its children's
	// keys surviving a restart are its waiting state.
	offlineRoot := rootIdentity.IsOfflineRoot()
	if !offlineRoot {
		rootAttrs, err := rootIdentity.ToKeyAttributes(ctx)
		if err != nil {
			return nil, err
		}
		if _, err := keystoreBackend.Signer(ctx, rootAttrs); err == nil {
			return nil, &ErrExistingCAWithoutStagedCerts{Identity: rootIdentity.Subject.CommonName}
		}
	}

	stagingCertStore, err := certstore.New(&certstore.Config{
		DAOs: dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()),
	})
	if err != nil {
		return nil, err
	}

	// p.opts.Backends resolves a key backend by name, and the StoreType names
	// line up with those backend names (software, tpm2, ...), so it doubles
	// as the per-StoreType resolver every CA signing key is routed through.
	backendForStore := func(cn string, st types.StoreType) (xkms.Backend, error) {
		return p.resolveBackend(string(st))
	}

	bootstrapCA, err := ca.NewHierarchicalCA(&ca.MultiIdentityParams{
		Config:          p.opts.CAConfig,
		KeyStore:        keystoreBackend,
		CertStore:       stagingCertStore,
		SerialGen:       ca.NewSerialGenerator(ca.NewMemoryStorage()),
		RevocationStore: storage.NewMemory(),
		BackendForStore: backendForStore,
		// Internal opt-out, never set from configuration: this CA runs
		// before the go-qrdb node exists, so it has no verifiable log and
		// issues without a transparency log entry; the warning below says
		// so (#2661). The node's own CA logs every certificate it issues
		// to the issuance log (pkg/server caIssuanceLog, SPEC row
		// transparency-log).
		UnloggedIssuance: true,
	})
	if err != nil {
		return nil, err
	}
	p.logger.Warn("ca: certificates are issued without a transparency log entry until the verifiable log is connected",
		"ca", "cluster bootstrap", "spec_row", "transparency-log")
	err = bootstrapCA.Init(ctx)
	if offlineRoot && errors.Is(err, ca.ErrAwaitingIssuedCA) {
		err = p.resumeOfflineImport(ctx, bootstrapCA)
	}
	if err != nil {
		return nil, &errs.Wrapped{Msg: "clusterca: pre-stage CA init", Err: err}
	}
	p.logger.Info("bootstrap CA pre-staged (keys in final keystores, certs cached for adoption)",
		"identities", len(p.opts.CAConfig.Identity))
	return bootstrapCA, nil
}

// resumeOfflineImport completes a pre-staged CA under an offline root from
// the waiting state the data directory keeps: it imports every certificate
// in offlineIssuedDir, then writes the signing request of each child still
// waiting to offlineRequestsDir and reports ca.ErrAwaitingIssuedCA, so the
// start after the offline signing resumes here. The children's keys are in
// their final keystores, so each start asks for the same keys.
func (p *Provisioner) resumeOfflineImport(ctx context.Context, issuer CAIssuer) error {
	offline, ok := issuer.(ca.OfflineRootCA)
	if !ok {
		return ca.ErrAwaitingIssuedCA
	}
	issuedDir := filepath.Join(p.opts.DataDir, offlineIssuedDir)
	issued, err := filepath.Glob(filepath.Join(issuedDir, "*.pem"))
	if err != nil {
		return err
	}
	for _, path := range issued {
		certPEM, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if _, err := offline.ImportIssuedCA(ctx, certPEM); err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("clusterca: import offline-signed certificate %s", path), Err: err}
		}
	}
	requests, err := offline.OfflineSigningRequests(ctx)
	if err != nil {
		return err
	}
	if len(requests) == 0 {
		return nil
	}
	requestsDir := filepath.Join(p.opts.DataDir, offlineRequestsDir)
	if err := os.MkdirAll(requestsDir, 0o700); err != nil {
		return err
	}
	for _, r := range requests {
		path := filepath.Join(requestsDir, offlineRequestFileName(r.CommonName))
		if err := os.WriteFile(path, r.CSR, 0o600); err != nil {
			return err
		}
	}
	p.logger.Warn("cluster CA waits for its offline-signed certificates: sign each request and place the certificates in the issued directory, then start again",
		"requests", requestsDir, "issued", issuedDir, "waiting", len(requests))
	return &errs.Wrapped{
		Msg: fmt.Sprintf("clusterca: %d signing requests in %s wait for the offline root; place the signed certificates in %s", len(requests), requestsDir, issuedDir),
		Err: ca.ErrAwaitingIssuedCA,
	}
}

// offlineRequestFileName names the request file of an identity: its common
// name with every character other than a letter, a digit, '-' or '.'
// replaced by '_', followed by the first 16 hex digits of the SHA-256 of the
// full common name, so two distinct names that sanitise alike ("Policy CA"
// and "Policy_CA") never share a file.
func offlineRequestFileName(cn string) string {
	name := []rune(cn)
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
		default:
			name[i] = '_'
		}
	}
	sum := sha256.Sum256([]byte(cn))
	return string(name) + "-" + hex.EncodeToString(sum[:8]) + ".csr.pem"
}

// persistStagedCACerts writes the full CA certificate set (root + every
// configured intermediate) from the pre-staged bootstrap CA to
// StagedCACertsPath, for the runtime CA to adopt before Load.
func (p *Provisioner) persistStagedCACerts(ctx context.Context, issuer CAIssuer) error {
	identityIssuer, ok := issuer.(ca.IdentityIssuer)
	if !ok {
		// Cannot enumerate identities; the anchor bundle remains the fallback.
		return nil
	}
	var certs []*x509.Certificate
	for i := range p.opts.CAConfig.Identity {
		cn := p.opts.CAConfig.Identity[i].Subject.CommonName
		if p.opts.CAConfig.Identity[i].IsOfflineRoot() {
			// No signer on the node: the certificate is the bundle's root.
			cert, err := bundleRoot(issuer, cn)
			if err != nil {
				return err
			}
			certs = append(certs, cert)
			continue
		}
		_, cert, err := identityIssuer.IssuerForIdentity(ctx, cn)
		if err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("clusterca: collect staged CA cert %q", cn), Err: err}
		}
		certs = append(certs, cert)
	}
	if err := os.MkdirAll(p.opts.DataDir, 0o700); err != nil {
		return err
	}
	// CA certificates are public — the private keys stay in the keystore.
	return os.WriteFile(StagedCACertsPath(p.opts.DataDir), certsToPEM(certs...), 0o644) // #nosec G306 - CA certificates are public
}

// bundleRoot returns the self-signed certificate named cn from the issuer's
// CA bundle: the certificate of an offline root, whose identity has no
// signer on the node.
func bundleRoot(issuer CAIssuer, cn string) (*x509.Certificate, error) {
	bundle, err := issuer.CABundle()
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("clusterca: collect staged CA cert %q", cn), Err: err}
	}
	for rest := bundle; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if cert.Subject.CommonName == cn && selfSigned(cert) {
			return cert, nil
		}
	}
	return nil, &errs.Message{Msg: fmt.Sprintf("clusterca: collect staged CA cert %q: not in the CA bundle", cn)}
}

// ---------------------------------------------------------------------------
// Joining node
// ---------------------------------------------------------------------------

// enrollJoiner fetches the cluster trust anchor via truststrap and obtains
// this node's transport certificate through ACME enroll-01 TPM attestation
// against an existing cluster node.
func (p *Provisioner) enrollJoiner(ctx context.Context) (*Result, error) {
	if p.opts.ACME.DirectoryURL == "" {
		return nil, &ErrMissingOption{Field: "ACME.DirectoryURL", Mode: "acme joiner"}
	}
	backendName := p.keyBackendName()
	if backendName != "tpm2" {
		// Not a missing code path: the cluster CA's ACME server offers only
		// TPM-attested challenges (enroll-01/endorse-01/device-attest-01) for
		// the IP/permanent-identifier authorization a joining node presents,
		// and none of them is satisfiable without a real TPM. See
		// ErrACMEBackendUnsupported's doc comment for the security property
		// this loses and the join modes that do not require it.
		return nil, &ErrACMEBackendUnsupported{KeyBackend: backendName}
	}

	anchorPEM, err := clusterenroll.FetchAnchor(ctx, p.buildEnrollOptions(), p.logger)
	if err != nil {
		return nil, err
	}

	backend, err := p.nodeKeyBackend()
	if err != nil {
		return nil, err
	}
	provider, ok := backend.(tpmProvider)
	if !ok {
		return nil, &ErrNoTPM{KeyBackend: backendName}
	}
	tpm := provider.TPM()

	client, err := p.newACMEClient(anchorPEM)
	if err != nil {
		return nil, err
	}
	// The permanent-identifier is the full Raft address: it is the node ID
	// the cluster CA stamps into spiffe://<td>/node/<id> once it finds the
	// address in its membership, and the server dials only its host, on the
	// challenge port.
	enrollment, err := client.EnrollDevice(ctx, &acmeclient.EnrollmentConfig{
		Challenge:  string(acmeclient.ChallengeTypeEnroll01),
		IPAddress:  p.opts.RaftAddress,
		Port:       p.opts.ACME.ChallengePort,
		ListenHost: p.opts.ACME.ChallengeHost,
		TPMModule:  acmeclient.NewXKMSTPMAdapter(tpm, provider.KeyBackend()),
	})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "clusterca: acme enrollment", Err: err}
	}

	signer, err := idevidSigner(backend, backendName)
	if err != nil {
		return nil, err
	}
	tlsCert, err := p.adoptEnrollment(enrollment, anchorPEM, signer)
	if err != nil {
		return nil, err
	}

	p.logger.Info("cluster identity enrolled via ACME enroll-01 TPM attestation",
		"directory_url", p.opts.ACME.DirectoryURL,
		"spiffe", p.expectedNodeURI())
	// The IDevID key is a signing-only TPM key: no NodeKey for key agreement.
	return p.finishACME(tlsCert, anchorPEM, nil)
}

// adoptEnrollment verifies the certificate an enrollment delivered, caches it
// with its issuer chain and returns the identity signer presents with it. The
// cluster issuer may be a sibling of the CA's default issuer, which the anchor
// bundle does not list, so its certificate is taken from the delivered chain.
// That chain is unauthenticated path material: only the roots of the
// bootstrapped anchorPEM are trusted, never a root the chain ends in.
func (p *Provisioner) adoptEnrollment(enrollment *acmeclient.EnrollmentResult, anchorPEM []byte, signer crypto.Signer) (*tls.Certificate, error) {
	leaf := enrollment.IDevIDCertificate
	if leaf == nil {
		return nil, &ErrAnchorMismatch{Reason: "acme enrollment returned no IDevID certificate"}
	}
	known := append(anchorIntermediates(anchorPEM), anchorIntermediates(certsToPEM(enrollment.Chain...))...)
	path, err := p.verifyLeafAgainstAnchor(leaf, known, anchorPEM)
	if err != nil {
		return nil, err
	}
	if !publicKeysEqual(leaf.PublicKey, signer.Public()) {
		return nil, &ErrAnchorMismatch{Reason: "acme enrollment certificate public key does not match the TPM IDevID key"}
	}
	if err := p.cacheIdentity(certsToPEM(append([]*x509.Certificate{leaf}, path...)...), anchorPEM); err != nil {
		return nil, err
	}
	return signerCertificate(certsToPEM(leaf), path, signer)
}

// newACMEClient builds an ACME client that trusts exactly the fetched
// cluster anchor. Account state is ephemeral: the account key is generated
// per enrollment and registration is idempotent server-side.
func (p *Provisioner) newACMEClient(anchorPEM []byte) (*acmeclient.Client, error) {
	accountKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	stateKV, err := kvadapter.New(storage.NewMemory())
	if err != nil {
		return nil, err
	}
	factory, err := acmeobjstore.NewFactoryFromKVStore(stateKV)
	if err != nil {
		return nil, err
	}
	accountDAO, err := factory.AccountDAO()
	if err != nil {
		return nil, err
	}
	return acmeclient.NewClient(&acmeclient.Params{
		AccountSigner: accountKey,
		Config: &acmeclient.Config{
			DirectoryURL:   p.opts.ACME.DirectoryURL,
			SystemCertPool: false,
			TrustedRoots:   []string{string(anchorPEM)},
		},
		Logger:  p.logger,
		Storage: accountDAO,
	})
}

// publicKeysEqual compares two public keys using their Equal method.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	if ae, ok := a.(equaler); ok {
		return ae.Equal(b)
	}
	return false
}
