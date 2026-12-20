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

package ca

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// An offline root (go-xkms#3061) is a root identity held as a certificate
// only (Identity.CertificateFile): its key never reaches this node. Init
// stores the root certificate and gives each child of the root a key and a
// signing request; the CA then waits (ErrAwaitingIssuedCA) until
// ImportIssuedCA brings every certificate the offline root signed. Identities
// below those children are created on this node as usual once their parent
// is imported. Nothing here ever needs the root key.

// OfflineSigningRequest is the signing request of one child of an offline
// root. It is provider.OfflineSigningRequest, so pkg/xkms reads it without
// importing pkg/ca.
type OfflineSigningRequest = provider.OfflineSigningRequest

// OfflineRootCA is the part of a CA that works under an offline root
// (provider.OfflineRootCA).
type OfflineRootCA = provider.OfflineRootCA

var _ OfflineRootCA = (*CA)(nil)

var (
	oidExtKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidExtExtendedKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// notReady is the error of an operation that needs a working CA.
func (ca *CA) notReady() error {
	if ca.awaiting.Load() {
		return &errs.Joined{Lead: ErrAwaitingIssuedCA, Cause: ErrNotInitialized}
	}
	return ErrNotInitialized
}

// resumeAwaiting returns nil when the CA is ready, first completing a
// waiting offline hierarchy from storage (#3400): a replica that waits while
// another node completes the import becomes ready at its next issuance,
// without anyone calling the import endpoints on it. It never waits for
// ca.mu: while another call holds it, the CA is reported as not ready yet.
// provision is false for a read-only request (the CA certificate, the
// bundle, a verification, a revocation lookup): it only adopts what is
// stored, and never creates a key or issues a descendant. It returns
// ErrAwaitingIssuedCA (joined with ErrNotInitialized) while the hierarchy
// waits for a signature, and the refresh's own error when it fails.
func (ca *CA) resumeAwaiting(ctx context.Context, provision bool) error {
	return ca.resumeAwaitingFor(ctx, provision, "")
}

// resumeAwaitingFor is resumeAwaiting for an issuing request signed by the
// CA named issuerCN ("" for the selected issuer): the request is refused
// once the earliest certificate of that issuer's own offline chain expires
// (#3405, #3413), a sibling's chain never deciding it.
func (ca *CA) resumeAwaitingFor(ctx context.Context, provision bool, issuerCN string) error {
	if !ca.initialized.Load() {
		if !ca.awaiting.Load() || !ca.mu.TryLock() {
			return ca.notReady()
		}
		// A refresh failure (storage, keys, audit, revocations) is the
		// caller's error, never reported as a missing signature (#3403,
		// #3405); ErrAwaitingIssuedCA is kept for a hierarchy that waits.
		_, err := ca.offlinePending(ctx, provision)
		ca.mu.Unlock()
		if err != nil {
			return err
		}
		if !ca.initialized.Load() {
			return ca.notReady()
		}
	}
	// A node keeps running past its issuer's validity: an issuing request
	// is refused once the earliest certificate of the issuer's offline
	// chain expires, on the importing node as on a restarted one (#3405).
	if !provision {
		return nil
	}
	notAfter := ca.offlineNotAfter(issuerCN)
	if notAfter != 0 && time.Now().Unix() > notAfter && ca.adoptOfflineRenewal(ctx) {
		notAfter = ca.offlineNotAfter(issuerCN)
	}
	if notAfter != 0 && time.Now().Unix() > notAfter {
		return &errs.Detail{Err: ErrCertificateExpired, Detail: fmt.Sprintf(
			"the offline CA chain of %s expired at %s; import a renewed certificate",
			cmp.Or(issuerCN, "the selected issuer"), time.Unix(notAfter, 0).UTC().Format(time.RFC3339))}
	}
	return nil
}

// offlineNotAfter is the earliest expiry, in Unix seconds, of the offline
// chain of the issuer named issuerCN ("" for the selected issuer), 0 when
// none is tracked.
func (ca *CA) offlineNotAfter(issuerCN string) int64 {
	if issuerCN == "" {
		return ca.offlineChainNotAfter.Load()
	}
	if chains := ca.offlineIssuerNotAfter.Load(); chains != nil {
		return (*chains)[issuerCN]
	}
	return 0
}

// adoptOfflineRenewal rebuilds, on a working CA whose offline chain has
// expired, the active chain from the stored hierarchy (#3339): a renewal
// another node imported is adopted at the first issuing request that needs
// it. It reports whether the chain was rebuilt; it never waits for ca.mu.
func (ca *CA) adoptOfflineRenewal(ctx context.Context) bool {
	if !ca.config.RootIdentity().IsOfflineRoot() || !ca.mu.TryLock() {
		return false
	}
	defer ca.mu.Unlock()
	active := ca.offlineActive.Load()
	if active == nil {
		return false
	}
	renewed := false
	for cn, der := range *active {
		held, err := ca.revocationStore.Get(ctx, offlineImportKey(cn))
		if err == nil && !bytes.Equal(held, der) {
			renewed = true
			break
		}
	}
	if !renewed {
		return false
	}
	_, err := ca.resumeOfflineHierarchy(ctx, true)
	// A child still waiting for its renewal leaves the working CA as it
	// is: its requests stay refused by the expiry check.
	ca.awaiting.Store(false)
	return err == nil
}

// offlineImportKeyPrefix keys, in the replicated revocation store, the
// certificate an import claimed for a child of the offline root.
const offlineImportKeyPrefix = "ca/offline-import/"

// offlineImportKey is the claim key of the child of the root named cn.
func offlineImportKey(cn string) string {
	return offlineImportKeyPrefix + cn
}

// AwaitingIssuedCA lists the identities still waiting for the certificate
// the offline root signs, as the stored hierarchy has them.
func (ca *CA) AwaitingIssuedCA(ctx context.Context) ([]string, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.offlinePending(ctx, false)
}

// offlinePending reads from the store which children of the offline root
// still wait for their certificate. The state is the stored hierarchy, not
// this node's memory: another node may have imported since, and then this
// node resumes from what it reads. Called with ca.mu held.
func (ca *CA) offlinePending(ctx context.Context, provision bool) ([]string, error) {
	if !ca.config.RootIdentity().IsOfflineRoot() {
		return nil, ErrNotOfflineRoot
	}
	if ca.initialized.Load() {
		return nil, nil
	}
	if ca.rootCert == nil {
		return nil, ErrNotInitialized
	}
	pending, err := ca.resumeOfflineHierarchy(ctx, provision)
	if err != nil && !errors.Is(err, ErrAwaitingIssuedCA) {
		return nil, err
	}
	return pending, nil
}

// OfflineSigningRequests returns a signing request for each child of the
// offline root that waits for its certificate in the stored hierarchy. The
// requests are the one listing of what is awaited: one per waiting child.
func (ca *CA) OfflineSigningRequests(ctx context.Context) ([]OfflineSigningRequest, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	// Listing is read-only (certs:read): it never issues or stores a CA
	// certificate; descendants are provisioned by an import (#3400).
	pending, err := ca.offlinePending(ctx, false)
	if err != nil {
		return nil, err
	}
	requests := make([]OfflineSigningRequest, 0, len(pending))
	for _, cn := range pending {
		identity := ca.identityByCN(cn)
		signer, err := ca.getSignerFor(ctx, identity)
		if err != nil {
			return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to get the key of %q", cn), Err: err}
		}
		extensions, err := requestedCAExtensions(identity)
		if err != nil {
			return nil, err
		}
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:         identity.Subject.ToPkixName(),
			ExtraExtensions: extensions,
		}, signer)
		if err != nil {
			return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to create the signing request of %q", cn), Err: err}
		}
		requests = append(requests, OfflineSigningRequest{
			CommonName: cn,
			CSR:        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
		})
	}
	return requests, nil
}

// ImportIssuedCA stores a certificate the offline root signed for a waiting
// child of the root, after checking it is that child's: its key, signed by
// the root, a CA certificate no longer in path length than the identity's,
// valid now, and for the TPM endorsement intermediate an EK-only CA. When
// the last one arrives, the rest of the hierarchy is created and the CA
// works.
func (ca *CA) ImportIssuedCA(ctx context.Context, data []byte) (string, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	// The pending state is read without provisioning (#3405): a refused
	// import stores nothing, not even a descendant an earlier import left
	// unprovisioned. Writes resume only once the certificate is recognized
	// as a valid import or a retry of an accepted one.
	pending, err := ca.offlinePending(ctx, false)
	if err != nil {
		return "", err
	}

	refuse := func(detail string) error {
		return &errs.Detail{Err: ErrIssuedCARefused, Detail: detail}
	}
	cert, err := parseOneCertificate(data)
	if err != nil {
		return "", &errs.Joined{Lead: ErrIssuedCARefused, Detail: "not a certificate", Cause: err}
	}
	// A retry of an import whose certificate was stored (its response lost,
	// or its activation failed) reports the identity it was imported for,
	// however many siblings are still awaited (#3400).
	if cn, err := ca.importedFor(ctx, cert.Raw); err != nil || (cn != "" && !slices.Contains(pending, cn)) {
		if err != nil {
			return cn, err
		}
		// On a working CA the walk completes a renewal whose audit record
		// or certificate write failed (#3339): reconcileOfflineClaim stores
		// the claim's certificate after the audit record and activates it.
		if _, err := ca.resumeOfflineHierarchy(ctx, true); err != nil && !errors.Is(err, ErrAwaitingIssuedCA) {
			return cn, err
		}
		return cn, nil
	}
	if ca.initialized.Load() {
		return ca.renewIssuedCA(ctx, cert)
	}
	if len(pending) == 0 {
		return "", refuse("no certificate is awaited")
	}

	var identity *Identity
	var pub crypto.PublicKey
	for _, cn := range pending {
		candidate := ca.identityByCN(cn)
		signer, err := ca.getSignerFor(ctx, candidate)
		if err != nil {
			return "", &errs.Wrapped{Msg: fmt.Sprintf("failed to get the key of %q", cn), Err: err}
		}
		if publicKeyEqual(signer.Public(), cert.PublicKey) {
			identity, pub = candidate, signer.Public()
			break
		}
	}
	if identity == nil {
		return "", refuse(fmt.Sprintf("%q certifies another key than the awaited identities' keys", cert.Subject.CommonName))
	}
	if err := checkIssuedCA(identity, issuerDepths(offlineIssuerParents(ca.config))[identity.Subject.CommonName], ca.rootCert, cert, pub); err != nil {
		return "", err
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return "", refuse(fmt.Sprintf("%q is valid from %s to %s, not now", identity.Subject.CommonName,
			cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339)))
	}

	cn := identity.Subject.CommonName
	if err := ca.claimOfflineImport(ctx, identity, pub, cert.Raw); err != nil {
		return "", err
	}
	if err := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, cn); err != nil {
		return "", err
	}
	if err := ca.publishOfflineClaim(ctx, cn, cert); err != nil {
		return "", err
	}
	if _, err := ca.resumeOfflineHierarchy(ctx, true); err != nil && !errors.Is(err, ErrAwaitingIssuedCA) {
		return cn, err
	}
	return cn, nil
}

// renewIssuedCA imports, on a working CA, a certificate the offline root
// renewed for one of its children (#3413). The renewal certifies the key
// the child already holds, passes the import checks against the configured
// root, and outlasts the active certificate; it replaces the import claim
// through a guarded swap, is stored after the audit record, and the active
// chain is rebuilt from it. An expired child on a restarted node waits as
// an ordinary pending import instead (resumeOfflineHierarchy). Called with
// ca.mu held.
func (ca *CA) renewIssuedCA(ctx context.Context, cert *x509.Certificate) (string, error) {
	refuse := func(detail string) error {
		return &errs.Detail{Err: ErrIssuedCARefused, Detail: detail}
	}
	rootCN := ca.config.RootIdentity().Subject.CommonName
	parents := offlineIssuerParents(ca.config)
	var identity *Identity
	var pub crypto.PublicKey
	for _, candidate := range ca.config.IntermediateIdentities() {
		if parents[candidate.Subject.CommonName] != rootCN {
			continue
		}
		signer, err := ca.getSignerFor(ctx, &candidate)
		if err != nil {
			return "", &errs.Wrapped{Msg: fmt.Sprintf("failed to get the key of %q", candidate.Subject.CommonName), Err: err}
		}
		if publicKeyEqual(signer.Public(), cert.PublicKey) {
			identity, pub = ca.identityByCN(candidate.Subject.CommonName), signer.Public()
			break
		}
	}
	if identity == nil {
		return "", refuse(fmt.Sprintf("%q certifies none of the offline root's children's keys", cert.Subject.CommonName))
	}
	cn := identity.Subject.CommonName
	// checkIssuedCA includes the validity window.
	if err := checkIssuedCA(identity, issuerDepths(parents)[cn], ca.rootCert, cert, pub); err != nil {
		return "", err
	}
	active, err := ca.certStore.GetCertificate(cn)
	if err != nil {
		return "", wrapCertLookupError(fmt.Sprintf("intermediate certificate %q", cn), err)
	}
	if !cert.NotAfter.After(active.NotAfter) {
		return "", refuse(fmt.Sprintf("%q expires at %s, not after the active certificate (%s): it is no renewal", cn,
			cert.NotAfter.UTC().Format(time.RFC3339), active.NotAfter.UTC().Format(time.RFC3339)))
	}

	// A stored descendant that would not chain to the renewal refuses it
	// before anything is replaced (#3339).
	if err := ca.checkRenewalDescendants(ctx, cn, parents, cert); err != nil {
		return "", err
	}

	// An issuer adopted from cluster staging has no import claim yet: the
	// renewal claims it through a guarded write (#3339).
	key := offlineImportKey(cn)
	held, err := ca.revocationStore.Get(ctx, key)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		claimed, err := ca.revocationStore.PutIfAbsent(ctx, key, cert.Raw)
		if err != nil {
			return "", &errs.Joined{Lead: ErrStorageError, Detail: "claim the import of " + cn, Cause: err}
		}
		if !claimed {
			return "", refuse(fmt.Sprintf("%q: another certificate claimed it meanwhile", cn))
		}
	case err != nil:
		return "", &errs.Joined{Lead: ErrStorageError, Detail: "read the import claim of " + cn, Cause: err}
	case !bytes.Equal(held, active.Raw):
		return "", refuse(fmt.Sprintf("%q: another certificate replaced the active certificate's claim", cn))
	default:
		swapper, ok := ca.revocationStore.(storage.CompareAndSwapper)
		if !ok {
			return "", refuse("the revocation store cannot replace an import claim")
		}
		swapped, _, err := swapper.CompareAndSwap(ctx, key, active.Raw, cert.Raw)
		if err != nil {
			return "", &errs.Joined{Lead: ErrStorageError, Detail: "replace the import claim of " + cn, Cause: err}
		}
		if !swapped {
			return "", refuse(fmt.Sprintf("%q: another certificate replaced the active certificate's claim", cn))
		}
	}
	if err := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, cn); err != nil {
		return "", err
	}
	if err := ca.publishOfflineClaim(ctx, cn, cert); err != nil {
		return "", err
	}
	if _, err := ca.resumeOfflineHierarchy(ctx, true); err != nil {
		return cn, err
	}
	return cn, nil
}

// checkRenewalDescendants refuses a renewal of the root's child cn that a
// stored descendant would no longer chain to (#3339): its name, its CA
// constraints or its key usage break the descendant's chain. It runs
// before the claim is replaced, so a refused renewal changes nothing.
func (ca *CA) checkRenewalDescendants(ctx context.Context, cn string, parents map[string]string, renewal *x509.Certificate) error {
	depths := issuerDepths(parents)
	for _, identity := range ca.config.IntermediateIdentities() {
		child := identity.Subject.CommonName
		if parents[child] != cn {
			continue
		}
		stored, err := ca.certStore.GetCertificate(child)
		if err != nil {
			if qrdbsdk.IsDAONotFound(err) {
				continue
			}
			return wrapCertLookupError(fmt.Sprintf("intermediate certificate %q", child), err)
		}
		signer, err := ca.getSignerFor(ctx, &identity)
		if err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("failed to get the key of %q", child), Err: err}
		}
		if err := checkOfflineDescendant(&identity, depths[child], renewal, stored, signer.Public()); err != nil {
			return &errs.Detail{Err: ErrIssuedCARefused, Detail: fmt.Sprintf(
				"%q: the stored certificate of %q would not chain to the renewal: %v", cn, child, err)}
		}
	}
	return nil
}

// importedFor is the child of the offline root whose import claim holds
// der, or "" when none does.
func (ca *CA) importedFor(ctx context.Context, der []byte) (string, error) {
	rootCN := ca.config.RootIdentity().Subject.CommonName
	for cn, parent := range offlineIssuerParents(ca.config) {
		if parent != rootCN {
			continue
		}
		held, err := ca.revocationStore.Get(ctx, offlineImportKey(cn))
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				continue
			}
			return "", &errs.Joined{Lead: ErrStorageError, Detail: "read the import claim of " + cn, Cause: err}
		}
		if bytes.Equal(held, der) {
			return cn, nil
		}
	}
	return "", nil
}

// claimOfflineImport makes the import of der for the child of the root
// named cn conditional on no other certificate having been imported for
// it: the first import writes its certificate under the identity's claim
// key with the store's guarded PutIfAbsent, so of two nodes importing at
// once only one certificate is ever stored. The same certificate again
// holds the claim (a retry after a failed store); another is refused
// unless the held one can no longer be stored (recoverOfflineClaim).
func (ca *CA) claimOfflineImport(ctx context.Context, identity *Identity, pub crypto.PublicKey, der []byte) error {
	cn := identity.Subject.CommonName
	key := offlineImportKey(cn)
	claimed, err := ca.revocationStore.PutIfAbsent(ctx, key, der)
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "claim the import of " + cn, Cause: err}
	}
	if claimed {
		return nil
	}
	held, err := ca.revocationStore.Get(ctx, key)
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "read the import claim of " + cn, Cause: err}
	}
	if bytes.Equal(held, der) {
		return nil
	}
	return ca.recoverOfflineClaim(ctx, identity, pub, held, der)
}

// recoverOfflineClaim handles a claim whose certificate was never stored
// (the identity is still awaited), #3400. A held certificate that is still
// acceptable is stored now, completing the earlier import, and the new one
// is refused. One that can no longer be stored (expired, or refused by the
// certificate store) is replaced by the new certificate through a guarded
// swap, so a corrected import is never blocked for good.
func (ca *CA) recoverOfflineClaim(ctx context.Context, identity *Identity, pub crypto.PublicKey, held, der []byte) error {
	cn := identity.Subject.CommonName
	refused := &errs.Detail{Err: ErrIssuedCARefused, Detail: fmt.Sprintf("%q: another certificate was imported for it", cn)}
	if prior, err := x509.ParseCertificate(held); err == nil {
		depth := issuerDepths(offlineIssuerParents(ca.config))[cn]
		// checkIssuedCA includes the validity window.
		if checkIssuedCA(identity, depth, ca.rootCert, prior, pub) == nil {
			// The mandatory audit record precedes the store here as on
			// the import path: a failed write stores nothing.
			if err := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, cn); err != nil {
				return err
			}
			err := ca.publishOfflineClaim(ctx, cn, prior)
			switch {
			case err == nil:
				return refused
			case !permanentStoreRefusal(err):
				// A transient or ambiguous failure (#3403, #3405) never
				// replaces a claim its owner may still be storing.
				return err
			}
		}
	}
	// The held certificate can never be stored: unparsable, refused by the
	// import checks (expired among them) or permanently refused by the
	// certificate store. It is replaced through a guarded swap.
	swapper, ok := ca.revocationStore.(storage.CompareAndSwapper)
	if !ok {
		return refused
	}
	swapped, _, err := swapper.CompareAndSwap(ctx, offlineImportKey(cn), held, der)
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "replace the unstored import claim of " + cn, Cause: err}
	}
	if !swapped {
		return refused
	}
	return nil
}

// permanentStoreRefusal reports whether the certificate store refused a
// certificate for what it is (invalid, outside its validity, revoked),
// which no retry changes, as opposed to a transient or ambiguous failure.
func permanentStoreRefusal(err error) bool {
	for _, refusal := range []error{certstore.ErrCertInvalid, certstore.ErrCertExpired, certstore.ErrCertNotYetValid,
		certstore.ErrCertRevoked, certstore.ErrInvalidCN, certstore.ErrInvalidIssuer} {
		if errors.Is(err, refusal) {
			return true
		}
	}
	return false
}

// publishOfflineClaim stores cert, the certificate the import claim of the
// root's child cn held, and then reads the claim again (#3403, #3405): the
// certificate write is unconditional, so a claim replaced meanwhile by
// another node is published over this write, and the import is refused.
// Each writer reads the claim after its own write, so the last write is
// always the claim's certificate and the claim and the served certificate
// agree.
func (ca *CA) publishOfflineClaim(ctx context.Context, cn string, cert *x509.Certificate) error {
	// Publication is conditional on the claim (#3413): a certificate whose
	// claim another replica holds is never written, so only an owner's
	// write can race a replacement of its claim. That window (a crash or a
	// failed read after the write below) is closed by
	// reconcileOfflineClaim on every activation walk.
	held, err := ca.revocationStore.Get(ctx, offlineImportKey(cn))
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "read the import claim of " + cn, Cause: err}
	}
	if bytes.Equal(held, cert.Raw) {
		if err := ca.certStore.StoreCertificate(cert); err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("failed to store the certificate of %q", cn), Err: err}
		}
		if held, err = ca.revocationStore.Get(ctx, offlineImportKey(cn)); err != nil {
			return &errs.Joined{Lead: ErrStorageError, Detail: "read the import claim of " + cn, Cause: err}
		}
		if bytes.Equal(held, cert.Raw) {
			return nil
		}
	}
	winner, err := x509.ParseCertificate(held)
	if err != nil {
		return &errs.Joined{Lead: ErrStorageError, Detail: "parse the import claim of " + cn, Cause: err}
	}
	if err := ca.certStore.StoreCertificate(winner); err != nil {
		return &errs.Wrapped{Msg: fmt.Sprintf("failed to store the certificate of %q", cn), Err: err}
	}
	return &errs.Detail{Err: ErrIssuedCARefused, Detail: fmt.Sprintf("%q: another certificate replaced this import's claim", cn)}
}

// reconcileOfflineClaim returns the certificate of a child of the offline
// root that activation uses: the stored one when it is what the import
// claim names, else the claim's certificate (#3413), stored over the other
// one on a provisioning walk after the mandatory audit record. A claim that
// cannot be stored (unparsable or refused by the import checks) never
// displaces a valid stored certificate: the next import replaces it
// (recoverOfflineClaim).
func (ca *CA) reconcileOfflineClaim(ctx context.Context, identity *Identity, depth int, pub crypto.PublicKey, stored *x509.Certificate, provision bool) (*x509.Certificate, error) {
	cn := identity.Subject.CommonName
	held, err := ca.revocationStore.Get(ctx, offlineImportKey(cn))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return stored, nil
		}
		return nil, &errs.Joined{Lead: ErrStorageError, Detail: "read the import claim of " + cn, Cause: err}
	}
	if bytes.Equal(held, stored.Raw) {
		return stored, nil
	}
	winner, err := x509.ParseCertificate(held)
	if err != nil || checkIssuedCA(identity, depth, ca.rootCert, winner, pub) != nil {
		return stored, nil
	}
	if provision {
		if err := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, cn); err != nil {
			return nil, err
		}
		if err := ca.certStore.StoreCertificate(winner); err != nil {
			return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to store the certificate of %q", cn), Err: err}
		}
	}
	return winner, nil
}

// initOfflineRoot is Init under an offline root: it stores the root
// certificate from its file and gives each child of the root its key.
// Called with ca.mu held.
// checkSingleOfflineRoot refuses a configuration that marks another
// identity as a root beside an offline root: the offline root is the only
// root, and every other identity is certified below it.
func checkSingleOfflineRoot(config *MultiIdentityCAConfig) error {
	root := config.RootIdentity()
	if root == nil || !root.IsOfflineRoot() {
		return nil
	}
	for _, identity := range config.IntermediateIdentities() {
		if identity.IsRoot {
			return &errs.Detail{Err: ErrInvalidConfig, Detail: fmt.Sprintf(
				"identity %q is marked as a root while %q is the offline root", identity.Subject.CommonName, root.Subject.CommonName)}
		}
	}
	return nil
}

func (ca *CA) initOfflineRoot(ctx context.Context) error {
	root := ca.config.RootIdentity()
	stored, err := ca.storedCertificates(ca.config.Identity)
	if err != nil {
		return err
	}
	if len(stored) > 0 {
		return &errs.Detail{Err: ErrCAStateExists, Detail: fmt.Sprintf("stored: certificates %q", stored)}
	}
	cert, err := readOfflineRootCertificate(root, issuerDepths(offlineIssuerParents(ca.config))[root.Subject.CommonName])
	if err != nil {
		return err
	}
	if err := ca.checkRootPin(root.Subject.CommonName, cert.PublicKey); err != nil {
		return err
	}
	if err := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, root.Subject.CommonName); err != nil {
		return err
	}
	if err := ca.certStore.StoreCertificate(cert); err != nil {
		return &errs.Wrapped{Msg: "failed to store the offline root certificate", Err: err}
	}
	ca.rootCert = cert
	_, err = ca.resumeOfflineHierarchy(ctx, true)
	return err
}

// resumeOfflineHierarchy walks the identities below an offline root in the
// order Init creates them. A child of the root gets its key and is either
// imported (its stored certificate is checked) or waits; an identity under
// a waiting one waits with it; any other is loaded, or created by its
// parent on this node. With nothing waiting the CA is made working. Called
// with ca.mu held; returns the children still waiting, in configuration
// order, and ErrAwaitingIssuedCA while something waits.
//
// provision false makes the walk read-only (#3400): an identity below an
// imported child whose certificate is not stored yet is neither issued nor
// stored; the CA stays waiting (ErrAwaitingIssuedCA, no child pending)
// until a provisioning walk (an import, Load or issuance) completes it.
// storedSignerFor is getSignerFor for an identity whose certificate cert the
// walk found stored. A cloud key made before keys carried their owner answers
// ErrKeyNotAdopted; a provisioning walk adopts it for the system tenant
// through adoptStoredCAKey, which has the backend compare the cloud key with
// cert's public key before it writes the owner, so a key that is not the
// certified one is refused unclaimed (go-xkms#3292). A read-only walk writes
// nothing and keeps ErrKeyNotAdopted.
func (ca *CA) storedSignerFor(ctx context.Context, identity *Identity, cert *x509.Certificate, provision bool) (crypto.Signer, error) {
	signer, err := ca.getSignerFor(ctx, identity)
	if !provision || !errors.Is(err, backendpkg.ErrKeyNotAdopted) {
		return signer, err
	}
	attrs, owned, openErr := ca.openCAKeyAttributes(ctx, identity)
	if openErr != nil {
		return nil, &errs.Wrapped{Msg: "failed to get signer", Err: openErr}
	}
	backend, resolveErr := ca.resolveCAKeyBackend(attrs)
	if resolveErr != nil {
		owned.clear()
		return nil, resolveErr
	}
	if signer, err = ca.adoptStoredCAKey(ctx, backend, attrs, err, expectKey(expectCert(attrs, cert))); err != nil {
		owned.clear()
		return nil, err
	}
	return ca.passwordScoped(ctx, identity, owned, signer), nil
}

func (ca *CA) resumeOfflineHierarchy(ctx context.Context, provision bool) ([]string, error) {
	type issuer struct {
		cert   *x509.Certificate
		signer crypto.Signer
	}
	rootCN := ca.config.RootIdentity().Subject.CommonName
	ready := map[string]issuer{}
	blocked := map[string]bool{}
	var pending []string
	unprovisioned := false
	var selected, lastIssuing, endorsement *x509.Certificate

	parents := offlineIssuerParents(ca.config)
	depths := issuerDepths(parents)
	intermediates := ca.config.IntermediateIdentities()
	for i := range intermediates {
		identity := &intermediates[i]
		cn := identity.Subject.CommonName
		parent := parents[cn]

		var cert *x509.Certificate
		var signer crypto.Signer
		switch {
		case parent == rootCN:
			// The certificate first: a child the root has certified keeps
			// the key it was certified for, and is never given a new one.
			var err error
			cert, err = ca.certStore.GetCertificate(cn)
			switch {
			case err == nil && time.Now().After(cert.NotAfter):
				// An expired import waits for its renewal (#3413): the
				// node starts and the import API accepts a certificate the
				// offline root renewed for the same key.
				expired := cert
				cert = nil
				// Trust before ownership: an expired certificate the root
				// never issued for this identity adopts nothing.
				if err := checkExpiredIssuedCA(identity, ca.rootCert, expired); err != nil {
					return nil, err
				}
				if _, err := ca.storedSignerFor(ctx, identity, expired, provision); err != nil {
					if errors.Is(err, ErrKeyCertMismatch) {
						return nil, err
					}
					return nil, incompleteCAError(fmt.Sprintf("intermediate %q key is missing while its renewal is awaited", cn),
						&errs.Detail{Err: ErrKeyStoreRequired, Detail: fmt.Sprintf("intermediate %q key not found: %v", cn, err)})
				}
				pending = append(pending, cn)
				blocked[cn] = true
			case err == nil:
				// The stored certificate is checked against the root and
				// the CA constraints before its key is adopted, so a
				// certificate Load refuses changes no ownership.
				if err := checkIssuedCA(identity, depths[cn], ca.rootCert, cert, cert.PublicKey); err != nil {
					return nil, err
				}
				if signer, err = ca.storedSignerFor(ctx, identity, cert, provision); err != nil {
					if errors.Is(err, ErrKeyCertMismatch) {
						return nil, err
					}
					return nil, incompleteCAError(fmt.Sprintf("intermediate %q key is missing while its certificate is stored", cn),
						&errs.Detail{Err: ErrKeyStoreRequired, Detail: fmt.Sprintf("intermediate %q key not found: %v", cn, err)})
				}
				if err := checkIssuedCA(identity, depths[cn], ca.rootCert, cert, signer.Public()); err != nil {
					return nil, err
				}
				if cert, err = ca.reconcileOfflineClaim(ctx, identity, depths[cn], signer.Public(), cert, provision); err != nil {
					return nil, err
				}
			case qrdbsdk.IsDAONotFound(err):
				cert = nil
				// Only a provisioning walk makes a key; a read-only one
				// finds the key Init made, or fails.
				if provision {
					if err := ca.offlineChildKey(ctx, identity); err != nil {
						return nil, err
					}
				} else if _, err := ca.getSignerFor(ctx, identity); err != nil {
					return nil, incompleteCAError(fmt.Sprintf("intermediate %q key is missing while its certificate is awaited", cn),
						&errs.Detail{Err: ErrKeyStoreRequired, Detail: fmt.Sprintf("intermediate %q key not found: %v", cn, err)})
				}
				pending = append(pending, cn)
				blocked[cn] = true
			default:
				return nil, wrapCertLookupError(fmt.Sprintf("intermediate certificate %q", cn), err)
			}
		case blocked[parent]:
			blocked[cn] = true
		default:
			p, ok := ready[parent]
			if !ok {
				return nil, &ErrUnknownParentCA{Identity: cn, ParentCA: parent}
			}
			var err error
			cert, err = ca.certStore.GetCertificate(cn)
			if err != nil {
				if !qrdbsdk.IsDAONotFound(err) {
					return nil, wrapCertLookupError(fmt.Sprintf("intermediate certificate %q", cn), err)
				}
				if !provision {
					cert = nil
					unprovisioned = true
					blocked[cn] = true
					break
				}
				if cert, err = ca.provisionOfflineDescendant(ctx, identity, depths[cn], p.cert, p.signer); err != nil {
					return nil, err
				}
			}
			// Trust before ownership, as for a child of the root.
			if err := checkOfflineDescendant(identity, depths[cn], p.cert, cert, cert.PublicKey); err != nil {
				return nil, err
			}
			if signer, err = ca.storedSignerFor(ctx, identity, cert, provision); err != nil {
				if errors.Is(err, ErrKeyCertMismatch) {
					return nil, err
				}
				return nil, incompleteCAError(fmt.Sprintf("intermediate %q key is missing while its certificate is stored", cn),
					&errs.Detail{Err: ErrKeyStoreRequired, Detail: fmt.Sprintf("intermediate %q key not found: %v", cn, err)})
			}
			if err := checkOfflineDescendant(identity, depths[cn], p.cert, cert, signer.Public()); err != nil {
				return nil, err
			}
		}
		if cert == nil {
			continue
		}
		ready[cn] = issuer{cert: cert, signer: signer}
		if identity.IsEndorsementIssuer() {
			endorsement = cert
			continue
		}
		lastIssuing = cert
		if i+1 == ca.config.SelectedCA {
			selected = cert
		}
	}

	if len(pending) > 0 {
		ca.awaiting.Store(true)
		return pending, &errs.Detail{Err: ErrAwaitingIssuedCA, Detail: fmt.Sprintf("awaiting certificates for %q", pending)}
	}
	if unprovisioned {
		ca.awaiting.Store(true)
		return nil, &errs.Detail{Err: ErrAwaitingIssuedCA, Detail: "the CAs below the imported certificates are not provisioned yet"}
	}
	if selected == nil {
		selected = lastIssuing
	}
	var ancestors []*x509.Certificate
	if selected != nil {
		for parent := parents[selected.Subject.CommonName]; parent != "" && parent != rootCN; parent = parents[parent] {
			ancestors = append(ancestors, ready[parent].cert)
		}
	}
	ca.intermediateCert = selected
	ca.issuerAncestors = ancestors
	ca.endorsementCert = endorsement
	notAfter := ca.rootCert.NotAfter
	for _, cert := range append([]*x509.Certificate{selected}, ancestors...) {
		if cert != nil && cert.NotAfter.Before(notAfter) {
			notAfter = cert.NotAfter
		}
	}
	ca.offlineChainNotAfter.Store(notAfter.Unix())
	chainNotAfter := make(map[string]int64, len(ready))
	for cn := range ready {
		earliest := ca.rootCert.NotAfter
		for c := cn; c != "" && c != rootCN; c = parents[c] {
			if r, ok := ready[c]; ok && r.cert != nil && r.cert.NotAfter.Before(earliest) {
				earliest = r.cert.NotAfter
			}
		}
		chainNotAfter[cn] = earliest.Unix()
	}
	ca.offlineIssuerNotAfter.Store(&chainNotAfter)
	active := make(map[string][]byte, len(ready))
	for cn, r := range ready {
		if parents[cn] == rootCN && r.cert != nil {
			active[cn] = r.cert.Raw
		}
	}
	ca.offlineActive.Store(&active)
	if err := ca.loadPersistedRevocations(ctx); err != nil {
		return nil, err
	}
	ca.awaiting.Store(false)
	ca.initialized.Store(true)
	return nil, nil
}

// provisionOfflineDescendant issues the CA certificate of an identity below
// an imported child and stores it through a guarded write (#3400): of two
// replicas issuing it at once, the first claim wins and both store and use
// the winning certificate, so no replica keeps a certificate storage lost.
func (ca *CA) provisionOfflineDescendant(ctx context.Context, identity *Identity, depth int, parent *x509.Certificate, parentSigner crypto.Signer) (*x509.Certificate, error) {
	cn := identity.Subject.CommonName
	cert, err := ca.createSingleIntermediateCertificate(ctx, identity, parent, parentSigner, ca)
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("failed to create intermediate CA %q", cn), Err: err}
	}
	// A certificate that breaks the configured hierarchy's CA constraints
	// is never claimed or stored (#3405).
	if detail := checkIssuerConstraints(identity, depth, cert); detail != "" {
		return nil, incompleteCAError(fmt.Sprintf("intermediate %q: %s", cn, detail), ErrIssuedCARefused)
	}
	key := offlineImportKey(cn)
	won, err := ca.revocationStore.PutIfAbsent(ctx, key, cert.Raw)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrStorageError, Detail: "claim the certificate of " + cn, Cause: err}
	}
	if !won {
		held, err := ca.revocationStore.Get(ctx, key)
		if err != nil {
			return nil, &errs.Joined{Lead: ErrStorageError, Detail: "read the certificate claim of " + cn, Cause: err}
		}
		if cert, err = x509.ParseCertificate(held); err != nil {
			return nil, &errs.Joined{Lead: ErrStorageError, Detail: "parse the certificate claim of " + cn, Cause: err}
		}
	}
	// The audit record precedes the store on every path: a retry finding
	// its own claim (its earlier audit write failed) writes it again, and a
	// failed write stores nothing.
	if err := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, cn); err != nil {
		return nil, err
	}
	if err := ca.certStore.StoreCertificate(cert); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to store intermediate certificate", Err: err}
	}
	return cert, nil
}

// checkOfflineDescendant refuses a stored CA certificate below an imported
// child that does not certify the identity's key or is not issued and
// signed by its configured parent (#3400).
func checkOfflineDescendant(identity *Identity, depth int, parent, cert *x509.Certificate, pub crypto.PublicKey) error {
	cn := identity.Subject.CommonName
	fail := func(detail string, cause error) error {
		return incompleteCAError(fmt.Sprintf("intermediate %q: %s", cn, detail), cause)
	}
	// The CA constraints are checked at every depth, not only for the
	// children of the root (#3405): a descendant whose path length does not
	// fit the CAs configured below it would make every chain under it fail.
	if detail := checkIssuerConstraints(identity, depth, cert); detail != "" {
		return fail(detail, ErrIssuedCARefused)
	}
	if !publicKeyEqual(pub, cert.PublicKey) {
		return fail("the stored certificate certifies another key than the identity's key", ErrIssuedCARefused)
	}
	if !bytes.Equal(cert.RawIssuer, parent.RawSubject) {
		return fail("the stored certificate is not issued by its configured parent", ErrIssuedCARefused)
	}
	if err := cert.CheckSignatureFrom(parent); err != nil {
		return fail("the stored certificate is not signed by its configured parent", err)
	}
	if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return fail(fmt.Sprintf("the stored certificate is valid from %s to %s, not now",
			cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339)), ErrIssuedCARefused)
	}
	return nil
}

// identityByCN returns the configured identity with the common name.
func (ca *CA) identityByCN(cn string) *Identity {
	for i := range ca.config.Identity {
		if ca.config.Identity[i].Subject.CommonName == cn {
			return &ca.config.Identity[i]
		}
	}
	return nil
}

// offlineChildKey makes sure a child of the offline root that waits for its
// certificate has its key, generating it on the first start.
func (ca *CA) offlineChildKey(ctx context.Context, identity *Identity) error {
	cn := identity.Subject.CommonName
	// The lookup allocates the identity's key passwords and those of its
	// configured key parents; the key is only made or found here, so they
	// are released before returning, on every path.
	attrs, owned, err := ca.openCAKeyAttributes(ctx, identity)
	if err != nil {
		return &errs.Wrapped{Msg: fmt.Sprintf("failed to get %q key attributes", cn), Err: err}
	}
	defer owned.clear()
	key, err := ca.getOrGenerateCAKey(ctx, attrs)
	if err != nil {
		return &errs.Wrapped{Msg: fmt.Sprintf("failed to get or generate the key of %q", cn), Err: err}
	}
	if _, ok := key.(crypto.Signer); !ok {
		return &errs.Message{Msg: fmt.Sprintf("key of %q does not implement crypto.Signer", cn)}
	}
	return nil
}

// offlineIssuerParents maps each intermediate identity's common name to
// its parent's, as Init creates the hierarchy: the ParentCA it names, else
// the previous issuing identity, and the root for a TPM endorsement
// intermediate without one.
func offlineIssuerParents(config *MultiIdentityCAConfig) map[string]string {
	rootCN := config.RootIdentity().Subject.CommonName
	parents := map[string]string{}
	previous := rootCN
	intermediates := config.IntermediateIdentities()
	for i := range intermediates {
		identity := &intermediates[i]
		cn := identity.Subject.CommonName
		parent := previous
		if identity.IsEndorsementIssuer() && identity.ParentCA == "" {
			parent = rootCN
		}
		if identity.ParentCA != "" {
			parent = identity.ParentCA
		}
		if !identity.IsEndorsementIssuer() {
			previous = cn
		}
		parents[cn] = parent
	}
	return parents
}

// issuerDepths is, for each issuer of the configured hierarchy, the number
// of CA certificates configured below it: the shortest path length its own
// certificate may carry for every chain under it to verify. An issuer of
// leaves only has depth 0.
func issuerDepths(parents map[string]string) map[string]int {
	depths := map[string]int{}
	for cn := range parents {
		below := 0
		for parent, seen := parents[cn], map[string]bool{cn: true}; parent != "" && !seen[parent]; parent = parents[parent] {
			seen[parent] = true
			below++
			if depths[parent] < below {
				depths[parent] = below
			}
		}
	}
	return depths
}

// configuredPathLength is the longest path length the identity allows its
// certificate, and whether it sets one: the TPM endorsement intermediate
// is held to 0; otherwise a stated 0 (MaxPathLengthZero) is 0, and an
// identity that states none sets no limit.
func configuredPathLength(identity *Identity) (int, bool) {
	switch {
	case identity.IsEndorsementIssuer():
		return 0, true
	case identity.MaxPathLength > 0:
		return identity.MaxPathLength, true
	case identity.MaxPathLength == 0 && identity.MaxPathLengthZero:
		return 0, true
	default:
		return -1, false
	}
}

// certPathLength is the path length a CA certificate states, and whether
// it states one: an absent constraint (unlimited) and a stated 0 are kept
// apart, as x509 parses them (MaxPathLen -1, or 0 without MaxPathLenZero,
// is absent).
func certPathLength(cert *x509.Certificate) (int, bool) {
	if cert.MaxPathLen < 0 || (cert.MaxPathLen == 0 && !cert.MaxPathLenZero) {
		return -1, false
	}
	return cert.MaxPathLen, true
}

// checkPathLength checks an issuer certificate's path length against the
// configured hierarchy: long enough for the depth configured below it, and
// no longer than the identity allows (unlimited exceeds any stated limit).
func checkPathLength(cert *x509.Certificate, depth, limit int, bounded bool) string {
	stated, ok := certPathLength(cert)
	switch {
	case !ok && bounded:
		return fmt.Sprintf("path length is unlimited, the identity allows %d", limit)
	case ok && bounded && stated > limit:
		return fmt.Sprintf("path length %d is longer than the identity's %d", stated, limit)
	case ok && stated < depth:
		return fmt.Sprintf("path length %d is shorter than the %d CA levels configured below it", stated, depth)
	}
	return ""
}

// checkIssuedCA checks that cert is the certificate of identity, a child of
// the offline root with depth CA levels configured below it: signed by
// root, for the key pub, a CA certificate for certificate and CRL signing
// with a subject key identifier, whose path length fits the configured
// hierarchy, and for the TPM endorsement intermediate a CA for EK
// certificates and nothing else.
func checkIssuedCA(identity *Identity, depth int, root, cert *x509.Certificate, pub crypto.PublicKey) error {
	cn := identity.Subject.CommonName
	refuse := func(detail string) error {
		return &errs.Detail{Err: ErrIssuedCARefused, Detail: fmt.Sprintf("%q: %s", cn, detail)}
	}
	if !publicKeyEqual(pub, cert.PublicKey) {
		return refuse("the certificate certifies another key")
	}
	if !bytes.Equal(cert.RawIssuer, root.RawSubject) {
		return refuse("the certificate is issued by another root")
	}
	if err := cert.CheckSignatureFrom(root); err != nil {
		return &errs.Joined{Lead: ErrIssuedCARefused, Detail: fmt.Sprintf("%q is not signed by the offline root", cn), Cause: err}
	}
	if cert.Subject.CommonName != cn {
		return refuse(fmt.Sprintf("the certificate names %q", cert.Subject.CommonName))
	}
	// An issuing certificate outside its validity window is never ready,
	// on import as on reload.
	if now := time.Now(); now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return refuse(fmt.Sprintf("valid from %s to %s, not now",
			cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339)))
	}
	// Only the critical extensions checked here are accepted: any other
	// would bind the CA to a rule nothing enforces.
	for _, ext := range cert.Extensions {
		if ext.Critical && !ext.Id.Equal(oidExtKeyUsage) && !ext.Id.Equal(oidExtBasicConstraints) && !ext.Id.Equal(oidExtExtendedKeyUsage) {
			return refuse(fmt.Sprintf("critical extension %s is not handled", ext.Id))
		}
	}
	if detail := checkIssuerConstraints(identity, depth, cert); detail != "" {
		return refuse(detail)
	}
	if cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return refuse("key usage lacks CRL signing")
	}
	if len(cert.SubjectKeyId) == 0 {
		return refuse("no subject key identifier")
	}
	if identity.IsEndorsementIssuer() {
		if err := verifyEndorsementIssuer(root, cert, pub); err != nil {
			return &errs.Joined{Lead: ErrIssuedCARefused, Detail: fmt.Sprintf("%q", cn), Cause: err}
		}
		if len(cert.ExtKeyUsage) != 0 || len(cert.UnknownExtKeyUsage) != 1 || !cert.UnknownExtKeyUsage[0].Equal(OIDTCGKpEKCertificate) {
			return &errs.Joined{Lead: ErrIssuedCARefused, Detail: fmt.Sprintf("%q", cn), Cause: &errs.Detail{
				Err: ErrEndorsementIssuerInvalid, Detail: "extended key usage is not exactly tcg-kp-EKCertificate"}}
		}
	}
	return nil
}

// checkExpiredIssuedCA checks an expired child certificate of the root before
// its key is adopted while its renewal is awaited (#3413): the root issued
// and signed it, and it names identity. Its validity window is not checked;
// the renewal import checks the new certificate in full.
func checkExpiredIssuedCA(identity *Identity, root, cert *x509.Certificate) error {
	cn := identity.Subject.CommonName
	if !bytes.Equal(cert.RawIssuer, root.RawSubject) {
		return &errs.Detail{Err: ErrIssuedCARefused, Detail: fmt.Sprintf("%q: the expired certificate is issued by another root", cn)}
	}
	if err := cert.CheckSignatureFrom(root); err != nil {
		return &errs.Joined{Lead: ErrIssuedCARefused, Detail: fmt.Sprintf("expired %q is not signed by the offline root", cn), Cause: err}
	}
	if cert.Subject.CommonName != cn {
		return &errs.Detail{Err: ErrIssuedCARefused, Detail: fmt.Sprintf("%q: the expired certificate names %q", cn, cert.Subject.CommonName)}
	}
	return nil
}

// checkIssuerConstraints checks the constraints every CA certificate of
// the offline hierarchy carries, a child of the root or a CA provisioned
// below one (#3405): a CA certificate with certificate signing whose path
// length fits the depth configured below it and the identity's limit,
// and for a general issuer an extended key usage that lets the server and
// client certificates it signs verify (none, any, or both TLS usages) and
// no tcg-kp-EKCertificate. It returns "" when they hold.
func checkIssuerConstraints(identity *Identity, depth int, cert *x509.Certificate) string {
	if !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return "not a CA certificate with certificate signing"
	}
	limit, bounded := configuredPathLength(identity)
	if detail := checkPathLength(cert, depth, limit, bounded); detail != "" {
		return detail
	}
	if identity.IsEndorsementIssuer() {
		return ""
	}
	// A general issuer carrying the endorsement usage would be refused
	// every ordinary issuance once ready (#3400).
	for _, usage := range cert.UnknownExtKeyUsage {
		if usage.Equal(OIDTCGKpEKCertificate) {
			return "a general issuer's certificate carries tcg-kp-EKCertificate"
		}
	}
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return ""
	}
	if slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return ""
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return "a general issuer's extended key usage excludes TLS server or client authentication, so the certificates it signs would not verify"
	}
	return ""
}

// requestedCAExtensions are the extensions a child of the offline root asks
// for in its signing request: certificate and CRL signing, which an import
// requires; a CA at its path length; and, for the TPM endorsement
// intermediate, the tcg-kp-EKCertificate usage.
func requestedCAExtensions(identity *Identity) ([]pkix.Extension, error) {
	limit, _ := configuredPathLength(identity) // -1 (omitted) when unset
	constraints, err := asn1.Marshal(struct {
		IsCA       bool `asn1:"optional"`
		MaxPathLen int  `asn1:"optional,default:-1"`
	}{IsCA: true, MaxPathLen: limit})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to encode basic constraints", Err: err}
	}
	// keyCertSign (bit 5) and cRLSign (bit 6), as x509 encodes KeyUsage.
	usage, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x06}, BitLength: 7})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to encode key usage", Err: err}
	}
	extensions := []pkix.Extension{
		{Id: oidExtKeyUsage, Critical: true, Value: usage},
		{Id: oidExtBasicConstraints, Critical: true, Value: constraints},
	}
	if identity.IsEndorsementIssuer() {
		ekUsage, err := asn1.Marshal([]asn1.ObjectIdentifier{OIDTCGKpEKCertificate})
		if err != nil {
			return nil, &errs.Wrapped{Msg: "failed to encode extended key usage", Err: err}
		}
		extensions = append(extensions, pkix.Extension{Id: oidExtExtendedKeyUsage, Value: ekUsage})
	}
	return extensions, nil
}

// readOfflineRootCertificate reads the offline root's certificate file and
// checks it is a valid self-signed CA certificate for the root identity,
// whose path length leaves room for the depth CA levels configured below it.
func readOfflineRootCertificate(root *Identity, depth int) (*x509.Certificate, error) {
	fail := func(detail string, cause error) error {
		detail = fmt.Sprintf("%s: %s", root.CertificateFile, detail)
		if cause == nil {
			return &errs.Detail{Err: ErrOfflineRootCertificate, Detail: detail}
		}
		return &errs.Joined{Lead: ErrOfflineRootCertificate, Detail: detail, Cause: cause}
	}
	data, err := os.ReadFile(root.CertificateFile)
	if err != nil {
		return nil, fail("cannot be read", err)
	}
	cert, err := parseOneCertificate(data)
	if err != nil {
		return nil, fail("is not a certificate", err)
	}
	if cert.Subject.CommonName != root.Subject.CommonName {
		return nil, fail(fmt.Sprintf("names %q, not the root identity %q", cert.Subject.CommonName, root.Subject.CommonName), nil)
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return nil, fail("is not a CA certificate", nil)
	}
	limit, bounded := configuredPathLength(root)
	if detail := checkPathLength(cert, depth, limit, bounded); detail != "" {
		return nil, fail(detail, nil)
	}
	if detail := checkRootTLSUsage(cert); detail != "" {
		return nil, fail(detail, nil)
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return nil, fail("is not self-signed", err)
	}
	if now := time.Now(); now.After(cert.NotAfter) || now.Before(cert.NotBefore) {
		return nil, fail("is not valid now", nil)
	}
	return cert, nil
}

// checkRootTLSUsage returns why the offline root's extended key usage would
// make the TLS certificates of its hierarchy fail verification, "" when it
// admits TLS server and client authentication (#3413). A root's extended
// key usage constrains every chain through it, so a root restricted to, say,
// code signing fails every TLS leaf below an otherwise valid issuer.
func checkRootTLSUsage(cert *x509.Certificate) string {
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return ""
	}
	if slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return ""
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return "its extended key usage excludes TLS server or client authentication, so the TLS certificates of its hierarchy would not verify"
	}
	return ""
}

// checkStoredOfflineRoot binds the stored hierarchy to the configured
// root: the root certificate the store holds must certify the key of the
// certificate the root identity's file holds. Another root under the same
// name is refused before anything below it is read or created. It returns
// the validated file certificate, and whether it renews (differs from) the
// stored one, which the caller then stores.
func checkStoredOfflineRoot(config *MultiIdentityCAConfig, stored *x509.Certificate) (*x509.Certificate, bool, error) {
	root := config.RootIdentity()
	configured, err := readOfflineRootCertificate(root, issuerDepths(offlineIssuerParents(config))[root.Subject.CommonName])
	if err != nil {
		return nil, false, err
	}
	if !publicKeyEqual(configured.PublicKey, stored.PublicKey) {
		return nil, false, &errs.Detail{Err: ErrOfflineRootCertificate, Detail: fmt.Sprintf(
			"%s: certifies another key than the stored root %q", root.CertificateFile, root.Subject.CommonName)}
	}
	// The certificate the CA serves and issues under is the one just
	// validated (#3400): a renewal of the same key (new validity or path
	// length) is adopted explicitly, never the unchecked stored copy.
	return configured, !bytes.Equal(configured.Raw, stored.Raw), nil
}

// parseOneCertificate parses one certificate, PEM or DER.
func parseOneCertificate(data []byte) (*x509.Certificate, error) {
	if block, _ := pem.Decode(data); block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, &errs.Message{Msg: fmt.Sprintf("PEM block %q is not a CERTIFICATE", block.Type)}
		}
		data = block.Bytes
	}
	return x509.ParseCertificate(data)
}

func publicKeyEqual(a, b crypto.PublicKey) bool {
	key, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && key.Equal(b)
}
