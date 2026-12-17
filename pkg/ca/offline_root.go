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
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// An offline root (go-xkms#3061) is a root identity held as a certificate
// only (Identity.CertificateFile): its key never reaches this node. Init
// stores the root certificate and gives each child of the root a key and a
// signing request; the CA then waits (ErrAwaitingIssuedCA) until
// ImportIssuedCA brings every certificate the offline root signed. Identities
// below those children are created on this node as usual once their parent
// is imported. Nothing here ever needs the root key.

// OfflineSigningRequest is the signing request of one child of an offline
// root.
type OfflineSigningRequest struct {
	// CommonName names the identity the request is for.
	CommonName string
	// CSR is the PEM-encoded PKCS#10 request, signed by the identity's key.
	// It asks for a CA certificate at the identity's path length and, for
	// the TPM endorsement intermediate, the tcg-kp-EKCertificate usage.
	CSR []byte
}

// OfflineRootCA is the part of a CA that works under an offline root.
type OfflineRootCA interface {
	// OfflineSigningRequests returns a request for each child of the root
	// that still waits for its certificate (empty when none waits).
	OfflineSigningRequests(ctx context.Context) ([]OfflineSigningRequest, error)
	// ImportIssuedCA takes one certificate the offline root signed, PEM or
	// DER, and returns the common name of the identity it completes.
	ImportIssuedCA(ctx context.Context, cert []byte) (string, error)
	// AwaitingIssuedCA lists the identities still waiting for their
	// certificate.
	AwaitingIssuedCA() []string
}

var _ OfflineRootCA = (*CA)(nil)

var (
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

// AwaitingIssuedCA lists the identities still waiting for the certificate
// the offline root signs.
func (ca *CA) AwaitingIssuedCA() []string {
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	return append([]string(nil), ca.pendingIssued...)
}

// OfflineSigningRequests returns a signing request for each child of the
// offline root that waits for its certificate.
func (ca *CA) OfflineSigningRequests(ctx context.Context) ([]OfflineSigningRequest, error) {
	if !ca.config.RootIdentity().IsOfflineRoot() {
		return nil, ErrNotOfflineRoot
	}
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	requests := make([]OfflineSigningRequest, 0, len(ca.pendingIssued))
	for _, cn := range ca.pendingIssued {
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
	if !ca.config.RootIdentity().IsOfflineRoot() {
		return "", ErrNotOfflineRoot
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()

	refuse := func(detail string) error {
		return &errs.Detail{Err: ErrIssuedCARefused, Detail: detail}
	}
	cert, err := parseOneCertificate(data)
	if err != nil {
		return "", &errs.Joined{Lead: ErrIssuedCARefused, Detail: "not a certificate", Cause: err}
	}
	if len(ca.pendingIssued) == 0 {
		return "", refuse("no certificate is awaited")
	}

	var identity *Identity
	var pub crypto.PublicKey
	for _, cn := range ca.pendingIssued {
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
	if err := checkIssuedCA(identity, ca.rootCert, cert, pub); err != nil {
		return "", err
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return "", refuse(fmt.Sprintf("%q is valid from %s to %s, not now", identity.Subject.CommonName,
			cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339)))
	}

	cn := identity.Subject.CommonName
	if err := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, cn); err != nil {
		return "", err
	}
	if err := ca.certStore.StoreCertificate(cert); err != nil {
		return "", &errs.Wrapped{Msg: fmt.Sprintf("failed to store the certificate of %q", cn), Err: err}
	}
	if err := ca.resumeOfflineHierarchy(ctx); err != nil && !errors.Is(err, ErrAwaitingIssuedCA) {
		return cn, err
	}
	return cn, nil
}

// initOfflineRoot is Init under an offline root: it stores the root
// certificate from its file and gives each child of the root its key.
// Called with ca.mu held.
func (ca *CA) initOfflineRoot(ctx context.Context) error {
	root := ca.config.RootIdentity()
	stored, err := ca.storedCertificates(ca.config.Identity)
	if err != nil {
		return err
	}
	if len(stored) > 0 {
		return &errs.Detail{Err: ErrCAStateExists, Detail: fmt.Sprintf("stored: certificates %q", stored)}
	}
	cert, err := readOfflineRootCertificate(root)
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
	return ca.resumeOfflineHierarchy(ctx)
}

// resumeOfflineHierarchy walks the identities below an offline root in the
// order Init creates them. A child of the root gets its key and is either
// imported (its stored certificate is checked) or waits; an identity under
// a waiting one waits with it; any other is loaded, or created by its
// parent on this node. With nothing waiting the CA is made working. Called
// with ca.mu held; returns ErrAwaitingIssuedCA while something waits.
func (ca *CA) resumeOfflineHierarchy(ctx context.Context) error {
	type issuer struct {
		cert   *x509.Certificate
		signer crypto.Signer
	}
	rootCN := ca.config.RootIdentity().Subject.CommonName
	ready := map[string]issuer{}
	blocked := map[string]bool{}
	var pending []string
	var selected, lastIssuing, endorsement *x509.Certificate

	previous := rootCN
	intermediates := ca.config.IntermediateIdentities()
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

		var cert *x509.Certificate
		var signer crypto.Signer
		switch {
		case parent == rootCN:
			attrs, err := ca.getCAKeyAttributes(ctx, identity)
			if err != nil {
				return &errs.Wrapped{Msg: fmt.Sprintf("failed to get %q key attributes", cn), Err: err}
			}
			key, err := ca.getOrGenerateCAKey(ctx, attrs)
			if err != nil {
				return &errs.Wrapped{Msg: fmt.Sprintf("failed to get or generate the key of %q", cn), Err: err}
			}
			var ok bool
			if signer, ok = key.(crypto.Signer); !ok {
				return &errs.Message{Msg: fmt.Sprintf("key of %q does not implement crypto.Signer", cn)}
			}
			cert, err = ca.certStore.GetCertificate(cn)
			switch {
			case err == nil:
				if err := checkIssuedCA(identity, ca.rootCert, cert, signer.Public()); err != nil {
					return err
				}
			case qrdbsdk.IsDAONotFound(err):
				cert = nil
				pending = append(pending, cn)
				blocked[cn] = true
			default:
				return wrapCertLookupError(fmt.Sprintf("intermediate certificate %q", cn), err)
			}
		case blocked[parent]:
			blocked[cn] = true
		default:
			p, ok := ready[parent]
			if !ok {
				return &ErrUnknownParentCA{Identity: cn, ParentCA: parent}
			}
			var err error
			cert, err = ca.certStore.GetCertificate(cn)
			if err != nil {
				if !qrdbsdk.IsDAONotFound(err) {
					return wrapCertLookupError(fmt.Sprintf("intermediate certificate %q", cn), err)
				}
				cert, err = ca.createSingleIntermediateCertificate(ctx, identity, p.cert, p.signer)
				if err != nil {
					return &errs.Wrapped{Msg: fmt.Sprintf("failed to create intermediate CA %q", cn), Err: err}
				}
				if err := ca.emitAudit(ctx, auditActionCAInit, auditResourceCA, cn); err != nil {
					return err
				}
				if err := ca.certStore.StoreCertificate(cert); err != nil {
					return &errs.Wrapped{Msg: "failed to store intermediate certificate", Err: err}
				}
			}
			if signer, err = ca.getSignerFor(ctx, identity); err != nil {
				return incompleteCAError(fmt.Sprintf("intermediate %q key is missing while its certificate is stored", cn),
					&errs.Detail{Err: ErrKeyStoreRequired, Detail: fmt.Sprintf("intermediate %q key not found: %v", cn, err)})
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

	ca.pendingIssued = pending
	if len(pending) > 0 {
		ca.awaiting.Store(true)
		return &errs.Detail{Err: ErrAwaitingIssuedCA, Detail: fmt.Sprintf("awaiting certificates for %q", pending)}
	}
	if selected == nil {
		selected = lastIssuing
	}
	ca.intermediateCert = selected
	ca.endorsementCert = endorsement
	if err := ca.loadPersistedRevocations(ctx); err != nil {
		return err
	}
	ca.awaiting.Store(false)
	ca.initialized.Store(true)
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

// pathLengthLimit is the longest path length a child of the offline root
// may carry: 0 for the TPM endorsement intermediate, else the identity's.
func pathLengthLimit(identity *Identity) int {
	if identity.IsEndorsementIssuer() {
		return 0
	}
	return identity.MaxPathLength
}

// checkIssuedCA checks that cert is the certificate of identity, a child of
// the offline root: signed by root, for the key pub, a CA certificate whose
// path length is no longer than the identity's.
func checkIssuedCA(identity *Identity, root, cert *x509.Certificate, pub crypto.PublicKey) error {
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
	if !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return refuse("not a CA certificate with certificate signing")
	}
	limit := pathLengthLimit(identity)
	if cert.MaxPathLen < 0 || (cert.MaxPathLen == 0 && !cert.MaxPathLenZero) {
		return refuse(fmt.Sprintf("path length is unlimited, the identity allows %d", limit))
	}
	if cert.MaxPathLen > limit {
		return refuse(fmt.Sprintf("path length %d is longer than the identity's %d", cert.MaxPathLen, limit))
	}
	if identity.IsEndorsementIssuer() {
		if err := verifyEndorsementIssuer(root, cert, pub); err != nil {
			return &errs.Joined{Lead: ErrIssuedCARefused, Detail: fmt.Sprintf("%q", cn), Cause: err}
		}
	}
	return nil
}

// requestedCAExtensions are the extensions a child of the offline root asks
// for in its signing request: a CA at its path length and, for the TPM
// endorsement intermediate, the tcg-kp-EKCertificate usage.
func requestedCAExtensions(identity *Identity) ([]pkix.Extension, error) {
	constraints, err := asn1.Marshal(struct {
		IsCA       bool `asn1:"optional"`
		MaxPathLen int  `asn1:"optional,default:-1"`
	}{IsCA: true, MaxPathLen: pathLengthLimit(identity)})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to encode basic constraints", Err: err}
	}
	extensions := []pkix.Extension{{Id: oidExtBasicConstraints, Critical: true, Value: constraints}}
	if identity.IsEndorsementIssuer() {
		usage, err := asn1.Marshal([]asn1.ObjectIdentifier{OIDTCGKpEKCertificate})
		if err != nil {
			return nil, &errs.Wrapped{Msg: "failed to encode extended key usage", Err: err}
		}
		extensions = append(extensions, pkix.Extension{Id: oidExtExtendedKeyUsage, Value: usage})
	}
	return extensions, nil
}

// readOfflineRootCertificate reads the offline root's certificate file and
// checks it is a valid self-signed CA certificate for the root identity.
func readOfflineRootCertificate(root *Identity) (*x509.Certificate, error) {
	fail := func(detail string, cause error) error {
		return &errs.Joined{Lead: ErrOfflineRootCertificate, Detail: fmt.Sprintf("%s: %s", root.CertificateFile, detail), Cause: cause}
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
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return nil, fail("is not self-signed", err)
	}
	if now := time.Now(); now.After(cert.NotAfter) || now.Before(cert.NotBefore) {
		return nil, fail("is not valid now", nil)
	}
	return cert, nil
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
