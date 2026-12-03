// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package appraisal

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/android"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
)

// KeyOriginGenerated is the KeyOrigin of an Android attested key generated
// inside secure hardware, the only origin an appraisal affirms.
const KeyOriginGenerated = "generated"

// AppraiseAndroidKeyAttestationRequest carries an Android key attestation
// certificate chain, as a handset's Keystore returns it.
type AppraiseAndroidKeyAttestationRequest struct {
	// ChainDER is the DER certificate chain, leaf (the attested key) first.
	ChainDER [][]byte `json:"chain_der"`
}

// AppraiseEKCertificateRequest carries a TPM endorsement key certificate
// and the intermediates it chains through to its manufacturer's root.
type AppraiseEKCertificateRequest struct {
	// CertificateDER is the DER EK certificate, as read from the TPM's NV
	// EK certificate index.
	CertificateDER []byte `json:"certificate_der"`

	// IntermediatesDER are DER intermediate CA certificates, in any order.
	IntermediatesDER [][]byte `json:"intermediates_der,omitempty"`
}

// attestedApplication admits any attesting application the attestation
// names and refuses one that names none. Which application may use the key
// is the relying party's policy; the Verifier answers whether the key lives
// in genuine, locked secure hardware for a named application.
type attestedApplication struct{}

// Match refuses a missing application identity and admits any other.
func (attestedApplication) Match(appID *android.AttestationApplicationID) (string, string, error) {
	if appID == nil || len(appID.Packages) == 0 {
		return "", "", ErrNoAttestedApplication
	}
	return "", "", nil
}

// AppraiseAndroidKeyAttestation verifies an Android key attestation chain
// under the tenant's android-root endorsements: the chain anchors in one,
// the key was generated in TEE or StrongBox hardware for signing, and the
// device reports a locked bootloader and a verified boot chain, and the
// chain names an attesting application. Evidence
// that fails is refused with an *EvidenceRefusedError.
func (a *Appraiser) AppraiseAndroidKeyAttestation(ctx context.Context, tenant string, req *AppraiseAndroidKeyAttestationRequest) (*AttestationResult, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	refuse := func(cause error) error { return &EvidenceRefusedError{Check: AppraisalCheckAndroidKey, Cause: cause} }
	if len(req.ChainDER) == 0 {
		return nil, refuse(attestation.ErrEmptyCertificateChain)
	}
	roots, pool, err := a.endorsementPool(ctx, tenant, EndorsementAndroidRoot)
	if err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		return nil, refuse(attestation.ErrNoTrustAnchors)
	}
	// One instant per appraisal: the chain is validated and the result
	// stamped at the appraiser's clock.
	now := a.now()
	key, err := attestation.VerifyAndroidDeviceKey(req.ChainDER, &attestation.AndroidDeviceTrust{Roots: pool, Applications: attestedApplication{}, CurrentTime: now})
	if err != nil {
		return nil, refuse(err)
	}
	return &AttestationResult{
		Verified:    true,
		Checks:      []AppraisalCheck{{Name: AppraisalCheckAndroidKey, Outcome: AppraisalPass}},
		TrustAnchor: endorsementFor(roots, key.TrustAnchor),
		BootState:   key.RootOfTrust.VerifiedBootState.String(),
		KeyOrigin:   KeyOriginGenerated,
		AppraisedAt: now.UTC(),
	}, nil
}

// AppraiseEKCertificate verifies a TPM endorsement key certificate under the
// tenant's ek-root endorsements: it chains to one through the given
// intermediates and carries the tcg-kp-EKCertificate extended key usage.
// Evidence that fails is refused with an *EvidenceRefusedError.
func (a *Appraiser) AppraiseEKCertificate(ctx context.Context, tenant string, req *AppraiseEKCertificateRequest) (*AttestationResult, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	refuse := func(cause error) error {
		return &EvidenceRefusedError{Check: AppraisalCheckEKCertificate, Cause: cause}
	}
	leaf, _, err := evidence.ParseEKCertificateChain(req.CertificateDER)
	if err != nil {
		return nil, refuse(err)
	}
	intermediates := make([]*x509.Certificate, 0, len(req.IntermediatesDER))
	for _, der := range req.IntermediatesDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, refuse(err)
		}
		intermediates = append(intermediates, cert)
	}
	roots, pool, err := a.endorsementPool(ctx, tenant, EndorsementEKRoot)
	if err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		return nil, refuse(attestation.ErrNoTrustAnchors)
	}
	now := a.now()
	if err := evidence.VerifyEKCertificate(leaf, intermediates, evidence.EKCertificateOptions{Roots: pool, Now: now}); err != nil {
		return nil, refuse(err)
	}
	// VerifyEKCertificate also takes anyExtendedKeyUsage; an appraisal
	// verdict names the certificate an endorsement key, so it requires the
	// tcg-kp-EKCertificate OID itself.
	if !carriesTCGEKUsage(leaf) {
		return nil, refuse(errEKUsageMissing)
	}
	// The chain verified under the pool; name the endorsement it anchored
	// in by re-verifying under each root alone.
	anchor := ""
	for _, root := range roots {
		single := x509.NewCertPool()
		single.AddCert(root.cert)
		if evidence.VerifyEKCertificate(leaf, intermediates, evidence.EKCertificateOptions{Roots: single, Now: now}) == nil {
			anchor = root.name
			break
		}
	}
	return &AttestationResult{
		Verified:    true,
		Checks:      []AppraisalCheck{{Name: AppraisalCheckEKCertificate, Outcome: AppraisalPass}},
		TrustAnchor: anchor,
		AppraisedAt: now.UTC(),
	}, nil
}

// errEKUsageMissing refuses an EK certificate that lacks the
// tcg-kp-EKCertificate OID, including one that carries only
// anyExtendedKeyUsage.
var errEKUsageMissing = errors.New("endorsement key certificate does not carry the tcg-kp-EKCertificate extended key usage")

// carriesTCGEKUsage reports whether cert names the tcg-kp-EKCertificate OID,
// as an extended key usage or as the standalone extension some
// manufacturers emit. anyExtendedKeyUsage does not count.
func carriesTCGEKUsage(cert *x509.Certificate) bool {
	for _, oid := range cert.UnknownExtKeyUsage {
		if oid.Equal(evidence.OIDTCGKpEKCertificate) {
			return true
		}
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(evidence.OIDTCGKpEKCertificate) {
			return true
		}
	}
	return false
}

// endorsedRoot is a stored CA endorsement with its parsed certificate.
type endorsedRoot struct {
	name string
	cert *x509.Certificate
}

// endorsementPool loads the tenant's CA endorsements of kind, the same
// store AppraiseQuote anchors AK certificates in, as parsed roots and a pool.
func (a *Appraiser) endorsementPool(ctx context.Context, tenant string, kind EndorsementKind) ([]endorsedRoot, *x509.CertPool, error) {
	stored, err := a.loadEndorsements(ctx, tenant, kind)
	if err != nil {
		return nil, nil, err
	}
	roots := make([]endorsedRoot, 0, len(stored))
	pool := x509.NewCertPool()
	for _, e := range stored {
		// PutEndorsement only stores a parseable CA certificate; a record
		// that no longer parses anchors nothing and is passed over.
		cert, err := parseCertificatePEM(e.CertificatePEM)
		if err != nil {
			continue
		}
		roots = append(roots, endorsedRoot{name: e.Name, cert: cert})
		pool.AddCert(cert)
	}
	return roots, pool, nil
}

// endorsementFor names the endorsement whose certificate is anchor.
func endorsementFor(roots []endorsedRoot, anchor *x509.Certificate) string {
	if anchor == nil {
		return ""
	}
	for _, root := range roots {
		if bytes.Equal(root.cert.Raw, anchor.Raw) {
			return root.name
		}
	}
	return attestation.FormatTrustAnchor(anchor)
}
