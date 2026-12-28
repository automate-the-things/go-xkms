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

// Package provider defines interfaces for Certificate Authority operations
// using only standard library types. This breaks the import cycle between
// pkg/xkms and pkg/ca: the CA concrete type in pkg/ca implements these
// interfaces, and pkg/xkms references them by type rather than duck typing.
//
// No adapters, no servicers — the CA struct already has all of these methods
// via its "Raw" adapter methods in pkg/ca/service_adapter.go.
package provider

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"
)

// OfflineSigningRequest is the signing request of one child of an offline
// root (SPEC row ca-continuity).
type OfflineSigningRequest struct {
	// CommonName names the identity the request is for.
	CommonName string
	// CSR is the PEM-encoded PKCS#10 request, signed by the identity's key.
	// It asks for a CA certificate at the identity's path length and, for
	// the TPM endorsement intermediate, the tcg-kp-EKCertificate usage.
	CSR []byte
}

// OfflineRootCA is the part of a CA that works under an offline root: its
// key never reaches the node, and the CA waits for the certificates the
// offline root signs for the root's children. The concrete ca.CA type
// satisfies it.
type OfflineRootCA interface {
	// OfflineSigningRequests returns a request for each child of the root
	// that still waits for its certificate (empty when none waits): one
	// snapshot of what is awaited, read from the stored hierarchy.
	OfflineSigningRequests(ctx context.Context) ([]OfflineSigningRequest, error)
	// ImportIssuedCA takes one certificate the offline root signed, PEM or
	// DER, and returns the common name of the identity it completes.
	ImportIssuedCA(ctx context.Context, cert []byte) (string, error)
	// AwaitingIssuedCA lists the identities still waiting for their
	// certificate, as the stored hierarchy has them.
	AwaitingIssuedCA(ctx context.Context) ([]string, error)
}

// ProfileUsageCA is the part of a CA that resolves an issuance profile name
// as issuance resolves it, through the CA's profile registry, where a
// profile can be registered under any name. The concrete ca.CA type
// satisfies it.
type ProfileUsageCA interface {
	// ProfileExtKeyUsage returns the extended key usages of the profile a
	// certificate issued under name gets: the registered profile's, and
	// for the empty name the CA's default TLS leaf's (serverAuth and
	// clientAuth). A name that resolves to no profile issuance would use
	// is an error; one naming a profile the CA refuses to issue this way
	// matches fs.ErrPermission.
	ProfileExtKeyUsage(name string) ([]x509.ExtKeyUsage, error)
}

// ServiceSVID is what a tenant's service certificate is issued from besides
// its CSR, which gives the public key only.
type ServiceSVID struct {
	// Tenant is the service's tenant, the certificate's organizational unit.
	Tenant string
	// URI is the service's SPIFFE ID, the certificate's one name.
	URI string
	// Lifetime is how long the certificate is valid.
	Lifetime time.Duration
	// Signer and Issuer are the tenant's own CA. Both are required: a service
	// certificate is never signed by the global CA.
	Signer crypto.Signer
	Issuer *x509.Certificate
	// Extensions are added to the certificate as they are.
	Extensions []pkix.Extension
}

// ServiceSVIDCA is the part of a CA that signs a tenant's service certificate
// under the x509-svid profile with the tenant's own CA. The concrete ca.CA
// type satisfies it.
type ServiceSVIDCA interface {
	// SignServiceSVID signs csrPEM's key into the certificate svid
	// describes.
	SignServiceSVID(ctx context.Context, csrPEM []byte, svid ServiceSVID) (*x509.Certificate, error)
}

// CA defines the Certificate Authority operations that the XKMSService
// needs. All methods use only stdlib types to avoid import cycles.
//
// The concrete ca.CA type satisfies this interface directly — its methods
// from ca.go and service_adapter.go match these signatures exactly.
type CA interface {
	// CABundle returns the CA certificate chain in PEM format.
	CABundle() ([]byte, error)

	// CACertificate returns the CA's certificate.
	CACertificate() (*x509.Certificate, error)

	// SignCSRRaw signs a CSR using primitive parameter types.
	// If profile and validityDays are both zero-values, CA defaults are used.
	// tenantID is the caller's tenant, which the certificate carries as its
	// subject's first organizational unit.
	SignCSRRaw(ctx context.Context, csrPEM []byte, profile string, validityDays int, tenantID string) (*x509.Certificate, error)

	// SignCSRWithSPIFFE signs a CSR and, when trustDomain and tenantID are
	// both non-empty, synthesizes a tenant-scoped SPIFFE URI SAN of the form
	// spiffe://<tenantID>/<kind>/<name> onto the issued
	// certificate. kind defaults to "user" and name defaults to the subject
	// CommonName when empty. When trustDomain or tenantID is empty this
	// behaves exactly like SignCSRRaw.
	SignCSRWithSPIFFE(ctx context.Context, csrPEM []byte, profile string, validityDays int, trustDomain, tenantID, kind, name string) (*x509.Certificate, error)

	// IssueCertificateRaw issues a certificate using primitive parameter types.
	// sans entries use prefix notation: "DNS:example.com", "IP:1.2.3.4".
	// tenantID ("" for the system/platform scope) is recorded as the
	// certificate's issuing tenant, exactly as SignCSRWithSPIFFE's tenantID
	// is for a CSR-signed certificate; CertificateTenant reads it back.
	// Returns certificate PEM, chain PEM, private key PEM, and hex serial.
	IssueCertificateRaw(
		ctx context.Context,
		commonName, organization string,
		sans []string,
		validityDays int,
		profile, algorithm, tenantID string,
	) (certPEM, chainPEM, keyPEM []byte, serialHex string, err error)

	// Revoke marks a certificate as revoked by serial number and reason code.
	Revoke(ctx context.Context, serial *big.Int, reason int) error

	// CertificateTenant returns the tenant recorded at issuance for the
	// certificate identified by serial ("" for the system/platform scope,
	// including when the certificate was issued through a path that
	// records no tenant at all -- see the concrete CA type's doc comment).
	CertificateTenant(ctx context.Context, serial *big.Int) (string, error)

	// GenerateCRL forces regeneration of a Certificate Revocation List in
	// DER format, even when a still-valid one is already published.
	GenerateCRL(ctx context.Context) ([]byte, error)

	// CRL returns the current CRL DER, regenerating and persisting it first
	// only when none has been published yet or the published artifact's
	// NextUpdate has passed.
	CRL(ctx context.Context) ([]byte, error)

	// IsRevoked checks whether a certificate serial number is revoked.
	IsRevoked(serial *big.Int) (bool, error)

	// Identity returns the CA's identity string (typically the CN).
	Identity() string

	// IsInitialized returns true if the CA has been initialized.
	IsInitialized() bool
}

// TCGCA extends CA with TCG Trusted Computing certificate operations
// for TPM device identity, attestation keys, and endorsement keys.
//
// The concrete ca.CA type satisfies this interface directly via its
// Raw adapter methods in pkg/ca/service_adapter.go. Each tenantID is the
// caller's tenant, which the EK, AK, IAK and IDevID certificates carry as
// their subject's first organizational unit.
type TCGCA interface {
	CA

	// No EK issuance: the API servicer never issues an EK certificate
	// (go-xkms#2876). EK certificates come only from ACME endorse-01 and the
	// platform's in-process CA.IssueEKCertificate path.

	// IssueAKCertificateRaw is the direct AK certificate route. It refuses
	// with ca.ErrTCGAKResidencyRequired and signs nothing: a DER public key
	// is no proof of TPM residency, and an AK certificate carries the TCG
	// residency OIDs only after credential activation against a verified EK
	// (go-xkms#2859).
	IssueAKCertificateRaw(ctx context.Context, commonName, organization string, pubDER []byte, tenantID string) (certDER []byte, err error)

	// SignTCGCSRIDevIDRaw is the direct TCG-CSR-IDEVID signing route. It
	// refuses with an activation-required error: IAK and IDevID
	// certificates are issued only through EnrollDeviceRaw and
	// CompleteDeviceEnrollmentRaw, after credential activation.
	SignTCGCSRIDevIDRaw(ctx context.Context, commonName, organization string, packedCSR []byte, tenantID string) (iakDER, idevidDER []byte, err error)

	// EnrollDeviceRaw is the challenge step of TCG device enrollment.
	// packedCSR is the binary-packed TCG_CSR_IDEVID bytes. It returns the
	// pending enrollment's id and the TPM2_MakeCredential challenge.
	EnrollDeviceRaw(ctx context.Context, commonName, organization string, packedCSR []byte, tenantID string) (
		enrollmentID string, credBlob, encSecret []byte, err error,
	)

	// CompleteDeviceEnrollmentRaw is the completion step: it issues the IAK
	// and IDevID certificates once the activated secret matches.
	CompleteDeviceEnrollmentRaw(ctx context.Context, enrollmentID string, activatedSecret []byte, tenantID string) (
		iakDER, idevidDER []byte, err error,
	)

	// IssueLAKCertificateRaw issues a Local Attestation Key certificate in
	// the WebAuthn Level 2 §8.3.1 profile (go-xkms#715), after verifying the
	// LAK's TPM2_Certify evidence against the device's IAK certificate.
	// iakCertDER is the device's IAK certificate (DER). certifyInfo and
	// signature are the raw TPM2_Certify evidence; signatureAlgorithm is the
	// IAK's X.509 signature algorithm; lakPublicArea is the LAK's marshalled
	// TPMT_PUBLIC; nonce is the qualifying data the evidence must echo.
	// tenantID is the caller's tenant, recorded as the LAK's owner.
	IssueLAKCertificateRaw(
		ctx context.Context,
		tpmManufacturer, tpmModel, tpmFirmwareVersion string,
		iakCertDER []byte,
		certifyInfo, signature []byte,
		signatureAlgorithm x509.SignatureAlgorithm,
		lakPublicArea, nonce []byte,
		tenantID string,
	) (certDER []byte, err error)
}
