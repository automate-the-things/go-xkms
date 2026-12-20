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

// Package ca provides type definitions for the TrustedCA certificate authority.
//
// This package defines the core types used for certificate signing requests,
// certificate issuance, revocation tracking, and X.509 subject/SAN configuration.
// These types are designed to work with go-xkms's backend-agnostic key storage.
package ca

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net"
	"net/url"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// CAConfig provides configuration for creating a CA instance.
//
// This configuration controls the CA's identity, validity periods,
// and certificate extensions. Key parameters are specified via KeyAttributes
// on the Params struct, not duplicated here.
type CAConfig struct {
	// Identity is the Common Name (CN) of the CA certificate.
	// This is used to identify the CA in certificate subjects and logs.
	// Required.
	Identity string `yaml:"identity" json:"identity" mapstructure:"identity"`

	// Subject contains the full X.509 distinguished name for the CA certificate.
	// If provided, it overrides Identity for the CommonName field.
	// Optional.
	Subject *Subject `yaml:"subject" json:"subject" mapstructure:"subject"`

	// ValidityDays is the validity period for the CA certificate in days.
	// Default: 3650 (10 years) for root CAs, 1825 (5 years) for intermediate CAs.
	ValidityDays int `yaml:"validity-days" json:"validity_days" mapstructure:"validity-days"`

	// IsRootCA indicates whether this is a root CA (self-signed) or
	// intermediate CA (signed by parent).
	IsRootCA bool `yaml:"is-root-ca" json:"is_root_ca" mapstructure:"is-root-ca"`

	// MaxPathLength specifies the maximum number of intermediate CAs
	// that can appear below this CA in the certificate chain.
	// Default: 0 for intermediate CAs, 1 for root CAs.
	MaxPathLength int `yaml:"max-path-length" json:"max_path_length" mapstructure:"max-path-length"`

	// MaxPathLengthZero indicates whether MaxPathLength should be set to 0
	// (as opposed to being absent from the certificate).
	MaxPathLengthZero bool `yaml:"max-path-length-zero" json:"max_path_length_zero" mapstructure:"max-path-length-zero"`

	// CRLDistributionPoints specifies URLs where the CRL can be retrieved.
	// Optional.
	CRLDistributionPoints []string `yaml:"crl-distribution-points" json:"crl_distribution_points" mapstructure:"crl-distribution-points"`

	// OCSPServers specifies URLs of OCSP responders.
	// Optional.
	OCSPServers []string `yaml:"ocsp-servers" json:"ocsp_servers" mapstructure:"ocsp-servers"`

	// IssuingCertificateURLs specifies URLs where the issuing CA certificate
	// can be retrieved (Authority Information Access).
	// Optional.
	IssuingCertificateURLs []string `yaml:"issuing-certificate-urls" json:"issuing_certificate_urls" mapstructure:"issuing-certificate-urls"`

	// PolicyIdentifiers specifies certificate policy OIDs.
	// Optional.
	PolicyIdentifiers []string `yaml:"policy-identifiers" json:"policy_identifiers" mapstructure:"policy-identifiers"`

	// StoreType specifies the backend type for storing the CA's private key.
	// Default: types.StoreSoftware
	StoreType types.StoreType `yaml:"store-type" json:"store_type" mapstructure:"store-type"`

	// DefaultCertValidityDays is the default validity period for issued certificates.
	// Default: 365 days
	DefaultCertValidityDays int `yaml:"default-cert-validity-days" json:"default_cert_validity_days" mapstructure:"default-cert-validity-days"`

	// CRLValidityDays is the validity period for generated CRLs.
	// Default: 7 days
	CRLValidityDays int `yaml:"crl-validity-days" json:"crl_validity_days" mapstructure:"crl-validity-days"`

	// PermitCriticalExtensions allows the CA to sign certificates with unknown
	// critical extensions. Default: false
	PermitCriticalExtensions bool `yaml:"permit-critical-extensions" json:"permit_critical_extensions" mapstructure:"permit-critical-extensions"`

	// RequireCSRSignature requires all CSRs to have a valid signature.
	// Default: true
	RequireCSRSignature bool `yaml:"require-csr-signature" json:"require_csr_signature" mapstructure:"require-csr-signature"`

	// AutoImportIssuingCA enables automatic import of issuing CA certificates
	// from the Authority Information Access (AIA) extension of processed
	// certificates. When true, ImportIssuingCAs will be invoked recursively
	// to fetch and store the complete issuer chain.
	// Default: false
	AutoImportIssuingCA bool `yaml:"auto-import-issuing-ca" json:"auto_import_issuing_ca" mapstructure:"auto-import-issuing-ca"`

	// TCGConfig holds the CA-wide TCG TPM 2.0 Keys for Device Identity and
	// Attestation settings. See MultiIdentityCAConfig.TCGConfig; this is the
	// same setting on the flat configuration path. Optional.
	TCGConfig *TCGConfig `yaml:"tcg-config,omitempty" json:"tcg_config,omitempty" mapstructure:"tcg-config"`
}

// Validate checks that the CAConfig has valid required fields.
func (c *CAConfig) Validate() error {
	if c.Identity == "" && (c.Subject == nil || c.Subject.CommonName == "") {
		return ErrSubjectCommonNameRequired
	}

	if c.ValidityDays < 0 {
		return ErrInvalidValidityPeriod
	}

	if c.MaxPathLength < 0 {
		return ErrInvalidPathLength
	}

	return nil
}

// Subject represents an X.509 distinguished name (DN) containing the identity
// information for a certificate subject or issuer.
type Subject struct {
	// CommonName is the common name (CN) attribute, typically the FQDN or entity name.
	// This field is required for certificate requests.
	CommonName string `yaml:"cn" json:"cn" mapstructure:"cn"`

	// Organization is the organization (O) attribute.
	Organization string `yaml:"organization" json:"organization" mapstructure:"organization"`

	// OrganizationalUnit is the organizational unit (OU) attribute.
	OrganizationalUnit string `yaml:"organizational-unit" json:"organizational_unit" mapstructure:"organizational-unit"`

	// Country is the country (C) attribute using ISO 3166-1 alpha-2 codes.
	Country string `yaml:"country" json:"country" mapstructure:"country"`

	// Province is the state or province (ST) attribute.
	Province string `yaml:"province" json:"province" mapstructure:"province"`

	// Locality is the city or locality (L) attribute.
	Locality string `yaml:"locality" json:"locality" mapstructure:"locality"`

	// Address is the street address attribute.
	Address string `yaml:"address" json:"address" mapstructure:"address"`

	// PostalCode is the postal code attribute.
	PostalCode string `yaml:"postal-code" json:"postal_code" mapstructure:"postal-code"`
}

// ToPkixName converts the Subject to a pkix.Name for use in x509 certificate operations.
func (s *Subject) ToPkixName() pkix.Name {
	name := pkix.Name{
		CommonName: s.CommonName,
	}

	if s.Organization != "" {
		name.Organization = []string{s.Organization}
	}
	if s.OrganizationalUnit != "" {
		name.OrganizationalUnit = []string{s.OrganizationalUnit}
	}
	if s.Country != "" {
		name.Country = []string{s.Country}
	}
	if s.Province != "" {
		name.Province = []string{s.Province}
	}
	if s.Locality != "" {
		name.Locality = []string{s.Locality}
	}
	if s.Address != "" {
		name.StreetAddress = []string{s.Address}
	}
	if s.PostalCode != "" {
		name.PostalCode = []string{s.PostalCode}
	}

	return name
}

// Validate checks that the Subject has at minimum a CommonName set.
func (s *Subject) Validate() error {
	if s.CommonName == "" {
		return ErrSubjectCommonNameRequired
	}
	return nil
}

// HardwareModuleInfo contains hardware module identification information
// as specified in RFC 4108 for TPM and HSM device identity certificates.
type HardwareModuleInfo struct {
	// HWType is the OID identifying the hardware module type.
	// Common values:
	//   - 2.23.133.1 for TCG Platform
	//   - 2.23.133.2 for TCG Endorsement Key
	HWType asn1.ObjectIdentifier `yaml:"hw-type" json:"hw_type" mapstructure:"hw-type"`

	// HWSerialNumber is the unique serial number of the hardware module.
	HWSerialNumber string `yaml:"hw-serial" json:"hw_serial" mapstructure:"hw-serial"`
}

// SubjectAlternativeNames represents the Subject Alternative Names (SANs)
// extension for X.509 certificates, supporting multiple name types.
type SubjectAlternativeNames struct {
	// DNS contains DNS names (dNSName) for the certificate.
	DNS []string `yaml:"dns" json:"dns" mapstructure:"dns"`

	// IPs contains IP addresses (iPAddress) for the certificate.
	// Each entry should be a valid IPv4 or IPv6 address string.
	IPs []string `yaml:"ips" json:"ips" mapstructure:"ips"`

	// Email contains email addresses (rfc822Name) for the certificate.
	Email []string `yaml:"email" json:"email" mapstructure:"email"`

	// URIs contains uniform resource identifiers (uniformResourceIdentifier).
	// Each entry should be a valid URI string.
	URIs []string `yaml:"uris" json:"uris" mapstructure:"uris"`

	// HardwareModuleName contains hardware module identification for TPM/HSM
	// device identity certificates per RFC 4108.
	HardwareModuleName *HardwareModuleInfo `yaml:"hardware-module" json:"hardware_module" mapstructure:"hardware-module"`
}

// ParseIPs parses the IP address strings and returns valid net.IP values.
// Invalid addresses are silently skipped.
func (s *SubjectAlternativeNames) ParseIPs() []net.IP {
	if s == nil || len(s.IPs) == 0 {
		return nil
	}

	ips := make([]net.IP, 0, len(s.IPs))
	for _, ipStr := range s.IPs {
		if ip := net.ParseIP(ipStr); ip != nil {
			ips = append(ips, ip)
		}
	}
	return ips
}

// ParseURIs parses the URI strings and returns valid url.URL values.
// Invalid URIs are silently skipped.
func (s *SubjectAlternativeNames) ParseURIs() []*url.URL {
	if s == nil || len(s.URIs) == 0 {
		return nil
	}

	uris := make([]*url.URL, 0, len(s.URIs))
	for _, uriStr := range s.URIs {
		if u, err := url.Parse(uriStr); err == nil && u.Scheme != "" {
			uris = append(uris, u)
		}
	}
	return uris
}

// CertificateRequest contains all parameters needed to request a certificate
// from the CA, including subject information, SANs, validity, and key usage.
type CertificateRequest struct {
	// Subject contains the X.509 distinguished name for the certificate.
	Subject Subject `yaml:"subject" json:"subject" mapstructure:"subject"`

	// SANS contains Subject Alternative Names for the certificate.
	SANS *SubjectAlternativeNames `yaml:"sans" json:"sans" mapstructure:"sans"`

	// Valid specifies the certificate validity period in days.
	// A value of 0 uses the CA's default validity period.
	Valid int `yaml:"valid" json:"valid" mapstructure:"valid"`

	// KeyUsage specifies the certificate key usage flags.
	// Not serialized as it uses x509.KeyUsage bit flags.
	KeyUsage x509.KeyUsage `yaml:"-" json:"-"`

	// ExtKeyUsage specifies extended key usage purposes.
	// Not serialized as it uses x509.ExtKeyUsage values.
	ExtKeyUsage []x509.ExtKeyUsage `yaml:"-" json:"-"`

	// IsCA indicates whether this certificate is a CA certificate.
	IsCA bool `yaml:"is-ca" json:"is_ca" mapstructure:"is-ca"`

	// MaxPathLen specifies the maximum path length for CA certificates.
	// A value of 0 means no subordinate CAs are allowed.
	// Only meaningful when IsCA is true.
	MaxPathLen int `yaml:"max-path-len" json:"max_path_len" mapstructure:"max-path-len"`

	// MaxPathLenZero indicates whether MaxPathLen of 0 should be explicitly set.
	// When true and IsCA is true, no subordinate CAs are allowed.
	MaxPathLenZero bool `yaml:"max-path-len-zero" json:"max_path_len_zero" mapstructure:"max-path-len-zero"`

	// KeyAttributes specifies key generation parameters from go-xkms.
	// If nil, a new key will be generated with default attributes.
	// Not serialized as it contains complex xkms types.
	KeyAttributes *types.KeyAttributes `yaml:"-" json:"-"`

	// Signer provides an external crypto.Signer for the certificate.
	// If provided, KeyAttributes is ignored for key generation.
	// Not serialized as it contains runtime objects.
	Signer crypto.Signer `yaml:"-" json:"-"`

	// IssuerCert optionally specifies the issuing CA certificate.
	// If nil, the CA's own certificate is used as the issuer.
	// Not serialized as it contains parsed certificate data.
	IssuerCert *x509.Certificate `yaml:"-" json:"-"`

	// issuingCA is the CA this request is issued through, and issuingSigner,
	// issuingCert and issuingTenant are the key and certificate that
	// actually sign it (both nil when the CA's own key signs) and the tenant
	// the certificate is stamped with. issueSignedSpec sets them from the
	// signing path, never from a caller's request, so that a profile checks
	// the identity that signs (the kubernetes profiles' checkKubernetesIssuer)
	// rather than the request's Signer and IssuerCert, which on the keypair
	// path name the subject's key; none is serialized.
	issuingCA     *CA
	issuingSigner crypto.Signer
	issuingCert   *x509.Certificate
	issuingTenant string

	// ProdModel is the device's product model string. IssueEKCertificate
	// records it under tcg-at-platformModel.
	ProdModel string `yaml:"prod-model" json:"prod_model" mapstructure:"prod-model"`

	// ProdSerial is the device's product serial number. It is written into the
	// subject's serialNumber attribute, where TCG DevID v1 r12 §8.1 asks for
	// the device's unique serial number, not into an extension.
	ProdSerial string `yaml:"prod-serial" json:"prod_serial" mapstructure:"prod-serial"`

	// PermanentID is an optional permanent identifier for TCG certificates.
	// When set, an RFC 4043 permanentIdentifier otherName is added to the
	// certificate's subjectAltName.
	PermanentID string `yaml:"permanent-id" json:"permanent_id" mapstructure:"permanent-id"`

	// TPMManufacturer is the TCG TPM manufacturer code of the device's TPM,
	// e.g. "id:49465800". IssueEKCertificate records it under
	// tcg-at-tpmManufacturer in a subjectAltName directoryName, and refuses a
	// value that is not in that form (ValidateTCGTPMManufacturer);
	// SignTCGCSRIDevID uses it as the first component
	// of the TCG DevID v1 r12 §8.1 hardwareModuleName when — and only when —
	// the endorsement key certificate in the request records no code of its
	// own. The code in the certificate always wins, and a DevID enrollment with
	// neither is refused with ErrTCGEKManufacturerUnknown.
	TPMManufacturer string `yaml:"tpm-manufacturer" json:"tpm_manufacturer" mapstructure:"tpm-manufacturer"`

	// TPMModel and TPMFirmwareVersion name the TPM chip itself -- its vendor
	// model string (e.g. "NPCT6xx") and firmware version (e.g. "7.2.3.1") as
	// TPM2_GetCapability reports them (pkg/tpm2.PropertiesFixed.Model/FwMajor/
	// FwMinor) -- not the host platform's model or serial number, which
	// ProdModel and ProdSerial already carry under tcg-at-platformModel.
	// IssueLAKCertificate records both, alongside TPMManufacturer, in the
	// Local Attestation Key certificate's critical subjectAltName
	// directoryName that WebAuthn Level 2 §8.3.1 requirement 3 requires
	// (go-xkms#715): tcg-at-tpmManufacturer, tcg-at-tpmModel and
	// tcg-at-tpmVersion.
	TPMModel           string `yaml:"tpm-model" json:"tpm_model" mapstructure:"tpm-model"`
	TPMFirmwareVersion string `yaml:"tpm-firmware-version" json:"tpm_firmware_version" mapstructure:"tpm-firmware-version"`

	// TPMSpecification is the TPM specification (family, level, revision)
	// the TPM implements, as TPM2_GetCapability reports it
	// (TPM_PT_FAMILY_INDICATOR, TPM_PT_LEVEL, TPM_PT_REVISION).
	// IssueEKCertificate records it in the tcg-at-tpmSpecification attribute
	// and refuses a request without it (ErrTCGEKTPMSpecificationRequired); it
	// is never defaulted. IssueEKCertificate likewise requires TPMManufacturer,
	// TPMModel and TPMFirmwareVersion (ErrTCGEKTPMIdentityRequired).
	// Runtime-only; not serialized.
	TPMSpecification *TCGTPMSpecification `yaml:"-" json:"-"`

	// IssuerKeyStoreType indicates the CA's keystore backend type for TCG extensions.
	// When set, adds a tp-issuerKeyStore extension. Common values: "TPM2", "PKCS8", "PKCS11".
	IssuerKeyStoreType string `yaml:"issuer-keystore-type" json:"issuer_keystore_type" mapstructure:"issuer-keystore-type"`

	// SPIFFETrustDomain, when non-empty alongside TenantID, instructs the CA to
	// synthesize a tenant-scoped SPIFFE URI SAN of the form
	// spiffe://<tenantID>/<kind>/<name> and append it to
	// the issued certificate. This is symmetric with the CSR-sign path's
	// SignOptions.SPIFFETrustDomain: it is how broker-issued (generate-and-
	// distribute) client certificates carry their tenant binding for login-time
	// tenant derivation. Runtime-only; not serialized.
	SPIFFETrustDomain string `yaml:"-" json:"-"`

	// TenantID is the tenant the issued certificate is scoped to. Required to
	// synthesize the SPIFFE SAN (together with SPIFFETrustDomain). The SO /
	// bootstrap cert is issued with TenantID="system". Runtime-only; not
	// serialized.
	TenantID string `yaml:"-" json:"-"`

	// KubernetesReservedIdentity is the issuer's own permission to name a
	// reserved Kubernetes identity (a user or group in the system:
	// or kubeadm: namespace, system:masters and kubeadm:cluster-admins among
	// them) on a kubernetes-client certificate, on top of the permission to
	// issue that profile at all.
	// The caller sets it only after authorizing that permission; without it
	// the profile refuses a reserved identity (ErrKubernetesReservedIdentity
	// under the kubernetes build tag).
	KubernetesReservedIdentity bool `yaml:"-" json:"-"`

	// KubernetesTenantCA is the tenant CA certificate (the tenant's root from
	// the tenant CA service) that the issuing code has authorized as the
	// parent of the issuing tenant's Kubernetes CAs. When set, a Kubernetes
	// profile accepts a cluster, front-proxy or serving CA signed by it,
	// instead of only one this CA issued and recorded for the tenant. It must
	// itself be a CA naming the issuing tenant as its one OU. It is never
	// read from a request body or a configuration file: only the issuing
	// code sets it.
	KubernetesTenantCA *x509.Certificate `json:"-" yaml:"-"`

	// SPIFFEKind selects the workload kind for the SPIFFE SAN: "user" or "svc".
	// Defaults to "user" when empty (and a SPIFFE SAN is requested).
	// Runtime-only; not serialized.
	SPIFFEKind string `yaml:"-" json:"-"`

	// SPIFFEName is the workload name embedded in the SPIFFE SAN (username for
	// users, service name for services). Defaults to the certificate subject
	// CommonName when empty. Runtime-only; not serialized.
	SPIFFEName string `yaml:"-" json:"-"`

	// ExtraExtensions contains additional X.509 extensions to include in the
	// issued certificate. These are appended to the certificate template
	// ExtraExtensions after the CA has added its own extensions. Callers that
	// need to embed platform-specific data (e.g. the SDN network-zone
	// extension OIDTPNetworkZone) supply it here. Runtime-only; not serialized.
	ExtraExtensions []pkix.Extension `yaml:"-" json:"-"`

	// CSRExtensions are the extensions the certificate signing request being
	// signed asked for. The CA never copies them onto the issued certificate
	// wholesale — a requester that could name its own basic constraints or key
	// usage would be issuing to itself. They are carried here so that a profile
	// which understands a specific extension can opt into copying that one; the
	// FIDO2 attestation profile does exactly this with id-fido-gen-ce-aaguid.
	// Populated by the CA on the CSR-signing path; runtime-only, not serialized.
	CSRExtensions []pkix.Extension `yaml:"-" json:"-"`
}

// Validate checks that the CertificateRequest has valid required fields.
func (cr *CertificateRequest) Validate() error {
	if err := cr.Subject.Validate(); err != nil {
		return err
	}

	if cr.Valid < 0 {
		return ErrInvalidValidityPeriod
	}

	if cr.IsCA && cr.MaxPathLen < 0 {
		return ErrInvalidPathLength
	}

	return nil
}

// RevocationInfo contains information about a revoked certificate.
type RevocationInfo struct {
	// SerialNumber is the unique serial number of the revoked certificate.
	SerialNumber *big.Int

	// RevocationTime is when the certificate was revoked.
	RevocationTime time.Time

	// Reason specifies the revocation reason code per RFC 5280 Section 5.3.1:
	//   0 - Unspecified
	//   1 - KeyCompromise
	//   2 - CACompromise
	//   3 - AffiliationChanged
	//   4 - Superseded
	//   5 - CessationOfOperation
	//   6 - CertificateHold
	//   8 - RemoveFromCRL
	//   9 - PrivilegeWithdrawn
	//   10 - AACompromise
	Reason int
}

// IssuedCertificate contains the result of a successful certificate issuance,
// including the certificate, any generated private key, and chain information.
type IssuedCertificate struct {
	// Certificate is the parsed X.509 certificate.
	Certificate *x509.Certificate

	// CertificatePEM is the PEM-encoded certificate.
	CertificatePEM []byte

	// PrivateKey is the generated private key (nil if external signer was used).
	PrivateKey crypto.PrivateKey

	// PrivateKeyPEM is the PEM-encoded private key (nil if external signer was used
	// or if the key is stored in hardware).
	PrivateKeyPEM []byte

	// CACertificatePEM is the PEM-encoded issuing CA certificate.
	CACertificatePEM []byte

	// ChainPEM contains the full certificate chain in PEM format,
	// from the issued certificate up to (but not including) the root.
	ChainPEM []byte

	// SerialNumber is the certificate's serial number.
	SerialNumber *big.Int

	// NotBefore is when the certificate becomes valid.
	NotBefore time.Time

	// NotAfter is when the certificate expires.
	NotAfter time.Time
}

// TCGEnrollmentResult contains the certificates a completed TCG-CSR-IDEVID
// enrollment issues: only after the device returned the activated secret.
type TCGEnrollmentResult struct {
	// IAKCertDER is the DER-encoded IAK certificate.
	IAKCertDER []byte

	// IDevIDCertDER is the DER-encoded IDevID certificate.
	IDevIDCertDER []byte
}

// TCGEnrollmentChallenge is the first step of TCG device enrollment: the
// TPM2_MakeCredential challenge bound to the device's EK and IAK. The
// device runs TPM2_ActivateCredential on CredentialBlob and EncryptedSecret
// and returns the recovered secret with EnrollmentID to complete the
// enrollment. The CA keeps the secret; it is never returned.
type TCGEnrollmentChallenge struct {
	// EnrollmentID names the pending enrollment on completion.
	EnrollmentID string

	// CredentialBlob is the TPM2B_ID_OBJECT for the ActivateCredential challenge.
	CredentialBlob []byte

	// EncryptedSecret is the TPM2B_ENCRYPTED_SECRET for ActivateCredential.
	EncryptedSecret []byte

	// ExpiresAt is the deadline for completing the enrollment.
	ExpiresAt time.Time
}

// SignOptions contains optional parameters for certificate signing operations,
// allowing customization of the signing process.
type SignOptions struct {
	// Profile specifies a named certificate profile to use.
	// Profiles define default key usage, validity, and other settings.
	Profile string

	// BoundKey, when set, names a key in the CA's keystore that the CSR must
	// certify. The CA refuses the request with ErrBoundKeyMismatch unless the
	// CSR's public key equals that key's public key, compared as marshalled
	// SubjectPublicKeyInfo, and with ErrBoundKeyNotFound when the keystore
	// holds no such key.
	BoundKey *types.KeyAttributes

	// ValidityDays overrides the default validity period.
	// A value of 0 uses the profile or CA default.
	ValidityDays int

	// Validity overrides ValidityDays with a lifetime finer than a day, such
	// as the one-hour lifetime of an X.509-SVID. A value of 0 defers to
	// ValidityDays, then to the profile (a LifetimeBoundedProfile's
	// DefaultLifetime) and the CA default. A lifetime-bounded profile refuses
	// a request above its maximum with ErrValidityExceedsProfile.
	Validity time.Duration

	// NotBefore specifies a custom not-before time.
	// If zero, the current time is used.
	NotBefore time.Time

	// KeyUsage overrides the profile's key usage settings.
	// A value of 0 uses the profile default.
	KeyUsage x509.KeyUsage

	// ExtKeyUsage overrides the profile's extended key usage settings.
	// If nil, the profile default is used.
	ExtKeyUsage []x509.ExtKeyUsage

	// Subject overrides the CSR subject fields.
	// Individual fields that are empty use the CSR values.
	Subject *Subject

	// OtherNames are subjectAltName otherName entries the issuer asserts, kept
	// beside the names the CSR carries. The CA copies no otherName a CSR
	// requests (a requester that named its own would be issuing to itself), so
	// this is the only way one reaches the certificate: a caller that has
	// established an identity from evidence it verified -- the RFC 4043
	// permanentIdentifier of an attested device -- passes it here.
	OtherNames []OtherName

	// RawSubject, when set, is the certificate's entire Subject as a
	// DER-encoded RDNSequence, written verbatim, and the CSR contributes only
	// its public key: none of the CSR's subject and none of its subject
	// alternative names are copied. It is how a holder certificate is issued
	// for a name the caller chose rather than one the requester asked for
	// (go-qrdb's ceremony SignCSROptions.RawSubject, which also fixes the RDN
	// order). It cannot be combined with Subject, SANS, the tenant SPIFFE
	// options, OtherNames or a caller-supplied-SAN profile: ErrRawSubjectWithNames.
	RawSubject []byte

	// RawSubjectURIs are the only subject alternative names a RawSubject
	// certificate carries, as uniformResourceIdentifier entries: the SPIFFE
	// ID go-qrdb's ceremony fixes with SignCSROptions.URIs. They are valid
	// only with RawSubject, and none may be nil: ErrInvalidRawSubjectURIs.
	RawSubjectURIs []*url.URL

	// SANS provides additional SANs to include beyond those in the CSR.
	// Under a CallerSANProfile it is the only source of names: the CSR's own
	// names are ignored, and every entry must parse (ErrInvalidSAN).
	SANS *SubjectAlternativeNames

	// Signer optionally provides an external signer for this single signing
	// operation. When non-nil, the CA uses this signer (and IssuerCert, if
	// provided) instead of its own CA key + cert. This enables multi-tenant
	// signing where tenant-specific keys issue certificates under an
	// umbrella CA's trust chain.
	Signer crypto.Signer

	// IssuerCert optionally provides the issuer certificate for this
	// signing operation. Required when Signer is non-nil and the signer's
	// subject does not match the CA's own subject. Ignored when Signer
	// is nil.
	IssuerCert *x509.Certificate

	// SPIFFETrustDomain, when non-empty alongside TenantID, instructs the CA
	// to synthesize a tenant-scoped SPIFFE URI SAN of the form
	// spiffe://<tenantID>/<kind>/<name> and append it to
	// the issued certificate. This is how broker-issued client certificates
	// carry their tenant binding for login-time tenant derivation. The trust
	// domain is operator-configured and supplied per issuance.
	SPIFFETrustDomain string

	// TenantID is the tenant the issued certificate is scoped to. Required to
	// synthesize the SPIFFE SAN (together with SPIFFETrustDomain). The SO /
	// bootstrap cert is issued with TenantID="system".
	TenantID string

	// KubernetesReservedIdentity is the issuer's own permission to name a
	// reserved Kubernetes identity (a user or group in the system:
	// or kubeadm: namespace, system:masters and kubeadm:cluster-admins among
	// them) on a kubernetes-client certificate, on top of the permission to
	// issue that profile at all.
	// The caller sets it only after authorizing that permission; without it
	// the profile refuses a reserved identity (ErrKubernetesReservedIdentity
	// under the kubernetes build tag). It is never read from a request body or
	// a configuration file: only the issuing code sets it.
	KubernetesReservedIdentity bool `json:"-" yaml:"-"`

	// KubernetesTenantCA is the tenant CA certificate (the tenant's root from
	// the tenant CA service) that the issuing code has authorized as the
	// parent of the issuing tenant's Kubernetes CAs. When set, a Kubernetes
	// profile accepts a cluster, front-proxy or serving CA signed by it,
	// instead of only one this CA issued and recorded for the tenant. It must
	// itself be a CA naming the issuing tenant as its one OU. It is never
	// read from a request body or a configuration file: only the issuing
	// code sets it.
	KubernetesTenantCA *x509.Certificate `json:"-" yaml:"-"`

	// SPIFFEKind selects the workload kind for the SPIFFE SAN: "user" or
	// "svc". Defaults to "user" when empty (and a SPIFFE SAN is requested).
	SPIFFEKind string

	// SPIFFEName is the workload name embedded in the SPIFFE SAN (username for
	// users, service name for services). Defaults to the certificate subject
	// CommonName when empty.
	SPIFFEName string

	// ExtraExtensions contains additional X.509 extensions to append to the
	// certificate template. Callers use this to embed platform-specific data
	// (e.g. the SDN network-zone extension OIDTPNetworkZone) without requiring
	// a dedicated field per extension type.
	ExtraExtensions []pkix.Extension

	// FleetAgent stamps the fleet agent claim, the tp-fleetAgent extension
	// (OIDFleetAgent), into the certificate. It is set only by the issuing
	// call: the CA refuses a CSR that requests the claim
	// (ErrFleetAgentClaimRequested) and ExtraExtensions that carry it
	// (ErrFleetAgentClaimReserved). VerifyFleetAgentClaim checks it.
	FleetAgent bool

	// Serial is a serial number the caller reserved with ReserveSerial. A
	// nil Serial has the CA generate one. A precertificate and its final
	// certificate share one reserved serial (RFC 6962 §3.1); the caller
	// uses a reservation for no other certificate, keeping serials unique
	// per issuer (RFC 5280 §4.1.2.2).
	Serial *big.Int

	// Precertificate signs an RFC 6962 §3.1 precertificate: the certificate
	// carries the critical poison extension and is neither stored nor
	// recorded, since it is not a certificate a relying party may accept.
	Precertificate bool

	// Linter, when set, lints the certificate before the CA signs it
	// (CA/Browser Forum Baseline Requirements §4.3.1.2). The CA signs a
	// copy of the final tbsCertificate with a throwaway key of the issuing
	// key's algorithm, passes it to Linter, and signs with the issuing key
	// only when Linter returns nil.
	Linter Linter

	// resolvedProfile is the provider IssueCertificateWithProfile resolved
	// and checked for Profile before generating the key; signing applies it
	// rather than looking Profile up a second time.
	resolvedProfile ProfileProvider
}
