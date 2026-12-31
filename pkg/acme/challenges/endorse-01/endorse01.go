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

package endorse01

import (
	"crypto"
	"crypto/x509"
	"net"
)

// endorse-01 Challenge Implementation
//
// The endorse-01 challenge is a custom ACME extension for TPM Endorsement Key (EK)
// certificate issuance. This challenge type supports the enrollment of TPM-equipped
// devices that do NOT have manufacturer-issued EK certificates.
//
// Use Cases:
// - TPM simulators (swtpm) that don't have manufacturer EK certificates
// - Devices without manufacturer-issued EK certificates
// - OEM/Enterprise custom EK certificate enrollment
// - Enterprise TPM provisioning where custom EK certificates are required
//
// TPM Requirements:
// - TPM 2.0 compliant hardware or software TPM
// - Endorsement Key (EK) created in the TPM
// - EK public key exportable for certificate issuance
//
// Challenge Flow:
// 1. Client opens an order whose permanent identifier is the EK public key.
//    That identifier belongs to the order, not to the CSR: it names the key
//    the CA certifies
// 2. Client proves it holds the EK by credential activation: it posts its
//    activation key to the challenge URL, then posts back the secret its TPM
//    recovered from the server's credential challenge. The server checks on
//    each request that the account may enroll this EK (via EAB, unless the
//    operator waived it)
// 3. Client waits until the order is ready
// 4. Device obtains the approval of an administrator of the account's tenant:
//    it shows an endorsement request (its EK, its MAC address and a nonce,
//    encoded by endorsement.Request.Encode), and the administrator approves
//    that request. This may be done before the order is opened
// 5. Client creates the CSR and sends it to the order's finalize URL, with the
//    same encoded request in the field endorsementRequest beside the field
//    csr. The account key signs the CSR, because an EK cannot sign; the CSR
//    carries the subject and the TPM's manufacturer, model, version and
//    specification. Finalize refuses a missing request and one that was not
//    approved. Only a server whose host configured no endorsement approval
//    store accepts the CSR alone; it needs no step 4. xkmsd always has a store
// 6. Server issues the EK certificate for the key the order names
// 7. Client receives EK certificate for subsequent enroll-01 challenges
//
// Security Properties:
// - Can be combined with ACME External Account Binding (EAB) for authorized enrollment
// - EK certificate enables subsequent TPM-based attestation via enroll-01
// - Server policy determines which devices can receive EK certificates
//
// Note: The ACME server runs EK credential activation (TPM2_MakeCredential
// against the EK the binding names, answered with TPM2_ActivateCredential)
// over two client POSTs to the challenge URL before the challenge validates;
// the CA certifies the EK only with the single-use token that mints (#2875,
// pkg/acme/server/handlers/endorse_activation.go). For TPMs with
// manufacturer EK certificates, use enroll-01 directly.

// CSRCreator generates the Certificate Signing Request used to request an
// EK certificate during endorse-01 setup.
type CSRCreator interface {
	// CreateCSR generates a Certificate Signing Request
	CreateCSR(req CertificateRequest) ([]byte, error)

	// DefaultSignatureAlgorithm returns the CA's default signature algorithm
	DefaultSignatureAlgorithm() x509.SignatureAlgorithm
}

// CertificateRequest represents a certificate signing request
type CertificateRequest struct {
	PermanentID   string
	KeyAttributes interface{}
	Subject       Subject
}

// Subject represents certificate subject information
type Subject struct {
	CommonName string
}

// TrustedPlatformModule defines the TPM interface needed for endorse-01 setup
type TrustedPlatformModule interface {
	// EK returns the TPM Endorsement Key public key
	EK() crypto.PublicKey

	// EKAttributes returns the EK key attributes
	EKAttributes() (interface{}, error)
}

// Serializer defines the interface for key serialization
type Serializer interface {
	Serialize(key interface{}) ([]byte, error)
}

// KeyAttributesWithCN is an optional interface for KeyAttributes that provide a CN
type KeyAttributesWithCN interface {
	GetCN() string
}

// Verify performs endorse-01 challenge verification.
//
// Deprecated: Verify verifies nothing and returns nil, and a caller that treats
// that as a verdict authorizes every request (go-xkms#1392). The ACME server does
// not call it: endorse-01 is authorized by the account's External Account
// Binding, validated by pkg/acme/server/handlers (EndorseEABValidator), and the
// identity it attests is the EK that binding names (handlers.NewEndorseVerifier).
//
// The endorse-01 challenge verification simply returns nil because the
// actual validation happens at the CSR submission level through:
// - ACME External Account Binding (EAB) for authorized enrollment
// - Server-side policy validation of the EK public key
// - Optional integration with manufacturer databases
//
// The server-side endorse-01 verifier (handlers.NewEndorseVerifier) does not
// use it: it requires a completed EK credential activation, as enroll-01
// requires TPM2_MakeCredential/TPM2_ActivateCredential (#2875).
//
// Parameters:
//   - resolver: DNS resolver (not used in endorse-01)
//   - domain: Domain/identifier (not used in endorse-01)
//   - port: HTTP port (not used in endorse-01)
//   - challengeToken: Challenge token (not used in endorse-01)
//   - expectedKeyAuth: Expected key authorization (not used in endorse-01)
//
// Returns:
//   - nil - verification is handled by EAB and server policy
//
// NOTE: ACME EAB support for endorse-01 is implemented in pkg/acme/server/handlers/endorse_eab.go.
// Administrators can pre-authorize specific devices or device batches for EK certificate issuance
// by creating EAB credentials with purpose="endorse-01".
func Verify(
	resolver *net.Resolver,
	domain, port, challengeToken, expectedKeyAuth string) error {

	// The endorse-01 challenge verification relies on:
	// 1. ACME External Account Binding (EAB) if configured
	// 2. Server-side policy validation during CSR processing
	// 3. Optional integration with device inventory/provisioning systems
	//
	// No HTTP-based challenge verification is performed because:
	// - The TPM doesn't have an EK certificate for MakeCredential
	// - The purpose is to ISSUE an EK certificate, not verify one exists
	return nil
}

// Setup prepares an endorse-01 challenge by creating a CSR for the TPM Endorsement Key.
//
// The function performs the following steps:
// 1. Retrieves EK public key from TPM
// 2. Retrieves EK attributes (including common name)
// 3. Serializes EK public key to bytes
// 4. Creates CSR with EK public key as permanent identifier
//
// The serialized EK public key serves as a unique, permanent identifier for
// the device TPM. This ensures the certificate is bound to a specific TPM instance.
//
// Parameters:
//   - challengeToken: Challenge token (reserved for future use)
//   - certAuthority: CSR creator used to generate the EK certificate request
//   - tpm: Trusted Platform Module for EK retrieval
//   - serializer: Key serializer for encoding EK public key
//
// Returns:
//   - CSR bytes for submission to ACME server
//   - error if EK retrieval, serialization, or CSR generation fails
//
// The CSR includes:
// - Subject CN from EK attributes
// - Serialized EK public key as permanent identifier
// - EK key attributes for validation
func Setup(
	challengeToken string,
	certAuthority CSRCreator,
	tpm TrustedPlatformModule,
	serializer Serializer) ([]byte, error) {

	ekPubKey := tpm.EK()
	ekAttrs, err := tpm.EKAttributes()
	if err != nil {
		return nil, err
	}

	ekPubKeyBytes, err := serializer.Serialize(ekPubKey)
	if err != nil {
		return nil, err
	}

	// Extract CN from attributes if available
	var cn string
	if attrs, ok := ekAttrs.(KeyAttributesWithCN); ok {
		cn = attrs.GetCN()
	}

	csr, err := certAuthority.CreateCSR(CertificateRequest{
		PermanentID:   string(ekPubKeyBytes),
		KeyAttributes: ekAttrs,
		Subject: Subject{
			CommonName: cn,
		},
	})
	if err != nil {
		return nil, err
	}

	return csr, nil
}
