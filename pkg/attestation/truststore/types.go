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

package truststore

// CertPurpose categorizes certificates by their intended usage within the
// trust store, enabling purpose-scoped lookups and management.
type CertPurpose string

const (
	// PurposeGeneral is the default category for uncategorized certificates.
	PurposeGeneral CertPurpose = "general"

	// PurposeTPMManufacturer identifies TPM vendor root CA certificates used
	// to verify TPM endorsement key certificates and attestation chains.
	PurposeTPMManufacturer CertPurpose = "tpm-manufacturer"

	// PurposeAndroidHardware identifies Google/Android hardware attestation
	// root CA certificates used to verify Android key attestation chains.
	PurposeAndroidHardware CertPurpose = "android-hardware"

	// PurposeUserCA identifies user-created CA root certificates that have
	// been explicitly trusted by the operator.
	PurposeUserCA CertPurpose = "user-ca"

	// PurposeBootstrapCA identifies CA certificates obtained through the
	// bootstrap enrollment process.
	PurposeBootstrapCA CertPurpose = "bootstrap-ca"

	// PurposeIDevIDIssuer identifies CA certificates that issue IDevID
	// certificates for device identity verification.
	PurposeIDevIDIssuer CertPurpose = "idevid-issuer"

	// PurposeImageSigner identifies certificates whose keys sign platform
	// images; image verification anchors signer chains on them.
	PurposeImageSigner CertPurpose = "image-signer"

	// PurposeVMVendor identifies the roots of confidential-VM evidence:
	// AMD's ARK for each SEV-SNP product and Intel's SGX Root CA for TDX
	// quotes. pkg/attestation/vmevidence anchors VCEK, VLEK and PCK chains
	// on them.
	PurposeVMVendor CertPurpose = "vm-vendor"

	// PurposeHardwareRoot identifies the roots that vouch for a device's
	// hardware identity in endorse-01 evidence: the root a secure element's
	// factory certificate chains to.
	PurposeHardwareRoot CertPurpose = "hardware-root"

	// PurposeAuthenticatorMaker identifies the roots of the makers of PIV
	// cards and FIDO authenticators. pkg/attestation/keyuse anchors on them
	// what such a device says of its own keys.
	PurposeAuthenticatorMaker CertPurpose = "authenticator-maker"

	// PurposeSynced identifies certificates received from a paired device
	// through sync (remote.syncTrustStore, "xkey device sync", CA sync).
	//
	// It is a quarantine, not a trust category: no trust decision consumes
	// it. A synced certificate anchors neither a TLS chain (it is absent from
	// tlsAnchorPurposes) nor any attestation chain (IsAnchorPurpose reports
	// false for it). A paired phone is a peer, not an authority over this
	// host's roots, so a certificate it hands over is recorded but never
	// trusted until the operator promotes it explicitly with
	// "xkey trust classify <fingerprint> --purpose <purpose>".
	PurposeSynced CertPurpose = "synced"
)

// validPurposes provides O(1) lookup for certificate purpose validation.
var validPurposes = map[CertPurpose]bool{
	PurposeGeneral:            true,
	PurposeTPMManufacturer:    true,
	PurposeAndroidHardware:    true,
	PurposeUserCA:             true,
	PurposeBootstrapCA:        true,
	PurposeIDevIDIssuer:       true,
	PurposeImageSigner:        true,
	PurposeVMVendor:           true,
	PurposeAuthenticatorMaker: true,
	PurposeHardwareRoot:       true,
	PurposeSynced:             true,
}

// IsValidPurpose reports whether the given purpose is a recognized
// certificate category.
func IsValidPurpose(purpose CertPurpose) bool {
	return validPurposes[purpose]
}

// IsAnchorPurpose reports whether certificates filed under purpose may anchor
// a trust decision. Every recognized purpose may, except PurposeSynced: a
// certificate a paired device pushed to this host is never an anchor until
// the operator reclassifies it.
func IsAnchorPurpose(purpose CertPurpose) bool {
	return validPurposes[purpose] && purpose != PurposeSynced
}

// ParsePurpose converts a string to a CertPurpose, returning
// ErrInvalidPurpose if the string does not match a known purpose.
func ParsePurpose(s string) (CertPurpose, error) {
	purpose := CertPurpose(s)
	if !validPurposes[purpose] {
		return "", ErrInvalidPurpose
	}
	return purpose, nil
}
