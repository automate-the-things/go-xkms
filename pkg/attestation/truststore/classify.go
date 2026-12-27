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

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"strings"
)

// oidTCGBase is the Trusted Computing Group (TCG) base OID (2.23.133),
// used as a prefix to identify TCG-related certificate extensions.
var oidTCGBase = asn1.ObjectIdentifier{2, 23, 133}

// manufacturerPurposes maps lowercase issuer organization name substrings to
// certificate purposes for auto-classification. This provides O(1) lookup
// for known TPM manufacturer organizations.
var manufacturerPurposes = map[string]CertPurpose{
	"intel":              PurposeTPMManufacturer,
	"amd":                PurposeTPMManufacturer,
	"infineon":           PurposeTPMManufacturer,
	"stmicroelectronics": PurposeTPMManufacturer,
	"nuvoton":            PurposeTPMManufacturer,
	"nationz":            PurposeTPMManufacturer,
	"atmel":              PurposeTPMManufacturer,
	"broadcom":           PurposeTPMManufacturer,
	"qualcomm":           PurposeTPMManufacturer,
}

// ClassifyCertificate determines the purpose of a certificate by examining its
// properties. Classification follows a priority order: Android hardware
// attestation, TPM manufacturer, IDevID issuer, user CA, and general.
// Uses map-based dispatch for O(1) manufacturer lookup.
//
// Android hardware attestation is granted only to a certificate byte-identical
// to an embedded Google Hardware Attestation Root. It is never granted from
// anything the certificate's minter controls:
//
//   - Issuer name strings: an issuer DN is chosen by whoever signs the
//     certificate, so a self-signed certificate naming "Google ...
//     Attestation" is anyone's to mint (#1304).
//   - The Android key attestation extension (1.3.6.1.4.1.11129.2.1.17): a
//     genuine one sits on a device leaf, never on a root, and anyone can put
//     that OID on a certificate of their own (#1312).
//
// Filing either as an attestation anchor would let its minter vouch for any
// Android device. An operator who trusts another attestation root files it
// explicitly with "xkey trust classify <fingerprint> --purpose
// android-hardware".
func ClassifyCertificate(cert *x509.Certificate) CertPurpose {
	if isEmbeddedAndroidRoot(cert) {
		return PurposeAndroidHardware
	}
	// VM evidence roots come before the TPM manufacturer keyword match:
	// "intel" would otherwise classify Intel's SGX Root CA as a TPM
	// manufacturer root, and it would then anchor TPM EK chains.
	if isVMVendorRoot(cert) {
		return PurposeVMVendor
	}
	issuerOrg := strings.Join(cert.Issuer.Organization, " ")
	issuerCN := cert.Issuer.CommonName

	// Check for TPM manufacturer: O(1) lookup against known manufacturer names,
	// plus TCG OID prefix detection in extensions.
	for _, org := range cert.Issuer.Organization {
		lowerOrg := strings.ToLower(org)
		for keyword, purpose := range manufacturerPurposes {
			if strings.Contains(lowerOrg, keyword) {
				return purpose
			}
		}
	}
	if hasOIDPrefix(cert, oidTCGBase) {
		return PurposeTPMManufacturer
	}

	// Check for IDevID issuer: heuristic based on extended key usage containing
	// server or client authentication combined with "IDevID" in the issuer CN.
	if strings.Contains(issuerCN, "IDevID") {
		for _, eku := range cert.ExtKeyUsage {
			if eku == x509.ExtKeyUsageServerAuth || eku == x509.ExtKeyUsageClientAuth {
				return PurposeIDevIDIssuer
			}
		}
	}

	// Check for user CA: self-signed CA certificate.
	if cert.IsCA && cert.Issuer.CommonName == cert.Subject.CommonName {
		subjectOrg := strings.Join(cert.Subject.Organization, " ")
		if subjectOrg == issuerOrg {
			return PurposeUserCA
		}
	}

	return PurposeGeneral
}

// isVMVendorRoot reports whether cert is a self-signed CA certificate named
// as AMD's ARK (O "Advanced Micro Devices", CN "ARK-<product>") or Intel's
// SGX Root CA (O "Intel Corporation", CN "Intel SGX Root CA"). The name only
// classifies an operator's import; the verifier still checks that the root
// signed the chain.
func isVMVendorRoot(cert *x509.Certificate) bool {
	if !cert.IsCA || !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false
	}
	org := strings.Join(cert.Subject.Organization, " ")
	cn := cert.Subject.CommonName
	switch {
	case org == "Advanced Micro Devices" && strings.HasPrefix(cn, "ARK-"):
		return true
	case org == "Intel Corporation" && cn == "Intel SGX Root CA":
		return true
	}
	return false
}

// hasOIDPrefix reports whether any certificate extension has an OID that starts
// with the given prefix. This is used for detecting TCG-related extensions.
func hasOIDPrefix(cert *x509.Certificate, prefix asn1.ObjectIdentifier) bool {
	for _, ext := range cert.Extensions {
		if len(ext.Id) >= len(prefix) {
			match := true
			for i, v := range prefix {
				if ext.Id[i] != v {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
	}
	return false
}

// isEmbeddedAndroidRoot reports whether cert is byte-identical to one of the
// Google Hardware Attestation Root CAs compiled into xkey.
func isEmbeddedAndroidRoot(cert *x509.Certificate) bool {
	for _, root := range LoadEmbeddedRoots(PurposeAndroidHardware) {
		if cert.Equal(root) {
			return true
		}
	}
	return false
}
