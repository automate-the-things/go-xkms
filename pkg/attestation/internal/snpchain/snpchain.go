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

// Package snpchain holds the one rule of which certificates of an AMD
// SEV-SNP chain need a revocation list, shared by the collateral cache
// (pkg/attestation/collateral) and the SEV-SNP appraisal
// (pkg/attestation/vmevidence) without making it part of their API.
package snpchain

import (
	"crypto/x509"
	"encoding/asn1"
	"strings"
)

// The subject common names of AMD's VCEK and VLEK certificate
// specifications. An ARK is "ARK-<product>", the ASK below it, which issues
// VCEKs, "SEV-<product>", and the ASVK, which issues VLEKs,
// "SEV-VLEK-<product>".
const (
	vcekName   = "SEV-VCEK"
	vlekName   = "SEV-VLEK"
	arkPrefix  = "ARK-"
	askPrefix  = "SEV-"
	asvkPrefix = "SEV-VLEK-"
)

// oidHWID is the hwID extension: a VCEK carries it, a VLEK does not.
var oidHWID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}

// NeedsIssuerList reports whether chain[i] is accepted only when a revocation
// list of its issuer, chain[i+1], covers it. chain is a verified chain, leaf
// first and its root last, and i is below the root.
//
// Every certificate needs one but the leaf of a chain AMD publishes no list
// for: a VCEK issued by its product's ASK, or a VLEK issued by its product's
// ASVK, where the ARK issued that ASK or ASVK itself.
func NeedsIssuerList(chain []*x509.Certificate, i int) bool {
	return i != 0 || !publishedLeaf(chain)
}

// publishedLeaf reports whether chain is VCEK, ASK, ARK or VLEK, ASVK, ARK of
// one product.
func publishedLeaf(chain []*x509.Certificate) bool {
	if len(chain) != 3 {
		return false
	}
	leaf, issuer, root := chain[0], chain[1].Subject.CommonName, chain[2].Subject.CommonName
	product, ok := strings.CutPrefix(root, arkPrefix)
	if !ok || product == "" {
		return false
	}
	if hasHWID(leaf) {
		return leaf.Subject.CommonName == vcekName && issuer == askPrefix+product
	}
	return leaf.Subject.CommonName == vlekName && issuer == asvkPrefix+product
}

func hasHWID(leaf *x509.Certificate) bool {
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oidHWID) {
			return true
		}
	}
	return false
}
