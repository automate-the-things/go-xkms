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

package ca

import (
	"context"
	"testing"
)

// TCG DevID v1.00 r12 §4: a CA MUST verify TPM residency before it signs a
// certificate carrying the §8.2 residency policy OIDs. A bare public key is
// no evidence: a software ECDSA key handed to the one-shot path must be
// refused, and nothing may be stored.
func TestIssueAKCertificate_SoftwareKeyWithoutEvidenceRefused(t *testing.T) {
	ca := createTestCAForTCG(t)
	signerKey := generateTestECDSAKey(t)
	issuerCert := createSelfSignedCACert(t, signerKey)
	softwareKey := generateTestECDSAKey(t)

	request := createTestCertRequest(t, signerKey, issuerCert)
	request.Subject.CommonName = "Software AK"

	cert, err := ca.IssueAKCertificate(context.Background(), request, softwareKey.Public())
	if err == nil {
		t.Fatal("IssueAKCertificate() with a software key and no evidence returned no error")
	}
	if cert != nil {
		t.Fatal("IssueAKCertificate() returned a certificate for a software key")
	}
	if _, err := ca.certStore.GetCertificate("Software AK"); err == nil {
		t.Fatal("IssueAKCertificate() stored a certificate for a software key")
	}
}
