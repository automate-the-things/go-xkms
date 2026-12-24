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

package xkms

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// embeddedAppraiser returns the attestation Appraiser the embedded service
// serves, failing the test when it has none.
func embeddedAppraiser(t *testing.T, svc XKMSServicer) *AttestationAppraiser {
	t.Helper()
	holder, ok := svc.(interface {
		AttestationAppraiser() *AttestationAppraiser
	})
	if !ok {
		t.Fatalf("embedded service %T does not expose its attestation Appraiser", svc)
	}
	appraiser := holder.AttestationAppraiser()
	if appraiser == nil {
		t.Fatal("embedded service has no attestation Appraiser")
	}
	return appraiser
}

// An embedded service keeps its attestation endorsements on its own storage:
// a new embedded service on the same KeyDir reads them back.
func TestNewEmbeddedService_AttestationEndorsementsPersist(t *testing.T) {
	dir := t.TempDir()
	defer Reset()
	ctx := context.Background()

	akCA, err := appraisaltest.NewAuthority("AK CA")
	if err != nil {
		t.Fatal(err)
	}

	first, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: dir})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	client, err := NewEmbedded(first)
	if err != nil {
		t.Fatalf("NewEmbedded() returned error: %v", err)
	}
	if _, err := embeddedAppraiser(t, first).PutEndorsement(ctx, "acme", &PutAttestationEndorsementRequest{
		Name: "ak-ca", Kind: AttestationEndorsementAKRoot, CertificatePEM: akCA.CertificatePEM(),
	}); err != nil {
		t.Fatalf("PutEndorsement: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close() returned error: %v", err)
	}

	second, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: dir})
	if err != nil {
		t.Fatalf("second NewEmbeddedService() returned error: %v", err)
	}
	listed, err := embeddedAppraiser(t, second).ListEndorsements(ctx, "acme", &ListAttestationEndorsementsRequest{Kind: AttestationEndorsementAKRoot})
	if err != nil {
		t.Fatalf("ListEndorsements: %v", err)
	}
	if len(listed.Endorsements) != 1 || listed.Endorsements[0].Name != "ak-ca" {
		t.Fatalf("listed %+v, want the ak-ca endorsement the first service stored", listed.Endorsements)
	}
}

// An embedded service keeps every appraisal result on its own storage, as
// xkmsd does: a new embedded service on the same KeyDir finds a result the
// first one returned by its identifier.
func TestNewEmbeddedService_AttestationResultsPersist(t *testing.T) {
	dir := t.TempDir()
	defer Reset()
	ctx := context.Background()

	akCA, err := appraisaltest.NewAuthority("AK CA")
	if err != nil {
		t.Fatal(err)
	}
	ak, err := appraisaltest.IssueAttestationKey(akCA, true)
	if err != nil {
		t.Fatal(err)
	}

	first, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: dir})
	if err != nil {
		t.Fatalf("NewEmbeddedService() returned error: %v", err)
	}
	client, err := NewEmbedded(first)
	if err != nil {
		t.Fatalf("NewEmbedded() returned error: %v", err)
	}
	result, err := embeddedAppraiser(t, first).AppraiseQuote(ctx, "acme", &AppraiseAttestationQuoteRequest{AKCertificatePEM: ak.CertificatePEM()})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if result.ID == "" {
		t.Fatal("the appraisal returned no result identifier")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close() returned error: %v", err)
	}

	second, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: dir})
	if err != nil {
		t.Fatalf("second NewEmbeddedService() returned error: %v", err)
	}
	results := embeddedAppraiser(t, second).Results()
	if results == nil {
		t.Fatal("the embedded Appraiser keeps no results")
	}
	kept, found, err := results.Get(ctx, "acme", result.ID)
	if err != nil || !found {
		t.Fatalf("Get(%q) after reopening: found=%v err=%v", result.ID, found, err)
	}
	if kept.ID != result.ID || kept.Verified != result.Verified {
		t.Fatalf("kept result %+v, want the one the first service returned %+v", kept, result)
	}
}
