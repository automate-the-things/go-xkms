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
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
)

// An embedder builds the Verifier from the SDK alone and manages a tenant's
// endorsements through it.
func TestAttestationAppraiser_BuiltFromTheSDK(t *testing.T) {
	store, err := NewAttestationAppraisalStore(AttestationAppraisalStoreConfig{DAOs: NewStoreDAOFactory(qrdbsdk.NewMemoryKVStore())})
	if err != nil {
		t.Fatal(err)
	}
	appraiser, err := NewAttestationAppraiser(store)
	if err != nil {
		t.Fatal(err)
	}
	akCA, err := appraisaltest.NewAuthority("AK CA")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := appraiser.PutEndorsement(ctx, "acme", &PutAttestationEndorsementRequest{
		Name: "ak-ca", Kind: AttestationEndorsementAKRoot, CertificatePEM: akCA.CertificatePEM(),
	}); err != nil {
		t.Fatalf("PutEndorsement: %v", err)
	}
	listed, err := appraiser.ListEndorsements(ctx, "acme", &ListAttestationEndorsementsRequest{Kind: AttestationEndorsementAKRoot})
	if err != nil {
		t.Fatalf("ListEndorsements: %v", err)
	}
	if len(listed.Endorsements) != 1 || listed.Endorsements[0].Name != "ak-ca" {
		t.Fatalf("listed %+v, want the one ak-ca endorsement", listed.Endorsements)
	}
	_, err = appraiser.GetReferenceValues(ctx, "acme", &GetAttestationReferenceValuesRequest{Name: "golden"})
	if !errors.Is(err, ErrAttestationRecordNotFound) {
		t.Fatalf("GetReferenceValues of a missing record = %v, want ErrAttestationRecordNotFound", err)
	}
}


// The SDK constructor takes its endorsement kinds from the start-up format
// registry, as xkmsd does: a root purpose registered there is a kind the
// in-process appraiser accepts, and an explicit registry still replaces it
// (#3425).
func TestAttestationAppraiser_KindsComeFromTheFormatRegistry(t *testing.T) {
	store, err := NewAttestationAppraisalStore(AttestationAppraisalStoreConfig{DAOs: NewStoreDAOFactory(qrdbsdk.NewMemoryKVStore())})
	if err != nil {
		t.Fatal(err)
	}
	startup, err := compose.BuildAttestationFormats()
	if err != nil {
		t.Fatal(err)
	}
	const purpose = "sdk-test-root"
	if err := startup.Register(format.Entry{Name: "test/sdk-appraiser-format", Class: "test", RootPurposes: []string{purpose}}); err != nil {
		t.Fatal(err)
	}
	anchor, err := appraisaltest.NewAuthority("test root")
	if err != nil {
		t.Fatal(err)
	}
	put := func(appraiser *AttestationAppraiser, kind AttestationEndorsementKind) error {
		_, err := appraiser.PutEndorsement(context.Background(), "acme", &PutAttestationEndorsementRequest{
			Name: "anchor-" + string(kind), Kind: kind, CertificatePEM: anchor.CertificatePEM(),
		})
		return err
	}

	appraiser, err := NewAttestationAppraiser(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := put(appraiser, purpose); err != nil {
		t.Fatalf("a registered root purpose is refused by the SDK appraiser: %v", err)
	}

	tpmOnly, err := format.NewRegistry(format.Entry{Name: "tpm", Class: "tpm", RootPurposes: []string{string(AttestationEndorsementAKRoot)}})
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := NewAttestationAppraiser(store, WithAttestationFormats(tpmOnly))
	if err != nil {
		t.Fatal(err)
	}
	if err := put(explicit, AttestationEndorsementAndroidRoot); !errors.Is(err, ErrAttestationEndorsementInvalid) {
		t.Fatalf("android-root under a registry without it = %v, want ErrAttestationEndorsementInvalid", err)
	}
	if err := put(explicit, AttestationEndorsementAKRoot); err != nil {
		t.Fatalf("ak-root under the explicit registry: %v", err)
	}
}

func TestAttestationAppraiser_RefusesAnUnusableConfiguration(t *testing.T) {
	_, err := NewAttestationAppraisalStore(AttestationAppraisalStoreConfig{})
	if !errors.Is(err, ErrAttestationAppraisalInvalidConfig) {
		t.Fatalf("store without DAOs = %v, want ErrAttestationAppraisalInvalidConfig", err)
	}
	var configErr *AttestationAppraisalConfigError
	if !errors.As(err, &configErr) {
		t.Fatalf("store without DAOs = %T, want *AttestationAppraisalConfigError", err)
	}
	if _, err := NewAttestationAppraiser(nil); !errors.Is(err, ErrAttestationAppraisalInvalidConfig) {
		t.Fatalf("appraiser without a store = %v, want ErrAttestationAppraisalInvalidConfig", err)
	}
}

// An evidence refusal, local or restored from a remote client, matches the
// SDK's sentinel and keeps its cause.
func TestAttestationEvidenceRefused_MatchesTheSDKSentinel(t *testing.T) {
	cause := errors.New("bad chain")
	local := error(&AttestationEvidenceRefusedError{Check: AttestationAppraisalCheckAndroidKey, Cause: cause})
	if !errors.Is(local, ErrAttestationEvidenceRefused) || !errors.Is(local, cause) {
		t.Fatalf("local refusal %v does not match ErrAttestationEvidenceRefused and its cause", local)
	}
	remote := error(&AttestationRemoteEvidenceRefusedError{Cause: cause})
	if !errors.Is(remote, ErrAttestationEvidenceRefused) || !errors.Is(remote, cause) {
		t.Fatalf("remote refusal %v does not match ErrAttestationEvidenceRefused and its cause", remote)
	}
	if AttestationEvidenceRefusedCode == "" {
		t.Fatal("AttestationEvidenceRefusedCode is empty")
	}
}
