//go:build integration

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

// Package virtualtpmappraisal_test appraises recorded host and VM evidence
// (testdata/recorded.json) through pkg/attestation/vtpmappraisal: the
// recorded evidence affirms, and a VM quote with another host's binding
// quote, or with no binding quote, is refused (SPEC row
// virtual-tpm-appraisal). VTPM_RECORD=1 records the evidence again.
package virtualtpmappraisal_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vtpmappraisal"
)

const recordedPath = "testdata/recorded.json"

// recorded is the recorded host and VM evidence. Keys are PKIX DER.
type recorded struct {
	Tenant       string                 `json:"tenant"`
	Nonce        []byte                 `json:"nonce"`
	Params       []byte                 `json:"params"`
	Host         []results.Result       `json:"host"`
	HostAK       []byte                 `json:"host-ak"`
	Binding      *vtpmappraisal.Quote   `json:"binding"`
	OtherBinding *vtpmappraisal.Quote   `json:"other-host-binding"`
	VTPMAK       []byte                 `json:"vtpm-ak"`
	Quote        *vtpmappraisal.Quote   `json:"quote"`
	Boundary     vtpmappraisal.Boundary `json:"boundary"`
	Generation   uint64                 `json:"generation"`
}

func load(t *testing.T) (*recorded, *vtpmappraisal.Evidence) {
	t.Helper()
	raw, err := os.ReadFile(recordedPath)
	if err != nil {
		t.Fatalf("read recorded evidence: %v", err)
	}
	var rec recorded
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("decode recorded evidence: %v", err)
	}
	hostAK, err := x509.ParsePKIXPublicKey(rec.HostAK)
	if err != nil {
		t.Fatalf("parse host AK: %v", err)
	}
	vtpmAK, err := x509.ParsePKIXPublicKey(rec.VTPMAK)
	if err != nil {
		t.Fatalf("parse vTPM AK: %v", err)
	}
	return &rec, &vtpmappraisal.Evidence{
		Tenant: rec.Tenant, Host: rec.Host, HostAK: hostAK, Binding: rec.Binding,
		VTPMAK: vtpmAK, Quote: rec.Quote, Nonce: rec.Nonce, Params: rec.Params,
		Boundary: rec.Boundary, Generation: rec.Generation,
	}
}

func TestVirtualTPMAppraisal_RecordedEvidenceAffirms(t *testing.T) {
	_, ev := load(t)
	r, err := (&vtpmappraisal.Appraiser{}).Appraise(ev)
	if err != nil {
		t.Fatalf("Appraise recorded evidence: %v", err)
	}
	if r.Status != results.TierAffirming || r.HostResult != results.TierAffirming {
		t.Fatalf("status %q host.result %q, want affirming", r.Status, r.HostResult)
	}
	if r.RootClass != vtpmappraisal.ClassHardware || r.HostClass != vtpmappraisal.ClassHardware ||
		r.Class != vtpmappraisal.ClassVirtual || r.Boundary != vtpmappraisal.BoundaryHostProcess || r.Generation == 0 {
		t.Fatalf("result fields = %+v", r)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("encode result: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	for _, k := range []string{"root.class", "vtpm.boundary", "host.class", "host.result", "vtpm.generation"} {
		if _, ok := fields[k]; !ok {
			t.Errorf("result carries no %q", k)
		}
	}
	if err := vtpmappraisal.RequireClass(r, vtpmappraisal.ClassHardware); !errors.Is(err, vtpmappraisal.ErrClassBelowPolicy) {
		t.Fatalf("hardware-class release of a vTPM result: err = %v, want ErrClassBelowPolicy", err)
	}
}

func TestVirtualTPMAppraisal_OtherHostBindingQuoteRefused(t *testing.T) {
	rec, ev := load(t)
	ev.Binding = rec.OtherBinding
	if _, err := (&vtpmappraisal.Appraiser{}).Appraise(ev); !errors.Is(err, vtpmappraisal.ErrBindingQuoteRefused) {
		t.Fatalf("err = %v, want ErrBindingQuoteRefused", err)
	}
}

func TestVirtualTPMAppraisal_NoBindingQuoteRefused(t *testing.T) {
	_, ev := load(t)
	ev.Binding = nil
	if _, err := (&vtpmappraisal.Appraiser{}).Appraise(ev); !errors.Is(err, vtpmappraisal.ErrBindingQuoteMissing) {
		t.Fatalf("err = %v, want ErrBindingQuoteMissing", err)
	}
}

// TestVirtualTPMAppraisal_Record writes testdata/recorded.json again when
// VTPM_RECORD=1.
func TestVirtualTPMAppraisal_Record(t *testing.T) {
	if os.Getenv("VTPM_RECORD") != "1" {
		t.Skip("VTPM_RECORD=1 records the evidence")
	}
	newAK := func() *appraisaltest.AttestationKey {
		// local-keygen-ok: stands in for a TPM-resident attestation key.
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate AK: %v", err)
		}
		return &appraisaltest.AttestationKey{Key: k}
	}
	der := func(ak *appraisaltest.AttestationKey) []byte {
		b, err := x509.MarshalPKIXPublicKey(&ak.Key.PublicKey)
		if err != nil {
			t.Fatalf("encode AK: %v", err)
		}
		return b
	}
	quote := func(ak *appraisaltest.AttestationKey, qualifying []byte, pcrs ...uint32) *vtpmappraisal.Quote {
		q, err := appraisaltest.SignQuote(ak, appraisaltest.PCRValues(pcrs...), qualifying)
		if err != nil {
			t.Fatalf("sign quote: %v", err)
		}
		out := &vtpmappraisal.Quote{Attest: q.Attest, Signature: q.Signature, PCRs: map[int][]byte{}}
		for i, v := range q.PCRs {
			out.PCRs[int(i)] = v
		}
		return out
	}
	host, other, vtpm := newAK(), newAK(), newAK()
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	params := []byte("SHA-512|ML-KEM-768")
	digest, err := vtpmappraisal.BindingDigest(0, params, nonce, &vtpm.Key.PublicKey)
	if err != nil {
		t.Fatalf("binding digest: %v", err)
	}
	tv := results.TrustVector{InstanceIdentity: results.ValueAffirming, Executables: results.ValueAffirming}
	rec := recorded{
		Tenant: "acme", Nonce: nonce, Params: params,
		Host: []results.Result{{
			Tenant: "acme", Layer: results.LayerBoot, Class: results.ClassTPM2,
			IssuedAt: time.Now().Unix(), ExpiresAt: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).Unix(),
			TrustVector: tv, Status: tv.Status(),
		}},
		HostAK: der(host), Binding: quote(host, digest, 0, 7), OtherBinding: quote(other, digest, 0, 7),
		VTPMAK: der(vtpm), Quote: quote(vtpm, nonce, 0, 4, 7),
		Boundary: vtpmappraisal.BoundaryHostProcess, Generation: 1,
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(recordedPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(recordedPath, append(raw, '\n'), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
}
