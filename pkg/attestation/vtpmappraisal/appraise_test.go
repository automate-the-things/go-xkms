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

package vtpmappraisal

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
)

var testNow = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func newAK(t *testing.T) *appraisaltest.AttestationKey {
	t.Helper()
	// local-keygen-ok: stands in for a TPM-resident attestation key.
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate AK: %v", err)
	}
	return &appraisaltest.AttestationKey{Key: k}
}

func signQuote(t *testing.T, ak *appraisaltest.AttestationKey, qualifying []byte, pcrs ...uint32) *Quote {
	t.Helper()
	q, err := appraisaltest.SignQuote(ak, appraisaltest.PCRValues(pcrs...), qualifying)
	if err != nil {
		t.Fatalf("sign quote: %v", err)
	}
	out := &Quote{Attest: q.Attest, Signature: q.Signature, PCRs: map[int][]byte{}}
	for i, v := range q.PCRs {
		out.PCRs[int(i)] = v
	}
	return out
}

func hostResult(tenant string, v results.Value) results.Result {
	tv := results.TrustVector{InstanceIdentity: v, Executables: v}
	return results.Result{
		Tenant: tenant, Layer: results.LayerBoot, Class: results.ClassTPM2,
		ExpiresAt: testNow.Add(time.Hour).Unix(), TrustVector: tv, Status: tv.Status(),
	}
}

type world struct {
	hostAK, otherHostAK, vtpmAK *appraisaltest.AttestationKey
	ev                          *Evidence
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{hostAK: newAK(t), otherHostAK: newAK(t), vtpmAK: newAK(t)}
	nonce := []byte("0123456789abcdef0123456789abcdef")
	params := []byte("SHA-512|ML-KEM-768")
	digest, err := BindingDigest(0, params, nonce, &w.vtpmAK.Key.PublicKey)
	if err != nil {
		t.Fatalf("binding digest: %v", err)
	}
	w.ev = &Evidence{
		Tenant:     "acme",
		Host:       []results.Result{hostResult("acme", results.ValueAffirming)},
		HostAK:     &w.hostAK.Key.PublicKey,
		Binding:    signQuote(t, w.hostAK, digest, 0, 7),
		VTPMAK:     &w.vtpmAK.Key.PublicKey,
		Quote:      signQuote(t, w.vtpmAK, nonce, 0, 4, 7),
		Nonce:      nonce,
		Params:     params,
		Boundary:   BoundaryHostProcess,
		Generation: 3,
	}
	return w
}

func appraiser() *Appraiser { return &Appraiser{Now: func() time.Time { return testNow }} }

func TestAppraise_AffirmsBoundVTPM(t *testing.T) {
	w := newWorld(t)
	r, err := appraiser().Appraise(w.ev)
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	want := Result{
		Tenant: "acme", AppraisedAt: testNow, Class: ClassVirtual, Status: results.TierAffirming,
		TrustVector: results.TrustVector{InstanceIdentity: results.ValueAffirming},
		RootClass:   ClassHardware, Boundary: BoundaryHostProcess, HostClass: ClassHardware,
		HostResult: results.TierAffirming, Generation: 3,
	}
	if *r != want {
		t.Fatalf("result = %+v, want %+v", *r, want)
	}
}

func TestAppraise_NeverAboveItsHost(t *testing.T) {
	w := newWorld(t)
	w.ev.Host = append(w.ev.Host, hostResult("acme", results.ValueWarning))
	r, err := appraiser().Appraise(w.ev)
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if r.Status != results.TierWarning || r.HostResult != results.TierWarning {
		t.Fatalf("status %q host.result %q, want warning for both", r.Status, r.HostResult)
	}
	if classRank(r.Class) > classRank(r.HostClass) {
		t.Fatalf("class %q above host class %q", r.Class, r.HostClass)
	}
}

func TestAppraise_Refusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, w *world)
		want   error
	}{
		{"no evidence host", func(t *testing.T, w *world) { w.ev.Host = nil }, ErrHostResultMissing},
		{"host of another tenant", func(t *testing.T, w *world) {
			w.ev.Host = []results.Result{hostResult("other", results.ValueAffirming)}
		}, ErrHostResultRefused},
		{"no tenant", func(t *testing.T, w *world) { w.ev.Tenant = "" }, ErrHostResultRefused},
		{"host result expired", func(t *testing.T, w *world) { w.ev.Host[0].ExpiresAt = testNow.Unix() }, ErrHostResultRefused},
		{"host result without expiry", func(t *testing.T, w *world) { w.ev.Host[0].ExpiresAt = 0 }, ErrHostResultRefused},
		{"host contraindicated", func(t *testing.T, w *world) {
			w.ev.Host = []results.Result{hostResult("acme", results.ValueContraindicated)}
		}, ErrHostResultRefused},
		{"host makes no claim", func(t *testing.T, w *world) {
			w.ev.Host = []results.Result{hostResult("acme", results.ValueNoClaim)}
		}, ErrHostResultRefused},
		{"host status not its vector's", func(t *testing.T, w *world) {
			w.ev.Host[0].TrustVector.Hardware = results.ValueContraindicated
		}, ErrHostResultRefused},
		{"host class unknown", func(t *testing.T, w *world) { w.ev.Host[0].Class = "vtpm" }, ErrHostResultRefused},
		{"host classes disagree", func(t *testing.T, w *world) {
			r := hostResult("acme", results.ValueAffirming)
			r.Class = results.ClassAndroidKeyAttestation
			w.ev.Host = append(w.ev.Host, r)
		}, ErrHostResultRefused},
		{"no binding quote", func(t *testing.T, w *world) { w.ev.Binding = nil }, ErrBindingQuoteMissing},
		{"another host's binding quote", func(t *testing.T, w *world) {
			d, _ := BindingDigest(0, w.ev.Params, w.ev.Nonce, w.ev.VTPMAK)
			w.ev.Binding = signQuote(t, w.otherHostAK, d, 0, 7)
		}, ErrBindingQuoteRefused},
		{"binding quote of another vTPM key", func(t *testing.T, w *world) {
			d, _ := BindingDigest(0, w.ev.Params, w.ev.Nonce, &w.otherHostAK.Key.PublicKey)
			w.ev.Binding = signQuote(t, w.hostAK, d, 0, 7)
		}, ErrBindingQuoteRefused},
		{"binding quote over the bare nonce", func(t *testing.T, w *world) {
			w.ev.Binding = signQuote(t, w.hostAK, w.ev.Nonce, 0, 7)
		}, ErrBindingQuoteRefused},
		{"changed params", func(t *testing.T, w *world) { w.ev.Params = []byte("SHA-384") }, ErrBindingQuoteRefused},
		{"no host AK", func(t *testing.T, w *world) { w.ev.HostAK = nil }, ErrBindingQuoteRefused},
		{"no vTPM AK", func(t *testing.T, w *world) { w.ev.VTPMAK = nil }, ErrBindingQuoteRefused},
		{"unavailable hash", func(t *testing.T, w *world) { w.ev.Hash = crypto.MD4 }, ErrBindingQuoteRefused},
		{"no VM quote", func(t *testing.T, w *world) { w.ev.Quote = nil }, ErrVMQuoteRefused},
		{"VM quote by another key", func(t *testing.T, w *world) {
			w.ev.Quote = signQuote(t, w.hostAK, w.ev.Nonce, 0, 4, 7)
		}, ErrVMQuoteRefused},
		{"VM quote over a stale nonce", func(t *testing.T, w *world) {
			w.ev.Quote = signQuote(t, w.vtpmAK, []byte("stale"), 0, 4, 7)
		}, ErrVMQuoteRefused},
		{"VM quote PCRs altered", func(t *testing.T, w *world) { w.ev.Quote.PCRs[4] = make([]byte, 32) }, ErrVMQuoteRefused},
		{"no boundary", func(t *testing.T, w *world) { w.ev.Boundary = "" }, ErrBoundaryUnknown},
		{"unknown boundary", func(t *testing.T, w *world) { w.ev.Boundary = "cloud" }, ErrBoundaryUnknown},
		{"no generation", func(t *testing.T, w *world) { w.ev.Generation = 0 }, ErrGenerationMissing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			tc.mutate(t, w)
			r, err := appraiser().Appraise(w.ev)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if r != nil {
				t.Fatalf("refused appraisal returned a result: %+v", r)
			}
		})
	}
}

func TestAppraise_NilEvidence(t *testing.T) {
	if _, err := appraiser().Appraise(nil); !errors.Is(err, ErrHostResultMissing) {
		t.Fatalf("err = %v, want ErrHostResultMissing", err)
	}
}

func TestRequireClass(t *testing.T) {
	w := newWorld(t)
	r, err := appraiser().Appraise(w.ev)
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if err := RequireClass(r, ClassVirtual); err != nil {
		t.Fatalf("virtual policy refused a virtual result: %v", err)
	}
	if err := RequireClass(r, ClassHardware); !errors.Is(err, ErrClassBelowPolicy) {
		t.Fatalf("hardware policy: err = %v, want ErrClassBelowPolicy", err)
	}
	if err := RequireClass(r, "platinum"); !errors.Is(err, ErrClassBelowPolicy) {
		t.Fatalf("unknown policy class: err = %v, want ErrClassBelowPolicy", err)
	}
	if err := RequireClass(nil, ClassVirtual); !errors.Is(err, ErrClassBelowPolicy) {
		t.Fatalf("nil result: err = %v, want ErrClassBelowPolicy", err)
	}
	unknown := *r
	unknown.Class = ""
	if err := RequireClass(&unknown, ClassVirtual); !errors.Is(err, ErrClassBelowPolicy) {
		t.Fatalf("unknown result class: err = %v, want ErrClassBelowPolicy", err)
	}
	refused := *r
	refused.Status = results.TierContraindicated
	if err := RequireClass(&refused, ClassVirtual); !errors.Is(err, ErrClassBelowPolicy) {
		t.Fatalf("contraindicated result: err = %v, want ErrClassBelowPolicy", err)
	}
}
