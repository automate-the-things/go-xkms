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

package devicereg

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/internal/devicepolicykey"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var testDigest = strings.Repeat("ab", 32)

func testPolicyKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// provision records pub as tenant's provisioned policy key in r.
func provision(t *testing.T, r *Registry, tenant string, pub ed25519.PublicKey) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RecordPolicyKey(context.Background(), devicepolicykey.ProvisioningGrant(), tenant, "", &PolicyKey{Backend: "software", KeyID: devicepolicykey.KeyCN, PublicKey: der}); err != nil {
		t.Fatal(err)
	}
}

// signer returns a ReplacePolicy sign function that signs policy for tenant
// at the next serial with priv.
func signer(priv ed25519.PrivateKey, tenant string, policy Policy) func(uint64) (*SignedPolicy, error) {
	return func(prev uint64) (*SignedPolicy, error) {
		st := &Statement{Tenant: tenant, Serial: prev + 1, IssuedAt: time.Now().UTC(), Algorithm: PolicyAlgorithmEd25519, Policy: policy}
		data, err := st.Encode()
		if err != nil {
			return nil, err
		}
		return &SignedPolicy{Statement: data, Signature: ed25519.Sign(priv, data)}, nil
	}
}

func TestPolicyAlgorithmIsACryptoAgilityName(t *testing.T) {
	if _, err := cryptoagility.Lookup(cryptoagility.KindSignature, cryptoagility.Name(PolicyAlgorithmEd25519)); err != nil {
		t.Fatalf("Lookup(%q) = %v; want a registered signature name", PolicyAlgorithmEd25519, err)
	}
}

func TestPolicyNormalize(t *testing.T) {
	got, err := (&Policy{Applications: []string{"b", "a"}, PinnedDigests: []string{testDigest}}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if got.Applications[0] != "a" || got.Applications[1] != "b" {
		t.Fatalf("Applications = %v; want sorted", got.Applications)
	}
	for name, p := range map[string]*Policy{
		"nil":             nil,
		"empty app":       {Applications: []string{""}},
		"long app":        {Applications: []string{strings.Repeat("a", maxApplicationLen+1)}},
		"upper digest":    {PinnedDigests: []string{strings.ToUpper(testDigest)}},
		"short digest":    {PinnedDigests: []string{"abcd"}},
		"duplicate app":   {Applications: []string{"a", "a"}},
		"duplicate pin":   {PinnedDigests: []string{testDigest, testDigest}},
		"too many apps":   {Applications: make([]string, maxPolicyEntries+1)},
		"too many digest": {PinnedDigests: make([]string, maxPolicyEntries+1)},
	} {
		if _, err := p.Normalize(); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: Normalize = %v; want ErrInvalidPolicy", name, err)
		}
	}
}

func TestPolicyNotFound(t *testing.T) {
	r := newTestRegistry(t)
	if _, err := r.CurrentPolicy(context.Background(), "acme"); !errors.Is(err, ErrPolicyNotFound) {
		t.Fatalf("CurrentPolicy = %v; want ErrPolicyNotFound", err)
	}
	if _, err := r.CurrentPolicy(context.Background(), ""); !errors.Is(err, ErrInvalidTenant) {
		t.Fatalf("CurrentPolicy(\"\") = %v; want ErrInvalidTenant", err)
	}
}

func TestReplacePolicyAndVerify(t *testing.T) {
	ctx := context.Background()
	r := newTestRegistry(t)
	pub, priv := testPolicyKey(t)
	provision(t, r, "acme", pub)
	first, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{AllowSecretExport: true}))
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{Applications: []string{"app"}}))
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.CurrentPolicy(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Statement) != string(second.Statement) {
		t.Fatalf("CurrentPolicy is not the exact bytes signed")
	}
	st, err := VerifyPolicy(pub, got, "acme", 1, nil)
	if err != nil || st.Serial != 2 || st.Policy.Applications[0] != "app" {
		t.Fatalf("VerifyPolicy = %+v, %v; want serial 2", st, err)
	}
	// A host that accepted serial 2 refuses serial 1.
	if _, err := VerifyPolicy(pub, first, "acme", 2, nil); !errors.Is(err, ErrPolicyRollback) {
		t.Fatalf("VerifyPolicy(lower serial) = %v; want ErrPolicyRollback", err)
	}
	// Another tenant has none.
	if _, err := r.CurrentPolicy(ctx, "other"); !errors.Is(err, ErrPolicyNotFound) {
		t.Fatalf("CurrentPolicy(other) = %v; want ErrPolicyNotFound", err)
	}
}

// A verifier whose allowed set for signed documents excludes the
// statement's algorithm refuses a statement whose signature verifies.
func TestVerifyPolicyAppliesTheAllowedSet(t *testing.T) {
	ctx := context.Background()
	r := newTestRegistry(t)
	pub, priv := testPolicyKey(t)
	provision(t, r, "acme", pub)
	signed, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPolicy(pub, signed, "acme", 0, cryptoagility.NewSet(cryptoagility.Name(PolicyAlgorithmEd25519))); err != nil {
		t.Fatalf("VerifyPolicy(Ed25519 allowed) = %v", err)
	}
	for name, allowed := range map[string]cryptoagility.Set{
		"Ed25519 excluded": cryptoagility.NewSet(cryptoagility.Name(types.SigECDSAWithSHA256)),
		"nothing allowed":  cryptoagility.NewSet(),
	} {
		if _, err := VerifyPolicy(pub, signed, "acme", 0, allowed); !errors.Is(err, ErrPolicySignature) {
			t.Errorf("%s: VerifyPolicy = %v; want ErrPolicySignature", name, err)
		}
	}
}

func TestVerifyPolicyRefusals(t *testing.T) {
	ctx := context.Background()
	r := newTestRegistry(t)
	pub, priv := testPolicyKey(t)
	otherPub, otherPriv := testPolicyKey(t)
	provision(t, r, "acme", pub)
	signed, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}))
	if err != nil {
		t.Fatal(err)
	}
	changed := &SignedPolicy{Statement: []byte(strings.Replace(string(signed.Statement), `"allow_secret_export":false`, `"allow_secret_export":true`, 1)), Signature: signed.Signature}
	if string(changed.Statement) == string(signed.Statement) {
		t.Fatal("test did not change the statement")
	}
	foreign, err := signer(otherPriv, "other", Policy{})(0)
	if err != nil {
		t.Fatal(err)
	}
	wrongAlg := &Statement{Tenant: "acme", Serial: 1, IssuedAt: time.Now(), Algorithm: "ES256"}
	wrongAlgBytes, _ := wrongAlg.Encode()
	for name, tc := range map[string]struct {
		pub    any
		signed *SignedPolicy
		want   error
	}{
		"changed byte":      {pub, changed, ErrPolicySignature},
		"other tenant key":  {otherPub, signed, ErrPolicySignature},
		"other tenant stmt": {otherPub, foreign, ErrPolicySignature},
		"nil":               {pub, nil, ErrPolicySignature},
		"not ed25519":       {"key", signed, ErrPolicySignature},
		"other algorithm":   {pub, &SignedPolicy{Statement: wrongAlgBytes, Signature: ed25519.Sign(priv, wrongAlgBytes)}, ErrPolicySignature},
		"garbage":           {pub, &SignedPolicy{Statement: []byte("{}x"), Signature: []byte{1}}, ErrInvalidPolicy},
	} {
		if _, err := VerifyPolicy(tc.pub, tc.signed, "acme", 0, nil); !errors.Is(err, tc.want) {
			t.Errorf("%s: VerifyPolicy = %v; want %v", name, err, tc.want)
		}
	}
}

func TestReplacePolicyRefusesABadStatement(t *testing.T) {
	ctx := context.Background()
	r := newTestRegistry(t)
	pub, priv := testPolicyKey(t)
	provision(t, r, "acme", pub)
	if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "other", Policy{})); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("ReplacePolicy(other tenant) = %v; want ErrInvalidPolicy", err)
	}
	same := func(uint64) (*SignedPolicy, error) { return signer(priv, "acme", Policy{})(0) }
	if _, err := r.ReplacePolicy(ctx, "acme", same); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReplacePolicy(ctx, "acme", same); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("ReplacePolicy(same serial) = %v; want ErrInvalidPolicy", err)
	}
	signErr := errors.New("sign failed")
	if _, err := r.ReplacePolicy(ctx, "acme", func(uint64) (*SignedPolicy, error) { return nil, signErr }); !errors.Is(err, signErr) {
		t.Fatalf("ReplacePolicy(sign error) = %v; want it", err)
	}
	if _, err := r.ReplacePolicy(ctx, "acme", func(uint64) (*SignedPolicy, error) { return nil, nil }); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("ReplacePolicy(nil) = %v; want ErrInvalidPolicy", err)
	}
}

// TestReplacePolicyConcurrentLeavesOne has two writers on two registries over
// one store read the same policy and write at once: one wins, the other is
// refused, and one policy with one serial remains.
func TestReplacePolicyConcurrentLeavesOne(t *testing.T) {
	ctx := context.Background()
	for _, existing := range []bool{false, true} {
		kv := qrdbsdk.NewMemoryKVStore()
		var regs [2]*Registry
		for i := range regs {
			r, err := NewRegistry(dao.NewStoreFactory(kv))
			if err != nil {
				t.Fatal(err)
			}
			regs[i] = r
		}
		pub, priv := testPolicyKey(t)
		provision(t, regs[0], "acme", pub)
		if existing {
			if _, err := regs[0].ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{})); err != nil {
				t.Fatal(err)
			}
		}
		var (
			wg    sync.WaitGroup
			errs  [2]error
			ready sync.WaitGroup
		)
		ready.Add(2)
		for i := range regs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				_, errs[i] = regs[i].ReplacePolicy(ctx, "acme", func(prev uint64) (*SignedPolicy, error) {
					// Both writers have read the same policy before either writes.
					ready.Done()
					ready.Wait()
					return signer(priv, "acme", Policy{Applications: []string{string(rune('a' + i))}})(prev)
				})
			}(i)
		}
		wg.Wait()
		won := 0
		for _, err := range errs {
			switch {
			case err == nil:
				won++
			case errors.Is(err, ErrPolicyConflict):
			default:
				t.Fatalf("existing=%v: ReplacePolicy = %v, %v; want one nil, one ErrPolicyConflict", existing, errs[0], errs[1])
			}
		}
		if won != 1 {
			t.Fatalf("existing=%v: %d writers won; want 1", existing, won)
		}
		got, err := regs[0].CurrentPolicy(ctx, "acme")
		if err != nil {
			t.Fatal(err)
		}
		st, err := VerifyPolicy(pub, got, "acme", 0, nil)
		want := uint64(1)
		if existing {
			want = 2
		}
		if err != nil || st.Serial != want {
			t.Fatalf("existing=%v: current = %+v, %v; want serial %d", existing, st, err, want)
		}
	}
}

func TestPolicyStoreFailures(t *testing.T) {
	ctx := context.Background()
	kv := newFaultKV()
	r, err := NewRegistry(dao.NewStoreFactory(kv))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv := testPolicyKey(t)
	provision(t, r, "acme", pub)
	kv.failReads = true
	var storeErr *StoreError
	if _, err := r.CurrentPolicy(ctx, "acme"); !errors.As(err, &storeErr) {
		t.Fatalf("CurrentPolicy(read fault) = %v; want StoreError", err)
	}
	if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{})); !errors.As(err, &storeErr) {
		t.Fatalf("ReplacePolicy(read fault) = %v; want StoreError", err)
	}
	kv.failReads = false
	kv.failWrites = true
	if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{})); !errors.As(err, &storeErr) {
		t.Fatalf("ReplacePolicy(write fault) = %v; want StoreError", err)
	}
}

// TestDecodeStatementStrict holds that a statement is one JSON value and
// nothing after it, with a policy present, not null, and valid.
func TestDecodeStatementStrict(t *testing.T) {
	st := &Statement{Tenant: "acme", Serial: 1, IssuedAt: time.Now().UTC(), Algorithm: PolicyAlgorithmEd25519, Policy: Policy{PinnedDigests: []string{testDigest}}}
	data, err := st.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeStatement(append(bytes.Clone(data), " \n"...)); err != nil {
		t.Fatalf("DecodeStatement(trailing white space) = %v; want nil", err)
	}
	head := `{"tenant":"acme","serial":1,"issued_at":"2026-01-01T00:00:00Z","algorithm":"Ed25519"`
	for name, in := range map[string][]byte{
		"trailing byte":       append(bytes.Clone(data), 'x'),
		"stray close brace":   append(bytes.Clone(data), '}'),
		"stray close bracket": append(bytes.Clone(data), ']'),
		"second value":        append(bytes.Clone(data), data...),
		"missing policy":      []byte(head + `}`),
		"null policy":         []byte(head + `,"policy":null}`),
		"invalid policy":      []byte(head + `,"policy":{"pinned_digests":["` + strings.ToUpper(testDigest) + `"]}}`),
		"duplicate entries":   []byte(head + `,"policy":{"applications":["a","a"]}}`),
	} {
		if _, err := DecodeStatement(in); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: DecodeStatement = %v; want ErrInvalidPolicy", name, err)
		}
	}
}

// TestPolicyKeyClaim holds that provisioning is claimed before a key is
// created: a live claim refuses another attempt (another node), a released
// claim is taken over, only the claim's holder records under it, and a
// pending claim is not a record.
func TestPolicyKeyClaim(t *testing.T) {
	ctx := context.Background()
	r := newTestRegistry(t)
	grant := devicepolicykey.ProvisioningGrant()
	pub, _ := testPolicyKey(t)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	rec := &PolicyKey{Backend: "software", KeyID: devicepolicykey.KeyCN, PublicKey: der}

	if _, err := r.ClaimPolicyKey(ctx, devicepolicykey.Grant{}, "acme", "software", devicepolicykey.KeyCN); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("ClaimPolicyKey(no grant) = %v; want ErrInvalidPolicy", err)
	}
	if _, err := r.ClaimPolicyKey(ctx, grant, "acme", "software", "signing-key"); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("ClaimPolicyKey(other name) = %v; want ErrInvalidPolicy", err)
	}
	first, err := r.ClaimPolicyKey(ctx, grant, "acme", "software", devicepolicykey.KeyCN)
	if err != nil || first == "" {
		t.Fatalf("ClaimPolicyKey = %q, %v", first, err)
	}
	if _, err := r.ProvisionedPolicyKey(ctx, "acme"); !errors.Is(err, ErrPolicyKeyNotProvisioned) {
		t.Fatalf("ProvisionedPolicyKey(pending claim) = %v; want ErrPolicyKeyNotProvisioned", err)
	}
	if _, err := r.ClaimPolicyKey(ctx, grant, "acme", "software", devicepolicykey.KeyCN); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("ClaimPolicyKey(live claim) = %v; want ErrPolicyConflict", err)
	}
	if err := r.RecordPolicyKey(ctx, grant, "acme", "", rec); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("RecordPolicyKey(unclaimed, claim pending) = %v; want ErrPolicyConflict", err)
	}
	if err := r.ReleasePolicyKeyClaim(ctx, grant, "acme", first); err != nil {
		t.Fatalf("ReleasePolicyKeyClaim = %v", err)
	}
	second, err := r.ClaimPolicyKey(ctx, grant, "acme", "software", devicepolicykey.KeyCN)
	if err != nil || second == "" || second == first {
		t.Fatalf("ClaimPolicyKey(released) = %q, %v; want a new claim", second, err)
	}
	if err := r.RecordPolicyKey(ctx, grant, "acme", first, rec); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("RecordPolicyKey(taken-over claim) = %v; want ErrPolicyConflict", err)
	}
	if err := r.ReleasePolicyKeyClaim(ctx, grant, "acme", first); err != nil {
		t.Fatalf("ReleasePolicyKeyClaim(not ours) = %v", err)
	}
	if _, err := r.ClaimPolicyKey(ctx, grant, "acme", "software", devicepolicykey.KeyCN); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("a release by a former holder freed the live claim: %v", err)
	}
	other := &PolicyKey{Backend: "other", KeyID: devicepolicykey.KeyCN, PublicKey: der}
	if err := r.RecordPolicyKey(ctx, grant, "acme", second, other); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("RecordPolicyKey(other backend than claimed) = %v; want ErrPolicyConflict", err)
	}
	if err := r.RecordPolicyKey(ctx, grant, "acme", second, rec); err != nil {
		t.Fatalf("RecordPolicyKey(claim holder) = %v", err)
	}
	got, err := r.ProvisionedPolicyKey(ctx, "acme")
	if err != nil || !bytes.Equal(got.PublicKey, der) {
		t.Fatalf("ProvisionedPolicyKey = %+v, %v; want the record", got, err)
	}
	if _, err := r.ClaimPolicyKey(ctx, grant, "acme", "software", devicepolicykey.KeyCN); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("ClaimPolicyKey(recorded) = %v; want ErrPolicyConflict", err)
	}
	if err := r.ReleasePolicyKeyClaim(ctx, grant, "acme", second); err != nil {
		t.Fatalf("ReleasePolicyKeyClaim(recorded) = %v", err)
	}
	if got, err := r.ProvisionedPolicyKey(ctx, "acme"); err != nil || !bytes.Equal(got.PublicKey, der) {
		t.Fatalf("a release after the record changed it: %+v, %v", got, err)
	}
}

// TestPolicyKeyRecord holds that a policy is written only under the
// tenant's provisioned key, recorded once, and that the committed policy
// carries the pin.
func TestPolicyKeyRecord(t *testing.T) {
	ctx := context.Background()
	r := newTestRegistry(t)
	pub, priv := testPolicyKey(t)
	_, otherPriv := testPolicyKey(t)

	if _, err := r.ProvisionedPolicyKey(ctx, "acme"); !errors.Is(err, ErrPolicyKeyNotProvisioned) {
		t.Fatalf("ProvisionedPolicyKey = %v; want ErrPolicyKeyNotProvisioned", err)
	}
	if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{})); !errors.Is(err, ErrPolicyKeyNotProvisioned) {
		t.Fatalf("ReplacePolicy(no key) = %v; want ErrPolicyKeyNotProvisioned", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	grant := devicepolicykey.ProvisioningGrant()
	for name, rec := range map[string]*PolicyKey{
		"nil":                nil,
		"no backend":         {KeyID: devicepolicykey.KeyCN, PublicKey: der},
		"no key id":          {Backend: "b", PublicKey: der},
		"not the policy key": {Backend: "b", KeyID: "signing-key", PublicKey: der},
		"garbage":            {Backend: "b", KeyID: devicepolicykey.KeyCN, PublicKey: []byte{1}},
	} {
		if err := r.RecordPolicyKey(ctx, grant, "acme", "", rec); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: RecordPolicyKey = %v; want ErrInvalidPolicy", name, err)
		}
	}
	// A caller without the provisioning grant records nothing, however
	// well-formed its record: it cannot choose the tenant's trust anchor.
	if err := r.RecordPolicyKey(ctx, devicepolicykey.Grant{}, "acme", "", &PolicyKey{Backend: "b", KeyID: devicepolicykey.KeyCN, PublicKey: der}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("RecordPolicyKey(no grant) = %v; want ErrInvalidPolicy", err)
	}
	if _, err := r.ProvisionedPolicyKey(ctx, "acme"); !errors.Is(err, ErrPolicyKeyNotProvisioned) {
		t.Fatalf("ProvisionedPolicyKey after refusals = %v; want ErrPolicyKeyNotProvisioned", err)
	}
	provision(t, r, "acme", pub)
	if err := r.RecordPolicyKey(ctx, grant, "acme", "", &PolicyKey{Backend: "other", KeyID: devicepolicykey.KeyCN, PublicKey: der}); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("RecordPolicyKey(again) = %v; want ErrPolicyConflict", err)
	}
	got, err := r.ProvisionedPolicyKey(ctx, "acme")
	if err != nil || got.Backend != "software" || got.KeyID != devicepolicykey.KeyCN || !bytes.Equal(got.PublicKey, der) {
		t.Fatalf("ProvisionedPolicyKey = %+v, %v; want the first record", got, err)
	}
	if _, err := r.CurrentPolicyKey(ctx, "acme"); !errors.Is(err, ErrPolicyNotFound) {
		t.Fatalf("CurrentPolicyKey(no policy) = %v; want ErrPolicyNotFound", err)
	}

	if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{})); err != nil {
		t.Fatal(err)
	}
	pin, err := r.CurrentPolicyKey(ctx, "acme")
	if err != nil || !bytes.Equal(pin, der) {
		t.Fatalf("CurrentPolicyKey = %x, %v; want the recorded key", pin, err)
	}
	if _, err := r.ReplacePolicy(ctx, "acme", signer(otherPriv, "acme", Policy{AllowSecretExport: true})); !errors.Is(err, ErrPolicyKeyMismatch) {
		t.Fatalf("ReplacePolicy(other key) = %v; want ErrPolicyKeyMismatch", err)
	}
	current, err := r.CurrentPolicy(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if st, err := VerifyPolicy(pub, current, "acme", 0, nil); err != nil || st.Serial != 1 || st.Policy.AllowSecretExport {
		t.Fatalf("current = %+v, %v; want serial 1 unchanged", st, err)
	}
}
