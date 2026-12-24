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
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	if err := r.RecordPolicyKey(context.Background(), devicepolicykey.ProvisioningGrant(), tenant, &PolicyKey{Backend: "software", KeyID: devicepolicykey.KeyCN, PublicKey: der}); err != nil {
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

// policyEvent is the audit event a test's writer encodes.
type policyEvent struct {
	Subject string `json:"subject"`
	Serial  uint64 `json:"serial"`
	Phase   string `json:"phase"`
}

// testEvent returns a ReplacePolicy newEvent function for subject's writes.
func testEvent(subject string) func(*Statement, []byte, string) ([]byte, error) {
	return func(st *Statement, _ []byte, phase string) ([]byte, error) {
		return json.Marshal(policyEvent{Subject: subject, Serial: st.Serial, Phase: phase})
	}
}

// discardEvent is a ReplacePolicy emitAudit function that accepts any event.
func discardEvent(context.Context, []byte) error { return nil }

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
	first, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{AllowSecretExport: true}), testEvent("admin"), discardEvent)
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{Applications: []string{"app"}}), testEvent("admin"), discardEvent)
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
	signed, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("admin"), discardEvent)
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
	signed, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("admin"), discardEvent)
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
	if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "other", Policy{}), testEvent("admin"), discardEvent); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("ReplacePolicy(other tenant) = %v; want ErrInvalidPolicy", err)
	}
	same := func(uint64) (*SignedPolicy, error) { return signer(priv, "acme", Policy{})(0) }
	if _, err := r.ReplacePolicy(ctx, "acme", same, testEvent("admin"), discardEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReplacePolicy(ctx, "acme", same, testEvent("admin"), discardEvent); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("ReplacePolicy(same serial) = %v; want ErrInvalidPolicy", err)
	}
	signErr := errors.New("sign failed")
	if _, err := r.ReplacePolicy(ctx, "acme", func(uint64) (*SignedPolicy, error) { return nil, signErr }, testEvent("admin"), discardEvent); !errors.Is(err, signErr) {
		t.Fatalf("ReplacePolicy(sign error) = %v; want it", err)
	}
	if _, err := r.ReplacePolicy(ctx, "acme", func(uint64) (*SignedPolicy, error) { return nil, nil }, testEvent("admin"), discardEvent); !errors.Is(err, ErrInvalidPolicy) {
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
			if _, err := regs[0].ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("admin"), discardEvent); err != nil {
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
				}, testEvent("admin"), discardEvent)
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
	if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("admin"), discardEvent); !errors.As(err, &storeErr) {
		t.Fatalf("ReplacePolicy(read fault) = %v; want StoreError", err)
	}
	kv.failReads = false
	kv.failWrites = true
	if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("admin"), discardEvent); !errors.As(err, &storeErr) {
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
	if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("admin"), discardEvent); !errors.Is(err, ErrPolicyKeyNotProvisioned) {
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
		if err := r.RecordPolicyKey(ctx, grant, "acme", rec); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: RecordPolicyKey = %v; want ErrInvalidPolicy", name, err)
		}
	}
	// A caller without the provisioning grant records nothing, however
	// well-formed its record: it cannot choose the tenant's trust anchor.
	if err := r.RecordPolicyKey(ctx, devicepolicykey.Grant{}, "acme", &PolicyKey{Backend: "b", KeyID: devicepolicykey.KeyCN, PublicKey: der}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("RecordPolicyKey(no grant) = %v; want ErrInvalidPolicy", err)
	}
	if _, err := r.ProvisionedPolicyKey(ctx, "acme"); !errors.Is(err, ErrPolicyKeyNotProvisioned) {
		t.Fatalf("ProvisionedPolicyKey after refusals = %v; want ErrPolicyKeyNotProvisioned", err)
	}
	provision(t, r, "acme", pub)
	if err := r.RecordPolicyKey(ctx, grant, "acme", &PolicyKey{Backend: "other", KeyID: devicepolicykey.KeyCN, PublicKey: der}); !errors.Is(err, ErrPolicyConflict) {
		t.Fatalf("RecordPolicyKey(again) = %v; want ErrPolicyConflict", err)
	}
	got, err := r.ProvisionedPolicyKey(ctx, "acme")
	if err != nil || got.Backend != "software" || got.KeyID != devicepolicykey.KeyCN || !bytes.Equal(got.PublicKey, der) {
		t.Fatalf("ProvisionedPolicyKey = %+v, %v; want the first record", got, err)
	}
	if _, err := r.CurrentPolicyKey(ctx, "acme"); !errors.Is(err, ErrPolicyNotFound) {
		t.Fatalf("CurrentPolicyKey(no policy) = %v; want ErrPolicyNotFound", err)
	}

	if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("admin"), discardEvent); err != nil {
		t.Fatal(err)
	}
	pin, err := r.CurrentPolicyKey(ctx, "acme")
	if err != nil || !bytes.Equal(pin, der) {
		t.Fatalf("CurrentPolicyKey = %x, %v; want the recorded key", pin, err)
	}
	if _, err := r.ReplacePolicy(ctx, "acme", signer(otherPriv, "acme", Policy{AllowSecretExport: true}), testEvent("admin"), discardEvent); !errors.Is(err, ErrPolicyKeyMismatch) {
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

// hookKV is a memory KV store that runs a hook once around the next write of
// a policy with a pending commit event: before it, or after it was stored.
type hookKV struct {
	*qrdbsdk.MemoryKVStore
	before, after func()
}

func (h *hookKV) around(value []byte, write func() (bool, error)) (bool, error) {
	if !bytes.Contains(value, []byte(`"pending_commit"`)) {
		return write()
	}
	if before := h.before; before != nil {
		h.before = nil
		before()
	}
	won, err := write()
	if after := h.after; won && after != nil {
		h.after = nil
		after()
	}
	return won, err
}

func (h *hookKV) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	return h.around(value, func() (bool, error) { return h.MemoryKVStore.PutIfAbsent(ctx, key, value) })
}

func (h *hookKV) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	return h.around(next, func() (bool, error) { return h.MemoryKVStore.CompareAndSwap(ctx, key, expected, next) })
}

// eventLog records the events its emit accepts.
type eventLog struct {
	mu     sync.Mutex
	events []policyEvent
}

func (l *eventLog) emit(_ context.Context, data []byte) error {
	var ev policyEvent
	if err := json.Unmarshal(data, &ev); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, ev)
	return nil
}

// hookedRegistry returns a registry over a hookKV, with tenant acme's policy
// key provisioned.
func hookedRegistry(t *testing.T) (*Registry, *hookKV, ed25519.PrivateKey) {
	t.Helper()
	kv := &hookKV{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	r, err := NewRegistry(dao.NewStoreFactory(kv))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv := testPolicyKey(t)
	provision(t, r, "acme", pub)
	return r, kv, priv
}

// storedPolicy returns acme's stored policy.
func storedPolicy(t *testing.T, r *Registry) *policyEntity {
	t.Helper()
	stored, found, err := r.loadPolicy(context.Background(), "acme")
	if err != nil || !found {
		t.Fatalf("loadPolicy = %v, %v; want a policy", found, err)
	}
	return stored
}

// setLease rewrites the lease of acme's pending commit event, as another
// writer does that claims it.
func setLease(t *testing.T, r *Registry, until time.Time) {
	t.Helper()
	stored := storedPolicy(t, r)
	next := *stored
	next.PendingCommit = &policyCommit{Event: stored.PendingCommit.Event, LeaseUntil: until}
	won, err := r.policies.CompareAndSwap(context.Background(), stored, &next)
	if err != nil || !won {
		t.Fatalf("CompareAndSwap = %v, %v; want the lease written", won, err)
	}
}

// TestReplacePolicySecondWriterBeforeDelivery holds that a writer whose
// policy was stored succeeds and delivers its own commit event when a second
// writer runs before the delivery, and that the second is refused.
func TestReplacePolicySecondWriterBeforeDelivery(t *testing.T) {
	ctx := context.Background()
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing=%v", existing), func(t *testing.T) {
			r, kv, priv := hookedRegistry(t)
			serial := uint64(1)
			if existing {
				if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("admin"), discardEvent); err != nil {
					t.Fatal(err)
				}
				serial = 2
			}
			var (
				log       eventLog
				secondErr error
				emitting  = make(chan struct{})
				release   = make(chan struct{})
				done      = make(chan struct{})
				once      sync.Once
			)
			kv.after = func() {
				go func() {
					defer close(done)
					_, secondErr = r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("bob"), func(ctx context.Context, data []byte) error {
						once.Do(func() { close(emitting) })
						<-release
						return log.emit(ctx, data)
					})
				}()
				// The first writer goes on once the second is refused or is
				// delivering an event it claimed.
				select {
				case <-emitting:
				case <-done:
				}
			}
			_, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("alice"), log.emit)
			close(release)
			<-done
			if err != nil {
				t.Errorf("first ReplacePolicy = %v; want nil", err)
			}
			if !errors.Is(secondErr, ErrPolicyConflict) {
				t.Errorf("second ReplacePolicy = %v; want ErrPolicyConflict", secondErr)
			}
			want := []policyEvent{{"alice", serial, policyPhaseAttempt}, {"alice", serial, policyPhaseCommit}}
			if !slices.Equal(log.events, want) {
				t.Errorf("events = %+v; want %+v", log.events, want)
			}
			if stored := storedPolicy(t, r); stored.Serial != serial || stored.PendingCommit != nil {
				t.Errorf("stored serial %d, pending %v; want serial %d, none pending", stored.Serial, stored.PendingCommit, serial)
			}
		})
	}
}

// TestReplacePolicyCallerGoneAfterStore holds that a caller who goes away
// after the store changes neither the delivery of the commit event, which has
// a deadline of its own, nor the write that finishes it.
func TestReplacePolicyCallerGoneAfterStore(t *testing.T) {
	for _, during := range []string{"store", "delivery"} {
		t.Run("canceled after "+during, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r, kv, priv := hookedRegistry(t)
			if during == "store" {
				kv.after = cancel
			}
			var log eventLog
			emit := func(ectx context.Context, data []byte) error {
				if err := ectx.Err(); err != nil {
					return err
				}
				if err := log.emit(ectx, data); err != nil {
					return err
				}
				if len(log.events) == 2 {
					if _, ok := ectx.Deadline(); !ok {
						t.Error("the commit event is delivered without a deadline")
					}
					cancel()
				}
				return nil
			}
			if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("alice"), emit); err != nil {
				t.Errorf("ReplacePolicy = %v; want nil", err)
			}
			want := []policyEvent{{"alice", 1, policyPhaseAttempt}, {"alice", 1, policyPhaseCommit}}
			if !slices.Equal(log.events, want) {
				t.Errorf("events = %+v; want %+v", log.events, want)
			}
			if stored := storedPolicy(t, r); stored.PendingCommit != nil {
				t.Error("the delivered commit event is still pending")
			}
		})
	}
}

// TestReplacePolicyAfterStoreIsNoConflict holds that a write whose policy is
// live never answers ErrPolicyConflict, whatever becomes of its commit event,
// and that an error it does answer says that the policy is committed.
func TestReplacePolicyAfterStoreIsNoConflict(t *testing.T) {
	sinkErr := errors.New("sink down")
	var storeErr *StoreError
	for name, tc := range map[string]struct {
		onCommit func(t *testing.T, r *Registry, kv *faultKV) error
		check    func(error) bool
	}{
		"another writer took the event over": {
			func(t *testing.T, r *Registry, _ *faultKV) error {
				setLease(t, r, time.Now().Add(time.Hour))
				return nil
			},
			func(err error) bool { return err == nil },
		},
		"the sink refuses the event": {
			func(*testing.T, *Registry, *faultKV) error { return sinkErr },
			func(err error) bool { return errors.Is(err, sinkErr) },
		},
		"the sink refuses it and another writer took it over": {
			func(t *testing.T, r *Registry, _ *faultKV) error {
				setLease(t, r, time.Now().Add(time.Hour))
				return sinkErr
			},
			func(err error) bool { return errors.Is(err, sinkErr) },
		},
		"the sink answers a conflict": {
			func(*testing.T, *Registry, *faultKV) error { return ErrPolicyConflict },
			func(err error) bool { return err != nil && strings.Contains(err.Error(), ErrPolicyConflict.Error()) },
		},
		"the sink answers a wrapped conflict": {
			func(*testing.T, *Registry, *faultKV) error { return fmt.Errorf("sink: %w", ErrPolicyConflict) },
			func(err error) bool {
				return err != nil && strings.Contains(err.Error(), "sink: "+ErrPolicyConflict.Error())
			},
		},
		"the sink answers a conflict and another cause, and the finishing write fails": {
			func(_ *testing.T, _ *Registry, kv *faultKV) error {
				kv.failWrites = true
				return fmt.Errorf("%w: %w", ErrPolicyConflict, sinkErr)
			},
			func(err error) bool {
				return errors.Is(err, sinkErr) && errors.As(err, &storeErr) && errors.Is(err, storeErr.Err)
			},
		},
		"the finishing write fails": {
			func(_ *testing.T, _ *Registry, kv *faultKV) error { kv.failWrites = true; return nil },
			func(err error) bool { return errors.As(err, &storeErr) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			kv := newFaultKV()
			r, err := NewRegistry(dao.NewStoreFactory(kv))
			if err != nil {
				t.Fatal(err)
			}
			pub, priv := testPolicyKey(t)
			provision(t, r, "acme", pub)
			_, err = r.ReplacePolicy(context.Background(), "acme", signer(priv, "acme", Policy{}), testEvent("alice"), func(_ context.Context, data []byte) error {
				if bytes.Contains(data, []byte(policyPhaseCommit)) {
					return tc.onCommit(t, r, kv)
				}
				return nil
			})
			if !tc.check(err) || errors.Is(err, ErrPolicyConflict) {
				t.Errorf("ReplacePolicy = %v", err)
			}
			if err != nil && !strings.Contains(err.Error(), `policy of tenant "acme" serial 1 is committed`) {
				t.Errorf("ReplacePolicy = %v; want it to say that the policy is committed", err)
			}
			if stored := storedPolicy(t, r); stored.Serial != 1 {
				t.Errorf("stored serial %d; want 1", stored.Serial)
			}
		})
	}
}

// TestReplacePolicyPendingCommit has bob replace a policy whose commit event,
// alice's, is still pending: it is delivered as alice's before bob's write,
// or bob's write is refused and stores nothing.
func TestReplacePolicyPendingCommit(t *testing.T) {
	ctx := context.Background()
	sinkErr := errors.New("sink down")
	recovered := policyEvent{"alice", 1, policyPhaseCommit}
	replaced := []policyEvent{recovered, {"bob", 2, policyPhaseAttempt}, {"bob", 2, policyPhaseCommit}}
	for name, tc := range map[string]struct {
		lease time.Duration // from now; 0 is no lease
		// beforeClaim runs before bob's claim is written, onEmit when bob's
		// emitter has taken an event.
		beforeClaim func(t *testing.T, r *Registry)
		onEmit      func(t *testing.T, r *Registry) error
		noEvent     bool
		noEmitter   bool
		wantErr     error
		wantEvents  []policyEvent
	}{
		"no lease":                    {wantEvents: replaced},
		"an expired lease":            {lease: -time.Second, wantEvents: replaced},
		"a live lease":                {lease: time.Hour, wantErr: ErrPolicyConflict},
		"a nil emitter":               {noEmitter: true, wantErr: ErrInvalidPolicy},
		"a nil event encoder":         {noEvent: true, wantErr: ErrInvalidPolicy},
		"a second emitter that fails": {onEmit: func(*testing.T, *Registry) error { return sinkErr }, wantErr: sinkErr, wantEvents: []policyEvent{recovered}},
		"a lost claim": {
			beforeClaim: func(t *testing.T, r *Registry) { setLease(t, r, time.Now().Add(time.Hour)) },
			wantErr:     ErrPolicyConflict,
		},
		"a lost finish": {
			onEmit:     func(t *testing.T, r *Registry) error { setLease(t, r, time.Now().Add(time.Hour)); return nil },
			wantErr:    ErrPolicyConflict,
			wantEvents: []policyEvent{recovered},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, kv, priv := hookedRegistry(t)
			if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("alice"), func(_ context.Context, data []byte) error {
				if bytes.Contains(data, []byte(policyPhaseCommit)) {
					return sinkErr
				}
				return nil
			}); !errors.Is(err, sinkErr) {
				t.Fatalf("first ReplacePolicy = %v; want the sink's error", err)
			}
			if tc.lease != 0 {
				setLease(t, r, time.Now().Add(tc.lease))
			}
			if tc.beforeClaim != nil {
				kv.before = func() { tc.beforeClaim(t, r) }
			}
			var log eventLog
			newEvent, emit := testEvent("bob"), func(ctx context.Context, data []byte) error {
				if err := log.emit(ctx, data); err != nil || tc.onEmit == nil {
					return err
				}
				return tc.onEmit(t, r)
			}
			if tc.noEvent {
				newEvent = nil
			}
			if tc.noEmitter {
				emit = nil
			}
			if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), newEvent, emit); !errors.Is(err, tc.wantErr) {
				t.Errorf("ReplacePolicy = %v; want %v", err, tc.wantErr)
			}
			if !slices.Equal(log.events, tc.wantEvents) {
				t.Errorf("events = %+v; want %+v", log.events, tc.wantEvents)
			}
			stored := storedPolicy(t, r)
			if tc.wantErr == nil {
				if stored.Serial != 2 || stored.PendingCommit != nil {
					t.Errorf("stored serial %d, pending %v; want serial 2, none pending", stored.Serial, stored.PendingCommit)
				}
			} else if stored.Serial != 1 || stored.PendingCommit == nil {
				t.Errorf("stored serial %d, pending %v; want serial 1, its event pending", stored.Serial, stored.PendingCommit)
			}
		})
	}
}

// TestReplacePolicyPendingCommitWithoutUsableKey has bob replace a policy
// whose commit event, alice's, is still pending when the tenant's key record
// is gone or malformed: the event is delivered once, however often bob
// retries, and his write is refused and stores nothing.
func TestReplacePolicyPendingCommitWithoutUsableKey(t *testing.T) {
	ctx := context.Background()
	sinkErr := errors.New("sink down")
	for name, tc := range map[string]struct {
		spoil   func(r *Registry, rec *policyKeyEntity) error
		wantErr error
	}{
		"the record is missing": {
			func(r *Registry, rec *policyKeyEntity) error { return r.policyKeys.Delete(ctx, rec) },
			ErrPolicyKeyNotProvisioned,
		},
		"the recorded public key is malformed": {
			func(r *Registry, rec *policyKeyEntity) error {
				rec.Record.PublicKey = []byte{1}
				return r.policyKeys.Save(ctx, rec)
			},
			ErrInvalidPolicy,
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, _, priv := hookedRegistry(t)
			if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{}), testEvent("alice"), func(_ context.Context, data []byte) error {
				if bytes.Contains(data, []byte(policyPhaseCommit)) {
					return sinkErr
				}
				return nil
			}); !errors.Is(err, sinkErr) {
				t.Fatalf("first ReplacePolicy = %v; want the sink's error", err)
			}
			before := storedPolicy(t, r)
			natural, err := policyKeyRecordKey("acme")
			if err != nil {
				t.Fatal(err)
			}
			rec, err := r.policyKeys.GetByNaturalKey(ctx, natural)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.spoil(r, rec); err != nil {
				t.Fatal(err)
			}

			var log eventLog
			for range 2 {
				if _, err := r.ReplacePolicy(ctx, "acme", signer(priv, "acme", Policy{AllowSecretExport: true}), testEvent("bob"), log.emit); !errors.Is(err, tc.wantErr) {
					t.Errorf("ReplacePolicy = %v; want %v", err, tc.wantErr)
				}
			}
			if want := []policyEvent{{"alice", 1, policyPhaseCommit}}; !slices.Equal(log.events, want) {
				t.Errorf("events = %+v; want %+v", log.events, want)
			}
			after := storedPolicy(t, r)
			if after.Serial != 1 || !bytes.Equal(after.Signed.Statement, before.Signed.Statement) ||
				!bytes.Equal(after.Signed.Signature, before.Signed.Signature) || !bytes.Equal(after.PublicKey, before.PublicKey) {
				t.Errorf("stored policy = %+v; want %+v", after, before)
			}
			if after.PendingCommit != nil {
				t.Error("the delivered commit event is still pending")
			}
		})
	}
}
