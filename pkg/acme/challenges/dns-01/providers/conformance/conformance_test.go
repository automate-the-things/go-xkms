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

package conformance_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers"
	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers/conformance"
)

const (
	testZone = "example.com."

	// faultEnv selects the fault of the provider in the child process.
	faultEnv = "XKMS_DNS_CONFORMANCE_FAULT"
)

type key struct{ name, recordType string }

// memoryProvider is a correct RecordSetProvider of one zone, but for fault.
type memoryProvider struct {
	mu    sync.Mutex
	sets  map[key]providers.RecordSet
	fault string
}

func newMemory(fault string) *memoryProvider {
	return &memoryProvider{sets: make(map[key]providers.RecordSet), fault: fault}
}

func (m *memoryProvider) checkZone(zone string) error {
	if zone != testZone && m.fault != "unknown-zone-accepted" {
		return providers.ErrZoneNotFound
	}
	return nil
}

func (m *memoryProvider) store(set providers.RecordSet) {
	set.Values = slices.Clone(set.Values)
	switch m.fault {
	case "ttl-lost":
		set.TTL = 1
	case "txt-quoted":
		if set.Type == "TXT" {
			for i, v := range set.Values {
				set.Values[i] = `"` + v + `"`
			}
		}
	case "txt-truncated":
		for i, v := range set.Values {
			set.Values[i] = v[:min(len(v), 255)]
		}
	case "one-value-kept":
		set.Values = set.Values[:1]
	}
	m.sets[key{set.Name, set.Type}] = set
}

func (m *memoryProvider) ListRecordSets(_ context.Context, zone string) ([]providers.RecordSet, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkZone(zone); err != nil {
		return nil, err
	}
	var sets []providers.RecordSet
	for k, set := range m.sets {
		if m.fault == "list-drops-type" && k.recordType == "TLSA" {
			continue
		}
		if m.fault == "name-without-dot" {
			set.Name = providers.UnFQDN(set.Name)
		}
		set.Values = slices.Clone(set.Values)
		sets = append(sets, set)
	}
	return sets, nil
}

func (m *memoryProvider) CreateRecordSet(_ context.Context, zone string, set providers.RecordSet) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkZone(zone); err != nil {
		return err
	}
	if _, ok := m.sets[key{set.Name, set.Type}]; ok && m.fault != "create-overwrites" {
		return providers.ErrRecordSetExists
	}
	m.store(set)
	return nil
}

func (m *memoryProvider) ReplaceRecordSet(_ context.Context, zone string, set providers.RecordSet) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkZone(zone); err != nil {
		return err
	}
	old, ok := m.sets[key{set.Name, set.Type}]
	if !ok && m.fault != "replace-creates" {
		return providers.ErrRecordNotFound
	}
	if m.fault == "replace-merges" {
		for _, v := range old.Values {
			if !slices.Contains(set.Values, v) {
				set.Values = append(set.Values, v)
			}
		}
	}
	m.store(set)
	return nil
}

func (m *memoryProvider) DeleteRecordSet(_ context.Context, zone, name, recordType string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkZone(zone); err != nil {
		return err
	}
	if _, ok := m.sets[key{name, recordType}]; !ok && m.fault == "delete-missing-errors" {
		return providers.ErrRecordNotFound
	}
	switch m.fault {
	case "delete-noop":
	case "delete-every-type":
		for k := range m.sets {
			if k.name == name {
				delete(m.sets, k)
			}
		}
	default:
		delete(m.sets, key{name, recordType})
	}
	return nil
}

func TestRun_MemoryProvider(t *testing.T) {
	m := newMemory("")
	operator := providers.RecordSet{Name: "www.example.com.", Type: "A", TTL: 60, Values: []string{"192.0.2.1"}}
	m.store(operator)
	t.Run("suite", func(t *testing.T) {
		conformance.Run(t, conformance.Target{
			New:  func(*testing.T) providers.RecordSetProvider { return m },
			Zone: testZone,
			Types: map[string][]string{
				"CAA": {`0 issue "ca.example.net"`, `0 issuewild ";"`},
			},
		})
	})
	if _, ok := m.sets[key{operator.Name, operator.Type}]; !ok || len(m.sets) != 1 {
		t.Fatalf("after the suite the zone holds %v, want only the operator's record set", m.sets)
	}
}

// TestRun_BrokenHelper runs the suite in the child process that
// requireSuiteFails starts.
func TestRun_BrokenHelper(t *testing.T) {
	fault := os.Getenv(faultEnv)
	target := conformance.Target{
		New:  func(*testing.T) providers.RecordSetProvider { return newMemory(fault) },
		Zone: testZone,
	}
	switch fault {
	case "":
		return
	case "target-no-new":
		target.New = nil
	case "target-nil-provider":
		target.New = func(*testing.T) providers.RecordSetProvider { return nil }
	case "target-relative-zone":
		target.Zone = "example.com"
	case "target-one-value":
		target.Types = map[string][]string{"A": {"192.0.2.1"}}
	}
	conformance.Run(t, target)
}

func TestRun_CatchesBrokenProvider(t *testing.T) {
	for fault, want := range map[string]string{
		"create-overwrites":     "CreateRecordSet on an existing set: got <nil>",
		"replace-merges":        "has values",
		"replace-creates":       "ReplaceRecordSet of a missing set: got <nil>",
		"delete-missing-errors": "DeleteRecordSet of a missing set: got dns01: record not found",
		"delete-noop":           "after its deletion",
		"delete-every-type":     "the zone lists 0 record sets _443._tcp.",
		"list-drops-type":       "TLSA, want 1",
		"name-without-dot":      "the zone lists the set as",
		"ttl-lost":              "has TTL 1, want 300",
		"txt-quoted":            "has values",
		"txt-truncated":         "has values",
		"one-value-kept":        "has values",
		"unknown-zone-accepted": "CreateRecordSet in an unknown zone: got <nil>",
		"target-no-new":         "Target.New is required",
		"target-nil-provider":   "Target.New returned a nil provider",
		"target-relative-zone":  "is not a fully qualified zone name",
		"target-one-value":      "needs two different values",
	} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			requireSuiteFails(t, fault, want)
		})
	}
}

// requireSuiteFails runs the suite against the faulty provider in a child
// process and requires that it fails with want in its output.
func requireSuiteFails(t *testing.T, fault, want string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRun_BrokenHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), faultEnv+"="+fault)
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("suite against %s: want a failing exit, got err=%v\n%s", fault, err, out)
	}
	if !strings.Contains(string(out), want) {
		t.Fatalf("suite against %s: output lacks %q:\n%s", fault, want, out)
	}
}
