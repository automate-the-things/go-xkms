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

package buildgates

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// unshardedSuites names every integration-test-* target no CI shard runs, with
// the reason (#3987). A new suite goes into a shard; it comes here only when it
// cannot run there. notYet marks the gaps left: no obstacle is known, and
// nobody has measured the suite against a shard's time.
var unshardedSuites = map[string]string{
	"integration-test-acme-tpm":                 notYet,
	"integration-test-acmeadmin":                notYet,
	"integration-test-api":                      apiSubset,
	"integration-test-api-all":                  apiSubset,
	"integration-test-api-down":                 helper,
	"integration-test-api-frost":                apiSubset,
	"integration-test-api-grpc":                 apiSubset,
	"integration-test-api-kill":                 helper,
	"integration-test-api-logs":                 helper,
	"integration-test-api-mcp":                  apiSubset,
	"integration-test-api-parity":               apiSubset,
	"integration-test-api-quic":                 apiSubset,
	"integration-test-api-rest":                 apiSubset,
	"integration-test-api-unix":                 apiSubset,
	"integration-test-api-up":                   helper,
	"integration-test-cca-evidence":             notYet,
	"integration-test-cli-local":                apiSubset,
	"integration-test-cloud-all":                realCloud,
	"integration-test-cloud-aws":                realCloud,
	"integration-test-cloud-azure":              realCloud,
	"integration-test-cloud-gcp":                realCloud,
	"integration-test-cluster":                  notYet,
	"integration-test-clusterca":                notYet,
	"integration-test-dispersal-key-provider":   notYet,
	"integration-test-feature":                  "runs the suite of FEATURE, not one of its own",
	"integration-test-fido2-cli":                fido2Subset,
	"integration-test-fido2-hardware":           device,
	"integration-test-fido2-multiprotocol":      fido2Subset,
	"integration-test-fido2-webauthn":           notYet,
	"integration-test-gpu-evidence":             notYet,
	"integration-test-hw-storage-pkcs11":        device,
	"integration-test-hw-storage-tpm2":          device,
	"integration-test-local-api":                apiSubset,
	"integration-test-logins":                   notYet,
	"integration-test-logins-quicbaas":          notYet,
	"integration-test-kms-key-state":            needsShard,
	"integration-test-luks-key-release":         notYet,
	"integration-test-nitrokey-all":             device,
	"integration-test-oidc-credentials":         notYet,
	"integration-test-peergate":                 notYet,
	"integration-test-pkcs11-android-signing":   needsShard,
	"integration-test-pkcs11-fips":              notYet,
	"integration-test-pkcs11-fips-enforcement":  notYet,
	"integration-test-pkcs11-module-compat":     notYet,
	"integration-test-pkcs11-module-grpc":       moduleSubset,
	"integration-test-pkcs11-module-unix":       moduleSubset,
	"integration-test-pkcs11-nitrokey":          device,
	"integration-test-pkcs11-openssl4":          notYet,
	"integration-test-public-surface-stability": needsShard,
	"integration-test-rand-all":                 notYet,
	"integration-test-rand-hardware":            notYet,
	"integration-test-sdk-go-remote":            needsShard,
	"integration-test-ssh-backends":             notYet,
	"integration-test-ssh-backends-cloud-real":  realCloud,
	"integration-test-symmetric":                notYet,
	"integration-test-threshold-ca":             notYet,
	"integration-test-trust-root-list-sync":     notYet,
	"integration-test-trust-roots":              notYet,
	"integration-test-yubikey":                  device,
}

// The reasons the entries of unshardedSuites share.
const (
	apiSubset    = "integration-test-cli runs the same package whole"
	fido2Subset  = "integration-test-fido2 runs the same package whole"
	moduleSubset = "integration-test-pkcs11-module runs the same package whole"
	helper       = "handles the API stack's containers, runs no test"
	device       = "needs a physical device"
	realCloud    = "needs a real cloud account, and costs money"
	needsShard   = "goes in a new shard 11, which needs its group in ci.yml and nightly.yml"
	notYet       = "in no shard yet, its time and images are not measured"
)

var integrationSuiteRule = regexp.MustCompile(`(?m)^(integration-test-[A-Za-z0-9_-]+)[ \t]*:(?:[^=\n][^\n]*)?$`)

// unshardedSuiteProblems reports each integration-test-* target of mk that no
// shard runs and exempt does not explain, and each entry of exempt that is
// stale. An aggregate whose suites all run in a shard is covered by them.
func unshardedSuiteProblems(mk string, exempt map[string]string) []string {
	memo := map[string][]string{}
	suites := func(s string) []string {
		if _, ok := memo[s]; !ok {
			memo[s], _ = integrationSuites(mk, s)
		}
		return memo[s]
	}
	covered := map[string]bool{}
	var run func(s string)
	run = func(s string) {
		if covered[s] {
			return
		}
		covered[s] = true
		for _, x := range suites(s) {
			run(x)
		}
	}
	for _, m := range integrationShardRule.FindAllStringSubmatch(mk, -1) {
		run("integration-test-shard-" + m[1])
	}
	var inShard func(s string, depth int) bool
	inShard = func(s string, depth int) bool {
		if covered[s] {
			return true
		}
		sub := suites(s)
		return len(sub) > 0 && depth < 8 && !slices.ContainsFunc(sub, func(x string) bool { return !inShard(x, depth+1) })
	}

	var problems []string
	declared := map[string]bool{}
	for _, m := range integrationSuiteRule.FindAllStringSubmatch(mk, -1) {
		s := m[1]
		if declared[s] {
			continue
		}
		declared[s] = true
		reason, listed := exempt[s]
		switch {
		case inShard(s, 0) && listed:
			problems = append(problems, fmt.Sprintf("%s: runs in a shard, drop it from unshardedSuites", s))
		case !inShard(s, 0) && !listed:
			problems = append(problems, fmt.Sprintf("%s: in no integration-test-shard-<n>; add it to one, or to unshardedSuites with the reason", s))
		case listed && strings.TrimSpace(reason) == "":
			problems = append(problems, fmt.Sprintf("%s: unshardedSuites gives no reason", s))
		}
	}
	for s := range exempt {
		if !declared[s] {
			problems = append(problems, fmt.Sprintf("%s: in unshardedSuites but not a Makefile target", s))
		}
	}
	slices.Sort(problems)
	return problems
}

func TestEveryIntegrationSuiteIsShardedOrExplained(t *testing.T) {
	for _, p := range unshardedSuiteProblems(readMakefile(t), unshardedSuites) {
		t.Error(p)
	}
}

func TestUnshardedSuiteProblems(t *testing.T) {
	const mk = `integration-test-shard-1: integration-test-a integration-test-group
integration-test-shard-1: SUITE_BUILD :=
integration-test-a:
integration-test-b:
integration-test-group: integration-test-c
integration-test-c:
integration-test-ac: integration-test-a integration-test-c
integration-test-ab: integration-test-a integration-test-b
`
	const add = ": in no integration-test-shard-<n>; add it to one, or to unshardedSuites with the reason"
	for _, tt := range []struct {
		name   string
		exempt map[string]string
		want   []string
	}{
		{"unlisted", nil, []string{"integration-test-ab" + add, "integration-test-b" + add}},
		{"explained", map[string]string{"integration-test-ab": "r", "integration-test-b": "r"}, nil},
		{"no reason", map[string]string{"integration-test-ab": "r", "integration-test-b": " "},
			[]string{"integration-test-b: unshardedSuites gives no reason"}},
		{"stale", map[string]string{"integration-test-ab": "r", "integration-test-b": "r", "integration-test-c": "r", "integration-test-gone": "r"},
			[]string{"integration-test-c: runs in a shard, drop it from unshardedSuites", "integration-test-gone: in unshardedSuites but not a Makefile target"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := unshardedSuiteProblems(mk, tt.exempt); !slices.Equal(got, tt.want) {
				t.Errorf("problems = %q, want %q", got, tt.want)
			}
		})
	}
}
