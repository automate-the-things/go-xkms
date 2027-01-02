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
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// unshardedSuites names every integration-test-* target no CI shard runs, with
// the reason (#3987): the Makefile's own rules, and the feature directories
// that only the pattern rule integration-test-% serves. A new suite goes into
// a shard; it comes here only when it cannot run there. notYet marks the gaps
// left: no obstacle is known, and nobody has measured the suite against a
// shard's time.
var unshardedSuites = map[string]string{
	"integration-test-acme-admin":                  notYet,
	"integration-test-acme-multiprotocol":          needsServer,
	"integration-test-acme-tpm":                    notYet,
	"integration-test-acmeadmin":                   notYet,
	"integration-test-acmeclient":                  needsServer,
	"integration-test-acmeserver":                  needsServer,
	"integration-test-api":                         apiSubset,
	"integration-test-api-all":                     apiSubset,
	"integration-test-api-down":                    helper,
	"integration-test-api-frost":                   apiSubset,
	"integration-test-api-grpc":                    apiSubset,
	"integration-test-api-kill":                    helper,
	"integration-test-api-logs":                    helper,
	"integration-test-api-mcp":                     apiSubset,
	"integration-test-api-parity":                  apiSubset,
	"integration-test-api-quic":                    apiSubset,
	"integration-test-api-rest":                    apiSubset,
	"integration-test-api-unix":                    apiSubset,
	"integration-test-api-up":                      helper,
	"integration-test-backend":                     needsTPM,
	"integration-test-cca-evidence":                notYet,
	"integration-test-certstore":                   notYet,
	"integration-test-cli-local":                   apiSubset,
	"integration-test-cloud-all":                   realCloud,
	"integration-test-cloud-aws":                   realCloud,
	"integration-test-cloud-azure":                 realCloud,
	"integration-test-cloud-gcp":                   realCloud,
	"integration-test-cluster":                     notYet,
	"integration-test-clusterca":                   notYet,
	"integration-test-common":                      notYet,
	"integration-test-correlation":                 notYet,
	"integration-test-crypto":                      "integration-test-crypto-rand and -crypto-wrapping run part of the package in shard 1; the rest is in no shard yet, its time is not measured",
	"integration-test-dispersal-key-provider":      notYet,
	"integration-test-encoding":                    notYet,
	"integration-test-feature":                     "runs the suite of FEATURE, not one of its own",
	"integration-test-fido2-cli":                   fido2Subset,
	"integration-test-fido2-hardware":              device,
	"integration-test-fido2-multiprotocol":         fido2Subset,
	"integration-test-fido2-webauthn":              notYet,
	"integration-test-gpu-evidence":                notYet,
	"integration-test-hw-storage-pkcs11":           device,
	"integration-test-hw-storage-tpm2":             device,
	"integration-test-kms-key-state":               failsOnMain,
	"integration-test-kubernetes-pki":              "test-go and coverage run the same tests, since TEST_TAGS carries kubernetes",
	"integration-test-local-api":                   apiSubset,
	"integration-test-logins":                      notYet,
	"integration-test-logins-quicbaas":             notYet,
	"integration-test-luks":                        "needs root, a loop device and dm-crypt",
	"integration-test-luks-key-release":            notYet,
	"integration-test-luks-key-release-root":       "needs root, a loop device, dm-crypt and dm-integrity",
	"integration-test-luks-key-release-root-build": "compiles the test binary of integration-test-luks-key-release-root, runs no test",
	"integration-test-nitrokey-all":                device,
	"integration-test-oidc-credentials":            notYet,
	"integration-test-oidccredentials":             "the package of integration-test-oidc-credentials, which is in no shard yet",
	"integration-test-peercred":                    notYet,
	"integration-test-peergate":                    notYet,
	"integration-test-pkcs11-fips":                 notYet,
	"integration-test-pkcs11-fips-enforcement":     notYet,
	"integration-test-pkcs11-module-compat":        notYet,
	"integration-test-pkcs11-module-grpc":          moduleSubset,
	"integration-test-pkcs11-module-unix":          moduleSubset,
	"integration-test-pkcs11-nitrokey":             device,
	"integration-test-pkcs11-openssl4":             notYet,
	"integration-test-publicsurface":               "integration-test-public-surface-stability runs it, under the tag publicsurface that the pattern rule does not set",
	"integration-test-rand-all":                    notYet,
	"integration-test-rand-hardware":               notYet,
	"integration-test-rfc8555":                     notYet,
	"integration-test-sdk":                         "integration-test-sdk-go and -sdk-go-remote run part of the package in shards 2 and 11; the rest is in no shard yet, its time is not measured",
	"integration-test-ssh-backends":                notYet,
	"integration-test-ssh-backends-cloud-real":     realCloud,
	"integration-test-sshbackend":                  "the package of integration-test-ssh-backends, which is in no shard yet",
	"integration-test-state-key-provider":          notYet,
	"integration-test-symmetric":                   notYet,
	"integration-test-threshold-ca":                notYet,
	"integration-test-trust-root-list-sync":        notYet,
	"integration-test-trust-roots":                 notYet,
	"integration-test-xkms":                        needsTPM,
	"integration-test-xkmsdtest":                   notYet,
	"integration-test-yubikey":                     device,
}

// The reasons the entries of unshardedSuites share.
const (
	apiSubset    = "integration-test-cli runs the same package whole"
	fido2Subset  = "integration-test-fido2 runs the same package whole"
	moduleSubset = "integration-test-pkcs11-module runs the same package whole"
	helper       = "handles the API stack's containers, runs no test"
	device       = "needs a physical device"
	realCloud    = "needs a real cloud account, and costs money"
	failsOnMain  = "fails on main until PR #3818 is merged, then goes in shard 11"
	needsServer  = "needs a running ACME server or CA, which its rule does not start"
	needsTPM     = "needs a TPM or a TPM simulator, which its rule does not start"
	notYet       = "in no shard yet, its time and images are not measured"
)

var integrationSuiteRule = regexp.MustCompile(`(?m)^(integration-test-[A-Za-z0-9_-]+)[ \t]*:(?:[^=\n][^\n]*)?$`)

// featureDirName is the FEATURE name the Makefile's integration_feature_known
// accepts.
var featureDirName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// subMakeCall is a recipe's $(MAKE) call of a suite; makeVarUse is a plain
// variable reference.
var (
	subMakeCall = regexp.MustCompile(`\$\(MAKE\)(?:[ \t]+-\S+)*[ \t]+(integration-test-[A-Za-z0-9_-]+)`)
	makeVarUse  = regexp.MustCompile(`\$\(([A-Za-z0-9_]+)\)`)
)

// subMakeSuites returns the integration-test-* targets the recipe of target
// runs with $(MAKE), in its own lines or in a variable they name.
func subMakeSuites(mk, target string) []string {
	text, _ := makeRecipe(mk, target)
	for _, use := range makeVarUse.FindAllStringSubmatch(text, -1) {
		def := regexp.MustCompile(`(?m)^` + use[1] + `[ \t]*:?=([^\n]*)$`)
		if v := def.FindStringSubmatch(mk); v != nil {
			text += v[1] + "\n"
		}
	}
	var out []string
	for _, call := range subMakeCall.FindAllStringSubmatch(text, -1) {
		out = append(out, call[1])
	}
	return out
}

var (
	makeRef = regexp.MustCompile(`\$[({](?:call[ \t]+)?([A-Za-z0-9_.-]+)`)
	makeDef = regexp.MustCompile(`(?m)^ *(?:(integration-test-[A-Za-z0-9_-]+)[ \t]*:[ \t]*)?(?:(?:export|override)[ \t]+)?([A-Za-z0-9_.-]+)[ \t]*[:?+]{0,3}=((?:[^\n]*\\\n)*[^\n]*)$`)
	// printing is a command that only prints: echo or printf with words,
	// strings and variables, with no command in them and none after them.
	printing = regexp.MustCompile("^(?:echo|printf)(?:[ \\t]+(?:\"(?:[^\"$`]|\\$\\([A-Z_]+\\))*\"|'[^'$]*'|[^\\s\"'$`;&|<>()]+))*$")
	// makesSuites is a $(MAKE) call of suites and of nothing else.
	makesSuites = regexp.MustCompile(`^\$\(MAKE\)(?:[ \t]+(?:--no-print-directory|-s|-k|-j[0-9]*))*((?:[ \t]+integration-test-[A-Za-z0-9_-]+)+)$`)
)

var (
	makeDefsOf   sync.Map // Makefile text -> what makeDefs returns for it
	recipeTextOf sync.Map // Makefile text and target -> what recipeText returns
)

// makeDefs returns the variable definitions of mk by target, "" for the global
// ones, and by name. Every definition of a name is kept.
func makeDefs(mk string) map[string]map[string]string {
	if d, ok := makeDefsOf.Load(mk); ok {
		return d.(map[string]map[string]string)
	}
	defs := map[string]map[string]string{}
	for _, m := range makeDef.FindAllStringSubmatch(mk, -1) {
		if defs[m[1]] == nil {
			defs[m[1]] = map[string]string{}
		}
		defs[m[1]][m[2]] += m[3] + "\n"
	}
	makeDefsOf.Store(mk, defs)
	return defs
}

// recipeText returns the recipe of target with the definition of every
// variable and define it uses, directly or through another, below it. A value
// set for target alone stands in for the global one.
func recipeText(mk, target string) string {
	key := [2]string{mk, target}
	if t, ok := recipeTextOf.Load(key); ok {
		return t.(string)
	}
	text, _ := makeRecipe(mk, target)
	defs := makeDefs(mk)
	global, own := defs[""], defs[target]
	seen := map[string]bool{}
	for next := text; next != ""; {
		var found strings.Builder
		for _, m := range makeRef.FindAllStringSubmatch(next, -1) {
			if seen[m[1]] {
				continue
			}
			seen[m[1]] = true
			if v, ok := own[m[1]]; ok {
				found.WriteString(v)
			} else if v, ok := global[m[1]]; ok {
				found.WriteString(v)
			} else if v, ok := makeDefine(mk, m[1]); ok {
				found.WriteString(v)
			}
		}
		next = found.String()
		text += next
	}
	recipeTextOf.Store(key, text)
	return text
}

// onlyMakesSuites returns the suites the own recipe of target makes, and
// whether it does nothing else but print. Any other command may run tests, in a
// script for one, so it is not taken for harmless.
func onlyMakesSuites(mk, target string) ([]string, bool) {
	recipe, _ := makeRecipe(mk, target)
	var made []string
	for line := range strings.SplitSeq(strings.ReplaceAll(recipe, "\\\n", " "), "\n") {
		if makeConditional.MatchString(line) {
			continue
		}
		command := strings.TrimSpace(strings.TrimLeft(line, "\t @+-"))
		if command == "" || command[0] == '#' || printing.MatchString(command) {
			continue
		}
		m := makesSuites.FindStringSubmatch(command)
		if m == nil {
			return nil, false
		}
		made = append(made, strings.Fields(m[1])...)
	}
	return made, true
}

// integrationFeatures returns the directories of root that
// integration-test-feature accepts as FEATURE: a name integration_feature_known
// allows, with a _test.go file at any depth.
func integrationFeatures(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var features []string
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "feature" || !featureDirName.MatchString(e.Name()) {
			continue
		}
		found := false
		err := filepath.WalkDir(filepath.Join(root, e.Name()), func(p string, _ fs.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(p, "_test.go") {
				found = true
				return filepath.SkipAll
			}
			return err
		})
		if err != nil {
			return nil, err
		}
		if found {
			features = append(features, e.Name())
		}
	}
	return features, nil
}

// unshardedSuiteProblems reports each integration-test-* target of mk, and of
// the pattern rule for features, that no shard runs and exempt does not
// explain, and each entry of exempt that is stale. An aggregate whose suites
// all run in a shard is covered by them, unless its own recipe does more than
// print and make such suites, and a target that the recipe of a suite in a
// shard makes runs in that shard.
func unshardedSuiteProblems(mk string, features []string, exempt map[string]string) []string {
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
		for _, x := range append(slices.Clone(suites(s)), subMakeSuites(mk, s)...) {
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
		made, only := onlyMakesSuites(mk, s)
		sub := append(slices.Clone(suites(s)), made...)
		return only && len(sub) > 0 && depth < 8 && !slices.ContainsFunc(sub, func(x string) bool { return !inShard(x, depth+1) })
	}

	var problems []string
	declared := map[string]bool{}
	var targets []string
	for _, m := range integrationSuiteRule.FindAllStringSubmatch(mk, -1) {
		targets = append(targets, m[1])
	}
	for _, f := range features {
		targets = append(targets, "integration-test-"+f)
	}
	for _, s := range targets {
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
			problems = append(problems, fmt.Sprintf("%s: in unshardedSuites but neither a Makefile target nor a feature directory", s))
		}
	}
	slices.Sort(problems)
	return problems
}

func TestEveryIntegrationSuiteIsShardedOrExplained(t *testing.T) {
	features, err := integrationFeatures(filepath.Join(repoRoot, "test", "integration"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(features, "peercred") {
		t.Fatalf("features = %q, want peercred among them: the walk is broken", features)
	}
	for _, p := range unshardedSuiteProblems(readMakefile(t), features, unshardedSuites) {
		t.Error(p)
	}
}

func TestUnshardedSuiteProblems(t *testing.T) {
	const mk = `integration-test-shard-1: integration-test-a integration-test-group integration-test-d
integration-test-shard-1: SUITE_BUILD :=
integration-test-a:
integration-test-b:
integration-test-group: integration-test-c
integration-test-c:
integration-test-ac: integration-test-a integration-test-c
integration-test-ab: integration-test-a integration-test-b
`
	const add = ": in no integration-test-shard-<n>; add it to one, or to unshardedSuites with the reason"
	both := map[string]string{"integration-test-ab": "r", "integration-test-b": "r"}
	for _, tt := range []struct {
		name     string
		features []string
		exempt   map[string]string
		want     []string
	}{
		{"unlisted", nil, nil, []string{"integration-test-ab" + add, "integration-test-b" + add}},
		{"explained", nil, map[string]string{"integration-test-ab": "r", "integration-test-b": "r"}, nil},
		{"no reason", nil, map[string]string{"integration-test-ab": "r", "integration-test-b": " "},
			[]string{"integration-test-b: unshardedSuites gives no reason"}},
		{"stale", nil, map[string]string{"integration-test-ab": "r", "integration-test-b": "r", "integration-test-c": "r", "integration-test-gone": "r"},
			[]string{"integration-test-c: runs in a shard, drop it from unshardedSuites", "integration-test-gone: in unshardedSuites but neither a Makefile target nor a feature directory"}},
		{"feature of a sharded rule", []string{"a", "c"}, both, nil},
		{"feature of the pattern rule", []string{"a", "peer"}, both, []string{"integration-test-peer" + add}},
		{"pattern feature in a shard", []string{"d"}, both, nil},
		{"pattern feature explained", []string{"peer"},
			map[string]string{"integration-test-ab": "r", "integration-test-b": "r", "integration-test-peer": "r"}, nil},
		{"pattern feature gone", nil,
			map[string]string{"integration-test-ab": "r", "integration-test-b": "r", "integration-test-peer": "r"},
			[]string{"integration-test-peer: in unshardedSuites but neither a Makefile target nor a feature directory"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := unshardedSuiteProblems(mk, tt.features, tt.exempt); !slices.Equal(got, tt.want) {
				t.Errorf("problems = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestUnshardedSuiteProblemsFollowsSubMakes holds that a target made by the
// recipe of a suite in a shard needs no entry, and one made by the recipe of a
// suite in no shard still does.
func TestUnshardedSuiteProblemsFollowsSubMakes(t *testing.T) {
	const mk = `integration-test-shard-1: integration-test-a
prepare_a = $(MAKE) --no-print-directory integration-test-a-build || exit 1
prepare_b = $(MAKE) --no-print-directory integration-test-b-build || exit 1
integration-test-a-build:
	go test -c
integration-test-a-check:
	go vet
integration-test-a:
	@echo a
	$(call run,x,$(prepare_a))
	@$(MAKE) integration-test-a-check
integration-test-b-build:
	go test -c
integration-test-b:
	$(call run,x,$(prepare_b))
`
	const add = ": in no integration-test-shard-<n>; add it to one, or to unshardedSuites with the reason"
	want := []string{"integration-test-b-build" + add, "integration-test-b" + add} // in string order
	if got := unshardedSuiteProblems(mk, nil, nil); !slices.Equal(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}
}

// TestUnshardedSuiteProblemsReadsTheOwnRecipe holds that a target whose suites
// all run in a shard is covered by them only when its own recipe does nothing
// but print and make suites that run in a shard.
func TestUnshardedSuiteProblemsReadsTheOwnRecipe(t *testing.T) {
	const head = `integration-test-shard-1: integration-test-a
GO := go
run_own = $(own_test)
own_test = $(GO) test ./own/...
STACK := cd x && $(call compose,stack)
define run_define
	@$(GO) test ./$(1)/...
endef
integration-test-a:
	go test ./a/...
integration-test-b:
	go test ./b/...
integration-test-all: integration-test-a
`
	const add = ": in no integration-test-shard-<n>; add it to one, or to unshardedSuites with the reason"
	for _, tt := range []struct {
		name, recipe string
		covered      bool
	}{
		{"no recipe", "", true},
		{"echo only", "\t@echo \"go test is done\"\n", true},
		{"comment", "\t@# go test runs in a shard\n\t@echo done\n", true},
		{"printing with a colour", "\t@echo \"$(GREEN)all done; go on$(RESET)\"\n", true},
		{"printing after the rule", "; @echo done\n", true},
		{"teardown", "\t@$(STACK) down -v\n", false},
		{"direct", "\t@go test ./own/...\n", false},
		{"after an echo", "\t@echo own && go test ./own/...\n", false},
		{"through variables", "\t@$(run_own)\n", false},
		{"through a define", "\t$(call run_define,own)\n", false},
		{"compose service", "\t@$(STACK) run --rm test\n", false},
		{"other make target", "\t@$(MAKE) --no-print-directory test-own\n", false},
		{"sub-make of a suite in a shard", "\t@$(MAKE) integration-test-a\n", true},
		{"sub-make of a suite in no shard", "\t@$(MAKE) integration-test-b\n", false},
		{"sub-make of both suites", "\t@$(MAKE) integration-test-a integration-test-b\n", false},
		{"sub-make and more", "\t@$(MAKE) integration-test-a && ./own\n", false},
		{"test after the rule", "; @go test ./own/...\n", false},
		{"test on the second line after the rule", "; @echo own && \\\n  go test ./own/...\n", false},
		{"test under a continued rule", " \\\n  integration-test-a\n\t@go test ./own/...\n", false},
		{"sub-make after the rule", "; @$(MAKE) integration-test-a\n", true},
		{"script under scripts", "\t@./scripts/own-check.sh\n", false},
		{"script under test", "\t@bash test/own/run\n", false},
		{"command inside an echo", "\t@echo \"$$(./own)\"\n", false},
		{"output of an echo", "\t@echo own | ./own\n", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var want []string
			if !tt.covered {
				want = []string{"integration-test-all" + add}
			}
			mk := head + tt.recipe
			if !strings.HasPrefix(tt.recipe, "\t") { // on the rule line
				mk = strings.TrimSuffix(head, "\n") + tt.recipe
			}
			if got := unshardedSuiteProblems(mk, nil, map[string]string{"integration-test-b": "r"}); !slices.Equal(got, want) {
				t.Errorf("problems = %q, want %q", got, want)
			}
		})
	}
}

func TestIntegrationFeatures(t *testing.T) {
	root := t.TempDir()
	for _, file := range []string{"a/x_test.go", "deep-1/sub/x_test.go", "none/x.go", "Upper/x_test.go", "feature/x_test.go", "top_test.go"} {
		p := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := integrationFeatures(root)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a", "deep-1"}; !slices.Equal(got, want) {
		t.Errorf("features = %q, want %q", got, want)
	}
}
