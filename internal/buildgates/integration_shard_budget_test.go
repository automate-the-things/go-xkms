package buildgates

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// #3012: no integration shard runs over 10 minutes. The suite times below
// are the ones the groups were balanced on (merge_group run of 0626fa31be,
// seconds from the previous suite's ok line to this one's, stack start and
// teardown included), as ci.yml's integration job comment lists them;
// integration-test-virtual-tpm-appraisal is the one exception, measured
// locally (see its entry). A group's estimate is its suites' times plus each
// shard's setup (checkout, runner prep, image pull) and, for a group that
// runs a suite whose recipe (or a suite it runs) calls run_with_server, the
// one libxkms_pkcs11.so build. A suite moved, added or split must keep every
// group within the budget, and a suite with no measured time fails until it
// is measured.

const (
	shardBudgetSeconds  = 600 // 10 min
	shardSetupSeconds   = 150
	moduleBuildSeconds  = 190
	moduleBuildTrigger  = "run_with_server"
	shardBudgetCIGroups = "integration"
)

// measuredSuiteSeconds holds each suite's measured time, by the Makefile
// target a ci.yml group names.
var measuredSuiteSeconds = map[string]int{
	"integration-test-bootstrap":              133,
	"integration-test-software":               114,
	"integration-test-pkcs8":                  87,
	"integration-test-pkcs11":                 31,
	"integration-test-pkcs11-barrier":         80,
	"integration-test-tpm2":                   66,
	"integration-test-sdk-go":                 68,
	"integration-test-sshagent":               55,
	"integration-test-pkcs11-module":          90,
	"integration-test-pkcs11-tool":            175,
	"integration-test-pkcs11-openssl":         29,
	"integration-test-pkcs11-ssh":             14,
	"integration-test-pkcs11-ssh-login":       10,
	"integration-test-pkcs11-module-external": 79,
	"integration-test-pkcs11-conformance":     45,
	"integration-test-pkcs11-cabi":            12,
	"integration-test-pkcs11-provider-keygen": 11,
	"integration-test-challenges":             167,
	"integration-test-awskms":                 79,
	"integration-test-gcpkms":                 21,
	"integration-test-azurekv":                13,
	"integration-test-vault":                  18,
	"integration-test-storage":                46,
	"integration-test-utils":                  226,
	"integration-test-quantum":                4,
	"integration-test-frost":                  188,
	"integration-test-cli":                    402,
	"integration-test-initceremony":           117,
	// Measured locally (build and run, cold test cache), not in the merge
	// group run: the suite appraises recorded evidence, so its own run is
	// well under a second.
	"integration-test-virtual-tpm-appraisal": 20,
}

// measuredTogether are suites the measured run timed as one span. They count
// once, in full, and must stay in one group until they are measured apart.
var measuredTogether = []struct {
	suites  []string
	seconds int
}{
	{[]string{
		"integration-test-fido2",
		"integration-test-webauthn",
	}, 289},
	{[]string{
		"integration-test-pkcs11-openssl-provider",
		"integration-test-pkcs11-openssl-schemes",
		"integration-test-pkcs11-openssl-backends",
		"integration-test-pkcs11-openssl-engine",
		"integration-test-pkcs11-openssl-x509",
		"integration-test-pkcs11-openssl3-provider",
	}, 67},
}

type shardGroup struct {
	n      string
	suites []string
}

// shardBudgetProblems returns each group whose estimate is over the budget,
// each suite a group names with no measured time, each measured-together
// span split over groups, and each measured time no group uses.
func shardBudgetProblems(mk string, groups []shardGroup, seconds map[string]int, together []struct {
	suites  []string
	seconds int
}) []string {
	var problems []string
	// buildsModule reports whether a suite's recipe, or the recipe of a suite
	// it names as a prerequisite or runs through $(MAKE), calls
	// run_with_server, which builds libxkms_pkcs11.so. Results are kept in
	// builds so the Makefile is parsed once per suite.
	builds := map[string]bool{}
	var buildsModule func(s string, depth int) bool
	buildsModule = func(s string, depth int) bool {
		if b, ok := builds[s]; ok {
			return b
		}
		if depth > 8 {
			return false
		}
		// makeRuleRecipe skips target-specific variable assignments, which
		// makeRecipe would return in place of the rule.
		_, lines, _ := makeRuleRecipe(mk, s)
		recipe := strings.Join(lines, "\n")
		b := strings.Contains(recipe, moduleBuildTrigger)
		if !b {
			sub, _ := integrationSuites(mk, s)
			for _, line := range strings.Split(recipe, "\n") {
				if !strings.Contains(line, "$(MAKE)") {
					continue
				}
				for _, f := range strings.Fields(line) {
					if f = strings.Trim(f, ";&|"); strings.HasPrefix(f, "integration-test-") {
						sub = append(sub, f)
					}
				}
			}
			b = slices.ContainsFunc(sub, func(x string) bool { return buildsModule(x, depth+1) })
		}
		builds[s] = b
		return b
	}

	used := map[string]bool{}
	usedSpan := map[int]string{}
	for _, g := range groups {
		total := shardSetupSeconds
		module := false
		spans := map[int]bool{}
		for _, s := range g.suites {
			if buildsModule(s, 0) {
				module = true
			}
			if sec, ok := seconds[s]; ok {
				total += sec
				used[s] = true
				continue
			}
			span := slices.IndexFunc(together, func(t struct {
				suites  []string
				seconds int
			}) bool {
				return slices.Contains(t.suites, s)
			})
			if span < 0 {
				problems = append(problems, fmt.Sprintf("group %s: %s has no measured time; measure it and add it to measuredSuiteSeconds", g.n, s))
				continue
			}
			if prev, ok := usedSpan[span]; ok && prev != g.n {
				problems = append(problems, fmt.Sprintf("group %s: %s was measured together with %q, which group %s runs; keep them in one group or measure them apart", g.n, s, together[span].suites, prev))
				continue
			}
			usedSpan[span] = g.n
			if !spans[span] {
				spans[span] = true
				total += together[span].seconds
			}
		}
		for span := range spans {
			for _, s := range together[span].suites {
				if !slices.Contains(g.suites, s) {
					problems = append(problems, fmt.Sprintf("group %s: runs part of %q, measured together; %s is not in it", g.n, together[span].suites, s))
				}
			}
		}
		if module {
			total += moduleBuildSeconds
		}
		if total > shardBudgetSeconds {
			problems = append(problems, fmt.Sprintf("group %s: estimated %d s (%.1f min), over the %d s budget: %q", g.n, total, float64(total)/60, shardBudgetSeconds, g.suites))
		}
	}
	for s := range seconds {
		if !used[s] {
			problems = append(problems, fmt.Sprintf("measured time for %s, which no group runs", s))
		}
	}
	for i, t := range together {
		if _, ok := usedSpan[i]; !ok {
			problems = append(problems, fmt.Sprintf("measured time for %q, which no group runs", t.suites))
		}
	}
	slices.Sort(problems)
	return problems
}

func TestIntegrationShardsWithinTimeBudget(t *testing.T) {
	mk := readMakefile(t)
	wf := readShardWorkflow(t)
	job, ok := wf.Jobs[shardBudgetCIGroups]
	if !ok {
		t.Fatal("ci.yml: no integration job")
	}
	var groups []shardGroup
	for _, g := range job.Strategy.Matrix.Include {
		groups = append(groups, shardGroup{fmt.Sprint(g.Shard), strings.Fields(g.Suites)})
	}
	if len(groups) == 0 {
		t.Fatal("ci.yml: integration matrix has no include groups")
	}
	for _, p := range shardBudgetProblems(mk, groups, measuredSuiteSeconds, measuredTogether) {
		t.Error(p)
	}
}

func TestShardBudgetProblems_CanFail(t *testing.T) {
	// m and l build the module through run_with_server; l is outside the
	// PKCS#11 module aggregate, as integration-test-logins is.
	const mk = "integration-test-pkcs11-module-all: integration-test-m\n" +
		"integration-test-m:\n\t$(call run_with_server,go test ./m/...,integration-test-m)\n" +
		"integration-test-l:\n\t$(call run_with_server,go test ./l/...,integration-test-l)\n" +
		"integration-test-v: XKMS_V := 1\n" +
		"integration-test-v:\n\t$(call run_with_server,go test ./v/...,integration-test-v)\n" +
		"integration-test-a:\nintegration-test-b:\nintegration-test-c:\nintegration-test-d:\n"
	seconds := map[string]int{"integration-test-a": 200, "integration-test-b": 200, "integration-test-m": 100}
	together := []struct {
		suites  []string
		seconds int
	}{{[]string{"integration-test-c", "integration-test-d"}, 100}}
	good := []shardGroup{
		{"1", []string{"integration-test-a", "integration-test-b"}},                       // 150+400 = 550
		{"2", []string{"integration-test-m", "integration-test-c", "integration-test-d"}}, // 150+100+100+190 = 540
	}
	if p := shardBudgetProblems(mk, good, seconds, together); len(p) != 0 {
		t.Fatalf("good layout: %q", p)
	}
	for name, tc := range map[string]struct {
		groups  []shardGroup
		want    string
		seconds map[string]int // nil: seconds
	}{
		// The five-shard layout #3012 replaced: one group ran most suites.
		"group over budget": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-b", "integration-test-c", "integration-test-d"}},
			{"2", []string{"integration-test-m"}},
		}, "group 1: estimated 650 s", nil},
		// The module build counts: 150+200+100+190 = 640.
		"module build counted": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-m"}},
			{"2", []string{"integration-test-b", "integration-test-c", "integration-test-d"}},
		}, "group 1: estimated 640 s", nil},
		"suite not measured": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-b"}},
			{"2", []string{"integration-test-m", "integration-test-c", "integration-test-d", "integration-test-e"}},
		}, "integration-test-e has no measured time", nil},
		"span split": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-c"}},
			{"2", []string{"integration-test-b", "integration-test-m", "integration-test-d"}},
		}, "measured together", nil},
		"measured suite in no group": {[]shardGroup{
			{"1", []string{"integration-test-a"}},
			{"2", []string{"integration-test-m", "integration-test-c", "integration-test-d"}},
		}, "measured time for integration-test-b, which no group runs", nil},
		// A suite outside the module aggregate whose recipe calls
		// run_with_server pays the build too: 150+200+100+190 = 640.
		"module build counted outside the aggregate": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-l"}},
			{"2", []string{"integration-test-c", "integration-test-d"}},
		}, "group 1: estimated 640 s", map[string]int{"integration-test-a": 200, "integration-test-l": 100}},
		// A suite whose first declaration is a target-specific variable
		// assignment still pays the build: 150+200+100+190 = 640.
		"module build counted past a target-specific variable": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-v"}},
			{"2", []string{"integration-test-c", "integration-test-d"}},
		}, "group 1: estimated 640 s", map[string]int{"integration-test-a": 200, "integration-test-v": 100}},
		"measured span in no group": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-b"}},
			{"2", []string{"integration-test-m"}},
		}, `measured time for ["integration-test-c" "integration-test-d"], which no group runs`, nil},
		"span member in no group": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-b"}},
			{"2", []string{"integration-test-m", "integration-test-c"}},
		}, "integration-test-d is not in it", nil},
	} {
		sec := seconds
		if tc.seconds != nil {
			sec = tc.seconds
		}
		p := shardBudgetProblems(mk, tc.groups, sec, together)
		if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, tc.want) }) {
			t.Errorf("%s: problems %q, want one containing %q", name, p, tc.want)
		}
	}
}
