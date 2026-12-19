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
// teardown included), as ci.yml's integration job comment lists them. A
// group's estimate is its suites' times plus each shard's setup (checkout,
// runner prep, image pull) and, for a group that runs a PKCS#11 module
// suite, the one libxkms_pkcs11.so build. A suite moved, added or split
// must keep every group within the budget, and a suite with no measured
// time fails until it is measured.

const (
	shardBudgetSeconds  = 600 // 10 min
	shardSetupSeconds   = 150
	moduleBuildSeconds  = 190
	moduleSuitesRoot    = "integration-test-pkcs11-module-all"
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
	// Measured locally (build and run, cold test cache): the suite appraises
	// recorded evidence, so its own run is well under a second.
	"integration-test-virtual-tpm-appraisal": 20,
}

// measuredTogether are suites the measured run timed as one span. They count
// once, in full, and must stay in one group until they are measured apart.
var measuredTogether = []struct {
	suites  []string
	seconds int
}{
	{[]string{"integration-test-webauthn", "integration-test-fido2"}, 289},
	{[]string{
		"integration-test-pkcs11-openssl-provider", "integration-test-pkcs11-openssl-schemes",
		"integration-test-pkcs11-openssl-backends", "integration-test-pkcs11-openssl-engine",
		"integration-test-pkcs11-openssl-x509", "integration-test-pkcs11-openssl3-provider",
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
	// moduleSuites are the suites under integration-test-pkcs11-module-all,
	// each of which needs libxkms_pkcs11.so built.
	moduleSuites := map[string]bool{}
	var walk func(s string, depth int)
	walk = func(s string, depth int) {
		moduleSuites[s] = true
		if depth > 8 {
			return
		}
		sub, _ := integrationSuites(mk, s)
		for _, x := range sub {
			walk(x, depth+1)
		}
	}
	walk(moduleSuitesRoot, 0)

	used := map[string]bool{}
	usedSpan := map[int]string{}
	for _, g := range groups {
		total := shardSetupSeconds
		module := false
		spans := map[int]bool{}
		for _, s := range g.suites {
			if moduleSuites[s] {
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
	const mk = "integration-test-pkcs11-module-all: integration-test-m\n" +
		"integration-test-m:\nintegration-test-a:\nintegration-test-b:\nintegration-test-c:\nintegration-test-d:\n"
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
		groups []shardGroup
		want   string
	}{
		// The five-shard layout #3012 replaced: one group ran most suites.
		"group over budget": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-b", "integration-test-c", "integration-test-d"}},
			{"2", []string{"integration-test-m"}},
		}, "group 1: estimated 650 s"},
		// The module build counts: 150+200+100+190 = 640.
		"module build counted": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-m"}},
			{"2", []string{"integration-test-b", "integration-test-c", "integration-test-d"}},
		}, "group 1: estimated 640 s"},
		"suite not measured": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-b"}},
			{"2", []string{"integration-test-m", "integration-test-c", "integration-test-d", "integration-test-e"}},
		}, "integration-test-e has no measured time"},
		"span split": {[]shardGroup{
			{"1", []string{"integration-test-a", "integration-test-c"}},
			{"2", []string{"integration-test-b", "integration-test-m", "integration-test-d"}},
		}, "measured together"},
		"measured suite in no group": {[]shardGroup{
			{"1", []string{"integration-test-a"}},
			{"2", []string{"integration-test-m", "integration-test-c", "integration-test-d"}},
		}, "measured time for integration-test-b, which no group runs"},
	} {
		p := shardBudgetProblems(mk, tc.groups, seconds, together)
		if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, tc.want) }) {
			t.Errorf("%s: problems %q, want one containing %q", name, p, tc.want)
		}
	}
}
