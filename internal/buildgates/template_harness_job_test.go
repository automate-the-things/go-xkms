package buildgates

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	// templateHarnessJob runs the workflow suites that import PyYAML.
	templateHarnessJob = "template-harness"
	workflowTestdata   = "../../.github/workflows/testdata"
	ciTemplateData     = "../../.github/ci-template-data.json"
)

// templateHarnessRuns are the run: lines template-harness carries, and no
// other job does.
var templateHarnessRuns = []string{
	"python3 -I .github/workflows/testdata/code-review-v5230-tests.py .github/workflows/code-review.yml",
	"python3 -I .github/workflows/testdata/ci-v186-tests.py",
}

// queueOnlyTerm opens the runs-on of a made-up job that takes a queue runner
// without preflight's pick: in merge_group, with the label set, alone. No job
// of ci.yml has it since v1.89.1.
const queueOnlyTerm = `github.event_name == 'merge_group' && vars.CI_QUEUE_RUNNER_LABEL == 'merge-queue' && fromJSON('` + queueList + `') || `

var (
	// pyImport reads the modules of an import statement, one after a
	// semicolon included.
	pyImport = regexp.MustCompile(`(?m)(?:^|;)[ \t]*(?:from[ \t]+([\w.]+)[ \t]+import\b|import[ \t]+([\w., \t]+))`)
	// pyDynamicImport reads a module named in a call.
	pyDynamicImport = regexp.MustCompile(`(?:import_module|__import__)\(\s*["']([\w.]+)["']`)
	// testdataScript is a testdata script, or a glob of them, in a run: text.
	testdataScript = regexp.MustCompile(`testdata/([\w.*?\[\]-]+\.py)`)
	shellComment   = regexp.MustCompile(`(?m)^[ \t]*#.*$`)
)

// pyModules lists the top-level modules a Python source imports.
func pyModules(src string) []string {
	var mods []string
	add := func(name string) {
		top, _, _ := strings.Cut(name, ".")
		mods = append(mods, top)
	}
	for _, m := range pyImport.FindAllStringSubmatch(src, -1) {
		if m[1] != "" {
			add(m[1])
			continue
		}
		for _, part := range strings.Split(m[2], ",") {
			if f := strings.Fields(part); len(f) > 0 {
				add(f[0])
			}
		}
	}
	for _, m := range pyDynamicImport.FindAllStringSubmatch(src, -1) {
		add(m[1])
	}
	return mods
}

// importsYAML reports whether a source imports yaml, itself or through a
// module of the scripts directory.
func importsYAML(src string, scripts map[string]string, seen map[string]bool) bool {
	for _, mod := range pyModules(src) {
		if mod == "yaml" {
			return true
		}
		file := mod + ".py"
		if body, ok := scripts[file]; ok && !seen[file] {
			seen[file] = true
			if importsYAML(body, scripts, seen) {
				return true
			}
		}
	}
	return false
}

// githubRunsOn evaluates a job's runs-on on github.com under
// CI_RUNNER_POOL=balanced, for main or a pull request of this repository, with
// preflight's pick on the merge queue runners and CI_LIGHT_RUNNER as given.
func githubRunsOn(expr, event, label, light string) (string, error) {
	if !strings.HasPrefix(expr, "${{") {
		return expr, nil
	}
	ctx := lightContext(event, "refs/heads/main", "o/r", "balanced", light)
	ctx["vars.CI_QUEUE_RUNNER_LABEL"] = label
	ctx["needs.preflight.outputs.runner"] = queueList
	ctx["needs.preflight.outputs.runner_docker"] = queueDockerList
	ctx["needs.preflight.outputs.runner_integration"] = queueDockerList
	v, err := pushEval(expr, ctx)
	if err != nil {
		return "", err
	}
	return pushString(v), nil
}

// parseSplitJobs reads the jobs of a workflow text.
func parseSplitJobs(data string) (map[string]splitJob, error) {
	var wf struct {
		Jobs map[string]splitJob `yaml:"jobs"`
	}
	err := yaml.Unmarshal([]byte(data), &wf)
	return wf.Jobs, err
}

// queueYAMLProblems lists each step of a queue-capable job that runs a script
// importing yaml, which the own runners do not have. A job is queue-capable
// when its runs-on can give a self-hosted list on github.com, through the
// selector's pick or through CI_LIGHT_RUNNER.
func queueYAMLProblems(data string, scripts map[string]string) []string {
	jobs, err := parseSplitJobs(data)
	if err != nil {
		return []string{"parse: " + err.Error()}
	}
	var problems []string
	for name, j := range jobs {
		capable := false
		for _, event := range ciEvents {
			for _, label := range []string{"", "merge-queue"} {
				for _, light := range []string{"", "light"} {
					got, err := githubRunsOn(j.RunsOn, event, label, light)
					if err != nil {
						return []string{fmt.Sprintf("%s runs-on %q: %v", name, j.RunsOn, err)}
					}
					capable = capable || strings.Contains(got, "self-hosted")
				}
			}
		}
		if !capable {
			continue
		}
		for _, step := range j.Steps {
			run := shellComment.ReplaceAllString(step.Run, "")
			if importsYAML(run, scripts, map[string]bool{}) {
				problems = append(problems, fmt.Sprintf("%s step %q imports yaml on a queue runner", name, step.Name))
			}
			for _, m := range testdataScript.FindAllStringSubmatch(run, -1) {
				found := false
				for file, body := range scripts {
					if ok, err := path.Match(m[1], file); err != nil || !ok {
						continue
					}
					found = true
					if importsYAML(body, scripts, map[string]bool{file: true}) {
						problems = append(problems, fmt.Sprintf("%s step %q runs %s, which imports yaml, on a queue runner", name, step.Name, file))
					}
				}
				if !found {
					problems = append(problems, fmt.Sprintf("%s step %q runs %s, which is not in testdata", name, step.Name, m[1]))
				}
			}
		}
	}
	slices.Sort(problems)
	return problems
}

// templateHarnessProblems lists what is wrong with the template-harness job:
// where it runs, when it runs, what it runs, and that CI Gate waits for it.
func templateHarnessProblems(data string) []string {
	jobs, err := parseSplitJobs(data)
	if err != nil {
		return []string{"parse: " + err.Error()}
	}
	j, ok := jobs[templateHarnessJob]
	if !ok {
		return []string{"there is no template-harness job"}
	}
	var problems []string
	for _, event := range ciEvents {
		for _, label := range []string{"", "merge-queue"} {
			for _, light := range []string{"", "light"} {
				got, err := githubRunsOn(j.RunsOn, event, label, light)
				if err != nil || got != hostedRunner {
					problems = append(problems, fmt.Sprintf("on %s with label %q it runs on %q with CI_LIGHT_RUNNER %q (%v), want %s", event, label, got, light, err, hostedRunner))
				}
			}
		}
	}
	for _, job := range []string{gateJob, failureIssueJob} {
		if !slices.Contains(jobs[job].Needs, templateHarnessJob) {
			problems = append(problems, job+" does not need template-harness")
		}
	}
	for _, term := range []string{"mq_skip", "docs_only", "code_paths"} {
		if strings.Contains(j.If, term) {
			problems = append(problems, "its if: reads "+term)
		}
	}
	for _, want := range templateHarnessRuns {
		runs := 0
		for name, other := range jobs {
			for _, step := range other.Steps {
				if !strings.Contains(step.Run, strings.Fields(want)[2]) {
					continue
				}
				runs++
				if name != templateHarnessJob {
					problems = append(problems, name+" runs "+want)
				} else if step.Run != want || step.If != "" {
					problems = append(problems, fmt.Sprintf("its step %q runs %q with if: %q, want %q and no condition", step.Name, step.Run, step.If, want))
				}
			}
		}
		if runs != 1 {
			problems = append(problems, fmt.Sprintf("%d steps run %q, want 1", runs, want))
		}
	}
	return problems
}

func readTestdataScripts(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob(workflowTestdata + "/*.py")
	if err != nil || len(files) == 0 {
		t.Fatalf("no scripts in %s: %v", workflowTestdata, err)
	}
	scripts := map[string]string{}
	for _, f := range files {
		body, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		scripts[filepath.Base(f)] = string(body)
	}
	return scripts
}

func readCIText(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	return string(data)
}

// TestCIQueueJobsNeedNoPyYAML: no step of a job that can take a merge queue
// runner runs a testdata script that imports yaml.
func TestCIQueueJobsNeedNoPyYAML(t *testing.T) {
	for _, p := range queueYAMLProblems(readCIText(t), readTestdataScripts(t)) {
		t.Error(p)
	}
}

// TestCIQueueJobsNeedNoPyYAMLCatches holds the check to wrong workflows.
func TestCIQueueJobsNeedNoPyYAMLCatches(t *testing.T) {
	scripts := map[string]string{
		"plain-tests.py":   "\"\"\"no import yaml here\"\"\"\nimport json, os\n",
		"direct-tests.py":  "import json\nimport yaml\n",
		"list-tests.py":    "import json, yaml as y\n",
		"from-tests.py":    "def f():\n    from yaml import safe_load\n",
		"semi-tests.py":    "import os; import yaml\n",
		"dynamic-tests.py": "importlib.import_module(\"yaml\")\n",
		"module-tests.py":  "import first\n",
		"first.py":         "from second import x\n",
		"second.py":        "import first\nimport yaml\n",
		"loop-tests.py":    "import ring\n",
		"ring.py":          "import ring\n",
	}
	const (
		queueOnly = "${{ " + queueOnlyTerm + "'ubuntu-latest' }}"
		hosted    = "${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'batch' }}"
		run       = "python3 -I .github/workflows/testdata/"
	)
	for _, tc := range []struct{ name, runsOn, run, want string }{
		{"no yaml", queueOnly, run + "plain-tests.py", ""},
		{"a module that imports itself", queueOnly, run + "loop-tests.py", ""},
		{"a hosted job", hosted, run + "direct-tests.py", ""},
		{"a literal hosted label", hostedRunner, run + "direct-tests.py", ""},
		{"a commented line", queueOnly, "# " + run + "direct-tests.py", ""},
		{"direct", queueOnly, run + "direct-tests.py", "runs direct-tests.py"},
		{"in an import list", queueOnly, run + "list-tests.py", "runs list-tests.py"},
		{"from yaml", queueOnly, run + "from-tests.py", "runs from-tests.py"},
		{"after a semicolon", queueOnly, run + "semi-tests.py", "runs semi-tests.py"},
		{"import_module", queueOnly, run + "dynamic-tests.py", "runs dynamic-tests.py"},
		{"through two modules", queueOnly, run + "module-tests.py", "runs module-tests.py"},
		{"through a glob", queueOnly, "for f in .github/workflows/testdata/d*-tests.py; do python3 -I $f; done", "runs direct-tests.py"},
		{"in the step itself", queueOnly, "import yaml", "imports yaml on a queue runner"},
		{"a script that is not there", queueOnly, run + "gone-tests.py", "not in testdata"},
		{"preflight's pick", devcontainerRunsOn, run + "direct-tests.py", "runs direct-tests.py"},
		{"preflight's pick in merge_group", splitQueueRunsOn, run + "direct-tests.py", "runs direct-tests.py"},
		{"a runs-on nobody can read", "${{ vars.OTHER }}", run + "plain-tests.py", "runs-on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := yaml.Marshal(map[string]any{"jobs": map[string]any{"j": map[string]any{
				"runs-on": tc.runsOn,
				"steps":   []any{map[string]any{"name": "s", "run": tc.run}},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(queueYAMLProblems(string(data), scripts), "\n")
			if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Errorf("problems = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestCITemplateHarnessJob: template-harness is hosted on every event, runs
// both suites unconditionally, and CI Gate waits for it. No pull request run
// proves it for the merge queue.
func TestCITemplateHarnessJob(t *testing.T) {
	for _, p := range templateHarnessProblems(readCIText(t)) {
		t.Error(p)
	}
	data, err := os.ReadFile(ciTemplateData)
	if err != nil {
		t.Fatalf("read %s: %v", ciTemplateData, err)
	}
	for file, text := range map[string]string{ciWorkflow: readCIText(t), ciTemplateData: string(data)} {
		if strings.Contains(text, templateHarnessJob+"=Template Harness") {
			t.Errorf("%s lets a pull request run prove template-harness for the merge queue", file)
		}
	}
}

// TestCITemplateHarnessJobCatches edits ci.yml and wants each edit refused.
func TestCITemplateHarnessJobCatches(t *testing.T) {
	src := readCIText(t)
	head := "  " + templateHarnessJob + ":\n"
	before, rest, ok := strings.Cut(src, head)
	if !ok {
		t.Fatal("ci.yml has no template-harness job")
	}
	inJob := func(from, to string) string { return before + head + strings.Replace(rest, from, to, 1) }
	const hosted = "${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'batch' }}"
	const docsPush = "needs.preflight.outputs.docs_push != 'true' }}"
	step := "      - name: Scoped pull request tests\n        run: " + templateHarnessRuns[1] + "\n"
	for _, tc := range []struct{ name, text, want string }{
		{"a queue runner in merge_group", inJob(hosted, "${{ "+queueOnlyTerm+"'ubuntu-latest' }}"), "on merge_group with label \"merge-queue\" it runs on"},
		{"a light job", inJob(hosted, lightRunsOn+"'ubuntu-latest' }}"), "with CI_LIGHT_RUNNER \"light\""},
		{"preflight's pick", inJob(hosted, devcontainerRunsOn), "on pull_request with label \"\" it runs on"},
		{"a mq_skip term", inJob(docsPush, "needs.preflight.outputs.docs_push != 'true' && !contains(needs.preflight.outputs.mq_skip, ',template-harness,') }}"), "reads mq_skip"},
		{"a docs_only term", inJob(docsPush, "needs.preflight.outputs.docs_push != 'true' && needs.preflight.outputs.docs_only != 'true' }}"), "reads docs_only"},
		{"not in the needs of CI Gate", inJob("hsm-device, template-harness, gitleaks] #", "hsm-device, gitleaks] #"), "ci-gate does not need"},
		{"not in the needs of the failure issue", inJob("template-harness, gitleaks, ci-gate,", "gitleaks, ci-gate,"), failureIssueJob + " does not need"},
		{"a suite dropped", inJob(step, ""), "0 steps run"},
		{"a suite made conditional", inJob(step, strings.Replace(step, "        run:", "        if: ${{ github.event_name == 'push' }}\n        run:", 1)), "and no condition"},
		{"a suite in another job", inJob("      - name: gitleaks (the diff only)\n", step+"      - name: gitleaks (the diff only)\n"), "gitleaks runs"},
		{"the job renamed", before + "  other-harness:\n" + rest, "there is no template-harness job"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.text == src {
				t.Fatal("the edit changed nothing")
			}
			if got := strings.Join(templateHarnessProblems(tc.text), "\n"); !strings.Contains(got, tc.want) {
				t.Errorf("problems = %q, want %q", got, tc.want)
			}
		})
	}

	// A suite back in preflight is refused, and is the failure the job exists
	// for: preflight takes an own runner once CI_LIGHT_RUNNER is set, or, in
	// the second edit, a queue runner.
	back := strings.Replace(src, "      - name: Docs-only push tests\n", step+"      - name: Docs-only push tests\n", 1)
	if back == src {
		t.Fatal("the edit changed nothing")
	}
	got := strings.Join(templateHarnessProblems(back), "\n")
	if want := preflightJob + " runs " + templateHarnessRuns[1]; !strings.Contains(got, want) {
		t.Errorf("problems = %q, want %q", got, want)
	}
	queued := strings.Replace(back, "    runs-on: "+preflightRunsOn+"   # v1.90.0: a light job\n", "    runs-on: ${{ "+queueOnlyTerm+"'ubuntu-latest' }}\n", 1)
	if queued == back {
		t.Fatal("the edit changed nothing")
	}
	for name, text := range map[string]string{"a light preflight": back, "a queue runner preflight": queued} {
		got = strings.Join(queueYAMLProblems(text, readTestdataScripts(t)), "\n")
		if !strings.Contains(got, "preflight step \"Scoped pull request tests\" runs ci-v186-tests.py") {
			t.Errorf("%s: problems = %q, want preflight refused", name, got)
		}
	}
}
