package buildgates

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// maxIntegrationComposeCPUs is the CPU count of the hosted runner the
// integration suites run on: a compose service asking for more fails to
// start there (issue #2559).
const maxIntegrationComposeCPUs = 4

// composeServiceCPUs is the part of a compose file the CPU gate reads: each
// service's cpus and deploy.resources.limits.cpus, each a number or a
// string, and its environment for a GOMAXPROCS default.
type composeServiceCPUs struct {
	Services map[string]struct {
		CPUs   any `yaml:"cpus"`
		Deploy struct {
			Resources struct {
				Limits struct {
					CPUs any `yaml:"cpus"`
				} `yaml:"limits"`
			} `yaml:"resources"`
		} `yaml:"deploy"`
		Environment any `yaml:"environment"`
	} `yaml:"services"`
}

// composeGOMAXPROCSDefault matches a GOMAXPROCS value of the form
// ${GOMAXPROCS:-N} and captures the default N.
var composeGOMAXPROCSDefault = regexp.MustCompile(`^\$\{GOMAXPROCS:-(\d+)\}$`)

// composeGOMAXPROCS returns the GOMAXPROCS value of a service environment,
// given as a list of KEY=VALUE entries or as a map.
func composeGOMAXPROCS(env any) string {
	switch e := env.(type) {
	case []any:
		for _, item := range e {
			if s, ok := item.(string); ok {
				if v, found := strings.CutPrefix(s, "GOMAXPROCS="); found {
					return v
				}
			}
		}
	case map[string]any:
		if v, ok := e["GOMAXPROCS"]; ok {
			return fmt.Sprint(v)
		}
	}
	return ""
}

// composeCPUs parses a compose cpus value, a number or a numeric string.
func composeCPUs(v any) (float64, error) {
	switch c := v.(type) {
	case int:
		return float64(c), nil
	case float64:
		return c, nil
	case string:
		return strconv.ParseFloat(strings.TrimSpace(c), 64)
	default:
		return 0, fmt.Errorf("cpus %v has type %T", v, v)
	}
}

// composeCPUProblems lists, for one compose document, every service whose
// cpus or deploy.resources.limits.cpus is above maxIntegrationComposeCPUs,
// or whose environment defaults GOMAXPROCS (${GOMAXPROCS:-N}) above it.
func composeCPUProblems(path string, data []byte) ([]string, error) {
	var cf composeServiceCPUs
	if err := yaml.Unmarshal(data, &cf); err != nil {
		return nil, err
	}
	var problems []string
	for _, name := range slices.Sorted(maps.Keys(cf.Services)) {
		svc := cf.Services[name]
		for _, c := range []struct {
			key string
			v   any
		}{
			{"cpus", svc.CPUs},
			{"deploy.resources.limits.cpus", svc.Deploy.Resources.Limits.CPUs},
		} {
			if c.v == nil {
				continue
			}
			n, err := composeCPUs(c.v)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: service %s: %s: %v", path, name, c.key, err))
				continue
			}
			if n > maxIntegrationComposeCPUs {
				problems = append(problems, fmt.Sprintf(
					"%s: service %s asks for %s %v, above the hosted runner's %d",
					path, name, c.key, c.v, maxIntegrationComposeCPUs))
			}
		}
		if m := composeGOMAXPROCSDefault.FindStringSubmatch(composeGOMAXPROCS(svc.Environment)); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil && n > maxIntegrationComposeCPUs {
				problems = append(problems, fmt.Sprintf(
					"%s: service %s defaults GOMAXPROCS to %d, above the hosted runner's %d",
					path, name, n, maxIntegrationComposeCPUs))
			}
		}
	}
	return problems, nil
}

// integrationComposeFiles lists every docker-compose*.yml and compose*.yml
// (such as compose.suite.yml) at any depth under
// root (nested stacks such as challenges/dns01 or tpm2/idevid included).
func integrationComposeFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		for _, pattern := range []string{"docker-compose*.yml", "compose*.yml"} {
			if ok, _ := filepath.Match(pattern, d.Name()); ok {
				files = append(files, path)
				break
			}
		}
		return nil
	})
	return files, err
}

func TestIntegrationComposeCPUsFitHostedRunner(t *testing.T) {
	root := filepath.Join(repoRoot, integrationComposeRoot)
	files, err := integrationComposeFiles(root)
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if len(files) == 0 {
		t.Fatalf("no docker-compose*.yml or compose*.yml under %s", root)
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		problems, err := composeCPUProblems(path, data)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			continue
		}
		for _, p := range problems {
			t.Error(p)
		}
	}
}

func TestIntegrationComposeFilesIncludesNestedStacks(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{
		"a/docker-compose.yml",
		"a/b/docker-compose.extra.yml",
		"a/b/c/docker-compose.yml",
		"a/compose.suite.yml",
		"a/compose.yaml",
	} {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(path, []byte("services: {}\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	files, err := integrationComposeFiles(root)
	if err != nil {
		t.Fatalf("integrationComposeFiles: %v", err)
	}
	if len(files) != 4 {
		t.Fatalf("want the four docker-compose*.yml and compose*.yml files at every depth, got %q", files)
	}
}

func TestComposeCPUProblemsCatchesNumberAndString(t *testing.T) {
	compose := `services:
  a:
    cpus: 8
  b:
    cpus: "4.5"
  c:
    cpus: 4
  d:
    cpus: "2"
  e:
    image: x
`
	problems, err := composeCPUProblems("compose.yml", []byte(compose))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(problems) != 2 ||
		!strings.Contains(problems[0], "service a ") ||
		!strings.Contains(problems[1], "service b ") {
		t.Fatalf("want two problems (a and b), got %q", problems)
	}
}

// The pre-#2563 challenges value (cpus: 8) is a violation; the capped value
// (cpus: 4) is not.
func TestComposeCPUProblemsOldAndCappedValue(t *testing.T) {
	for _, tc := range []struct {
		cpus string
		want int
	}{{"8", 1}, {"4", 0}} {
		compose := "services:\n  challenges-test:\n    cpus: " + tc.cpus + "\n"
		problems, err := composeCPUProblems("docker-compose.yml", []byte(compose))
		if err != nil {
			t.Fatalf("cpus %s: parse: %v", tc.cpus, err)
		}
		if len(problems) != tc.want {
			t.Errorf("cpus %s: want %d problems, got %q", tc.cpus, tc.want, problems)
		}
	}
}

// TestComposeCPUProblemsDeployLimitsAndGOMAXPROCS feeds the gate the other
// places a service can ask for CPUs: deploy.resources.limits.cpus (number or
// string) and a GOMAXPROCS default above the cap, as a list or a map entry.
func TestComposeCPUProblemsDeployLimitsAndGOMAXPROCS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		service string
		want    int
	}{
		{"deploy string 8", "    deploy:\n      resources:\n        limits:\n          cpus: \"8\"\n", 1},
		{"deploy number 8", "    deploy:\n      resources:\n        limits:\n          cpus: 8\n", 1},
		{"deploy string 4", "    deploy:\n      resources:\n        limits:\n          cpus: \"4\"\n", 0},
		{"top-level 8", "    cpus: 8\n", 1},
		{"top-level 4", "    cpus: 4\n", 0},
		{"GOMAXPROCS list 8", "    environment:\n      - GOMAXPROCS=${GOMAXPROCS:-8}\n", 1},
		{"GOMAXPROCS map 8", "    environment:\n      GOMAXPROCS: ${GOMAXPROCS:-8}\n", 1},
		{"GOMAXPROCS list 4", "    environment:\n      - GOMAXPROCS=${GOMAXPROCS:-4}\n", 0},
		{"GOMAXPROCS map 4", "    environment:\n      GOMAXPROCS: ${GOMAXPROCS:-4}\n", 0},
	} {
		compose := "services:\n  svc:\n" + tc.service
		problems, err := composeCPUProblems("docker-compose.yml", []byte(compose))
		if err != nil {
			t.Fatalf("%s: parse: %v", tc.name, err)
		}
		if len(problems) != tc.want {
			t.Errorf("%s: want %d problems, got %q", tc.name, tc.want, problems)
		}
	}
}
