package buildgates

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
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
// service's cpus, given as a number or a string.
type composeServiceCPUs struct {
	Services map[string]struct {
		CPUs any `yaml:"cpus"`
	} `yaml:"services"`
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
// cpus is above maxIntegrationComposeCPUs.
func composeCPUProblems(path string, data []byte) ([]string, error) {
	var cf composeServiceCPUs
	if err := yaml.Unmarshal(data, &cf); err != nil {
		return nil, err
	}
	var problems []string
	for _, name := range slices.Sorted(maps.Keys(cf.Services)) {
		v := cf.Services[name].CPUs
		if v == nil {
			continue
		}
		n, err := composeCPUs(v)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: service %s: %v", path, name, err))
			continue
		}
		if n > maxIntegrationComposeCPUs {
			problems = append(problems, fmt.Sprintf(
				"%s: service %s asks for cpus %v, above the hosted runner's %d",
				path, name, v, maxIntegrationComposeCPUs))
		}
	}
	return problems, nil
}

func TestIntegrationComposeCPUsFitHostedRunner(t *testing.T) {
	pattern := filepath.Join(repoRoot, integrationComposeRoot, "*", "docker-compose*.yml")
	files, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("glob %s: %v", pattern, err)
	}
	if len(files) == 0 {
		t.Fatalf("no compose files match %s", pattern)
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
	if len(problems) != 2 {
		t.Fatalf("want two problems (a and b), got %q", problems)
	}
}
