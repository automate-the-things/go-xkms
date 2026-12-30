package buildgates

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Docker compose builds through buildx bake, and bake refuses to read a file
// outside the directory it runs in unless the caller passes --allow=fs.read
// (issue #2932: a goproxy secret defaulting to /dev/null stopped
// make integration-images). Every compose secret file must therefore resolve
// inside the repository; a secret with nothing to carry reads an environment
// variable instead, which compose passes through without a file.

// composeVarRe matches ${VAR}, ${VAR:-default} and ${VAR-default}.
var composeVarRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}`)

// composeDefault interpolates s as compose would with every variable unset:
// each reference becomes its default, or empty without one.
func composeDefault(s string) string {
	return composeVarRe.ReplaceAllStringFunc(s, func(m string) string {
		return composeVarRe.FindStringSubmatch(m)[2]
	})
}

// bakeSourceProblems lists every build secret file in the compose files (paths relative to root) that,
// with no variable set, resolves outside root.
func bakeSourceProblems(root string, files []string) ([]string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	var problems []string
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(absRoot, file)) // #nosec G304 -- tracked compose files under the repository root
		if err != nil {
			return nil, err
		}
		var cf struct {
			Secrets map[string]struct {
				File string `yaml:"file"`
			} `yaml:"secrets"`
		}
		if err := yaml.Unmarshal(data, &cf); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		for name, s := range cf.Secrets {
			p := composeDefault(s.File)
			if p == "" {
				continue
			}
			if !filepath.IsAbs(p) {
				p = filepath.Join(absRoot, filepath.Dir(file), p)
			}
			rel, err := filepath.Rel(absRoot, filepath.Clean(p))
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				problems = append(problems, fmt.Sprintf("%s: secret %s file %q resolves outside the repository; compose bake refuses it without --allow=fs.read", file, name, s.File))
			}
		}
	}
	sort.Strings(problems)
	return problems, nil
}

func TestComposeBuildSourcesStayInsideTheRepository(t *testing.T) {
	out, err := exec.Command("git", "-C", repoRoot, "ls-files", "--", "*compose*.yml", "*compose*.yaml").Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	files := strings.Fields(string(out))
	if len(files) == 0 {
		t.Fatal("no compose files found")
	}
	problems, err := bakeSourceProblems(repoRoot, files)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func TestBakeSourceProblemsCatchesOutOfRepoSources(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	compose := `services:
  app:
    build:
      context: .
      secrets: [ok, env, devnull, abs, up]
secrets:
  ok:
    file: ./ok.env
  env:
    environment: SOME_VAR
  devnull:
    file: ${UNSET_FILE_VAR:-/dev/null}
  abs:
    file: /etc/hostname
  up:
    file: ../../outside.env
`
	if err := os.WriteFile(filepath.Join(root, "sub", "compose.yaml"), []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}
	problems, err := bakeSourceProblems(root, []string{"sub/compose.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"secret abs file", "secret devnull file", "secret up file"}
	if len(problems) != len(want) {
		t.Fatalf("got %d problems, want %d: %q", len(problems), len(want), problems)
	}
	for i, w := range want {
		if !strings.Contains(problems[i], w) {
			t.Errorf("problem %d = %q, want it to mention %q", i, problems[i], w)
		}
	}
}
