package buildgates

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// testStackFiles are the compose files loaded from the repository root, in the
// order `make compose-test-integration` names them. Compose resolves the
// relative paths of all of them from the directory of the first.
var testStackFiles = []string{"docker-compose.yml", "test/docker/docker-compose.test.yml"}

// rootSoftHSMBuild finds the root Dockerfile's SoftHSM build and its optional
// prefix; scripts/build-softhsm.sh installs under /usr without one.
var rootSoftHSMBuild = regexp.MustCompile(`(?m)^RUN DESTDIR=\S+ sh /build/build-softhsm\.sh(?: (\S+))?$`)

// installedSoftHSM is the PKCS#11 library the root Dockerfile installs.
func installedSoftHSM(t *testing.T) string {
	t.Helper()
	m := rootSoftHSMBuild.FindStringSubmatch(readCacheFile(t, "Dockerfile"))
	if m == nil {
		t.Fatal("the root Dockerfile runs no build-softhsm.sh: the parse found nothing to compare with")
	}
	prefix := m[1]
	if prefix == "" {
		prefix = "/usr"
	}
	return prefix + "/lib/softhsm/libsofthsm2.so"
}

// stackPairs reads a compose value written as a list of key<sep>value entries
// or as a mapping.
func stackPairs(n yaml.Node, sep string) map[string]string {
	pairs := map[string]string{}
	switch n.Kind {
	case yaml.SequenceNode:
		for _, e := range n.Content {
			k, v, _ := strings.Cut(e.Value, sep)
			pairs[k] = v
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			pairs[n.Content[i].Value] = n.Content[i+1].Value
		}
	}
	return pairs
}

// leavesCheckout reports whether a path relative to the repository root points
// outside it. An absolute path and a volume name do not.
func leavesCheckout(p string) bool {
	c := path.Clean(p)
	return c == ".." || strings.HasPrefix(c, "../")
}

// testStackProblems: no build context or bind mount of the files, merged by
// service, leaves the checkout, and a service of the root Dockerfile's image
// names no PKCS#11 library but lib. It returns the problems and the number of
// library settings it compared.
func testStackProblems(files []string, content map[string]string, lib string) ([]string, int, error) {
	type service struct {
		Build       yaml.Node   `yaml:"build"`
		Volumes     []yaml.Node `yaml:"volumes"`
		Environment yaml.Node   `yaml:"environment"`
	}
	var problems []string
	rootImage := map[string]bool{}
	env := map[string]map[string]string{}
	for _, f := range files {
		var doc struct {
			Services map[string]service `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(content[f]), &doc); err != nil {
			return nil, 0, fmt.Errorf("parse %s: %w", f, err)
		}
		for name, svc := range doc.Services {
			var build struct {
				Context            string    `yaml:"context"`
				Dockerfile         string    `yaml:"dockerfile"`
				AdditionalContexts yaml.Node `yaml:"additional_contexts"`
			}
			switch svc.Build.Kind {
			case 0:
			case yaml.ScalarNode:
				build.Context = svc.Build.Value
			default:
				if err := svc.Build.Decode(&build); err != nil {
					return nil, 0, fmt.Errorf("%s service %s: its build does not parse: %w", f, name, err)
				}
			}
			if svc.Build.Kind != 0 {
				if build.Dockerfile == "" {
					build.Dockerfile = "Dockerfile"
				}
				rootImage[name] = path.Join(build.Context, build.Dockerfile) == "Dockerfile"
				contexts := []string{build.Context}
				for _, c := range stackPairs(build.AdditionalContexts, "=") {
					contexts = append(contexts, c)
				}
				for _, c := range contexts {
					if leavesCheckout(c) {
						problems = append(problems, fmt.Sprintf("%s service %s builds from %s, outside the checkout: the path is resolved from the repository root", f, name, c))
					}
				}
			}
			for _, v := range svc.Volumes {
				source, _, _ := strings.Cut(v.Value, ":")
				if v.Kind == yaml.MappingNode {
					source = stackPairs(v, "")["source"]
				}
				if leavesCheckout(source) {
					problems = append(problems, fmt.Sprintf("%s service %s mounts %s, outside the checkout: the path is resolved from the repository root", f, name, source))
				}
			}
			if env[name] == nil {
				env[name] = map[string]string{}
			}
			for k, v := range stackPairs(svc.Environment, "=") {
				env[name][k] = v
			}
		}
	}
	compared := 0
	for name, vars := range env {
		if !rootImage[name] {
			continue
		}
		for k, v := range vars {
			if !strings.HasSuffix(k, "PKCS11_LIBRARY") && path.Base(v) != path.Base(lib) {
				continue
			}
			compared++
			if v != lib {
				problems = append(problems, fmt.Sprintf("service %s sets %s=%s; the root Dockerfile installs %s", name, k, v, lib))
			}
		}
	}
	slices.Sort(problems)
	return problems, compared, nil
}

// TestComposeTestStacksStartWhatTheyName: the stack of `make
// compose-test-integration` builds and mounts this checkout, and its test
// services load the PKCS#11 library their image has.
func TestComposeTestStacksStartWhatTheyName(t *testing.T) {
	content := map[string]string{}
	for _, f := range testStackFiles {
		content[f] = readCacheFile(t, f)
	}
	problems, compared, err := testStackProblems(testStackFiles, content, installedSoftHSM(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	if compared < 3 {
		t.Errorf("compared %d PKCS#11 library settings; want at least those of integration-test, dev and test-runner: the parse found too little", compared)
	}
}

// TestComposeTestStackCheckCatchesARegression: the check fails each broken form
// and leaves a service with an image of its own alone.
func TestComposeTestStackCheckCatchesARegression(t *testing.T) {
	const lib = "/usr/lib/softhsm/libsofthsm2.so"
	const other = "/usr/local/lib/softhsm/libsofthsm2.so"
	for _, c := range []struct {
		name, base, overlay string
		want                int
	}{
		{"a correct stack", "{build: ., volumes: ['.:/workspace', 'tokens:/tokens', '/run/x:/x'], environment: [PKCS11_LIBRARY=" + lib + "]}", "{restart: 'no'}", 0},
		{"another image's library", "{build: {context: test/docker/softhsm}, environment: [PKCS11_LIBRARY=" + other + "]}", "{}", 0},
		{"a context above the root", "{build: {context: ..}}", "{}", 1},
		{"a short context above the root", "{build: ./../x}", "{}", 1},
		{"a named context above the root", "{build: {context: ., additional_contexts: {scripts: ../scripts}}}", "{}", 1},
		{"a mount above the root", "{volumes: ['..:/workspace:cached']}", "{}", 1},
		{"a long mount above the root", "{volumes: [{type: bind, source: ../x, target: /x}]}", "{}", 1},
		{"a library that is not installed", "{build: ., environment: {PKCS11_LIBRARY: " + other + "}}", "{}", 1},
		{"an overlay's library that is not installed", "{build: {context: .}}", "{environment: [SOFTHSM2_LIB=" + other + "]}", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			content := map[string]string{"base": "services: {s: " + c.base + "}", "overlay": "services: {s: " + c.overlay + "}"}
			problems, _, err := testStackProblems([]string{"base", "overlay"}, content, lib)
			if err != nil {
				t.Fatal(err)
			}
			if len(problems) != c.want {
				t.Errorf("got problems %q; want %d", problems, c.want)
			}
		})
	}
}
