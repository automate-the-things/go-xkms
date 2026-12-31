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

// rootSoftHSMBuild finds the root Dockerfile's SoftHSM build and the prefix it
// passes to scripts/build-softhsm.sh, if any. softhsmDefaultPrefix finds the
// prefix the script uses when it is given none.
var (
	rootSoftHSMBuild     = regexp.MustCompile(`(?m)^RUN DESTDIR=\S+ sh /build/build-softhsm\.sh(?: (\S+))?$`)
	softhsmDefaultPrefix = regexp.MustCompile(`(?m)^prefix=\$\{1:-(/[^}\s]+)\}$`)
)

// installedSoftHSM is the PKCS#11 library the root Dockerfile installs.
func installedSoftHSM(t *testing.T) string {
	t.Helper()
	m := rootSoftHSMBuild.FindStringSubmatch(readCacheFile(t, "Dockerfile"))
	if m == nil {
		t.Fatal("the root Dockerfile runs no build-softhsm.sh: there is no installed library to compare with")
	}
	prefix := m[1]
	if prefix == "" {
		d := softhsmDefaultPrefix.FindStringSubmatch(readCacheFile(t, softhsmScript))
		if d == nil {
			t.Fatalf("the root Dockerfile passes no prefix and %s names no default: there is no installed library to compare with", softhsmScript)
		}
		prefix = d[1]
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

// stackMounts returns the mounts of one service by target, as compose merges
// them: a later file replaces the mount at a target, and the whole list only
// with the tags !override and !reset.
func stackMounts(files []string, content map[string]string, service string) (map[string]stackMount, error) {
	mounts := map[string]stackMount{}
	for _, f := range files {
		var doc struct {
			Services map[string]struct {
				Volumes yaml.Node `yaml:"volumes"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(content[f]), &doc); err != nil {
			return nil, fmt.Errorf("parse %s: %w", f, err)
		}
		volumes := doc.Services[service].Volumes
		if volumes.Tag == "!override" || volumes.Tag == "!reset" {
			clear(mounts)
		}
		if volumes.Tag == "!reset" {
			continue
		}
		for _, v := range volumes.Content {
			var m stackMount
			var short string
			if v.Decode(&short) == nil {
				m = shortMount(short)
			} else if err := v.Decode(&m); err != nil {
				return nil, fmt.Errorf("%s service %s: a volume does not parse: %w", f, service, err)
			}
			mounts[path.Clean(m.Target)] = m
		}
	}
	return mounts, nil
}

// stackMount is a compose volume entry in its long form.
type stackMount struct {
	Type   string `yaml:"type"`
	Source string `yaml:"source"`
	Target string `yaml:"target"`
}

// shortMount reads source:target[:options]. A source that is no path names a
// volume, and an entry without a source is an anonymous one.
func shortMount(entry string) stackMount {
	source, rest, found := strings.Cut(entry, ":")
	if !found {
		return stackMount{Type: "volume", Target: entry}
	}
	target, _, _ := strings.Cut(rest, ":")
	m := stackMount{Type: "volume", Source: source, Target: target}
	if strings.HasPrefix(source, ".") || strings.HasPrefix(source, "/") || strings.HasPrefix(source, "~") {
		m.Type = "bind"
	}
	return m
}

// checkoutMountProblem says what is wrong with the mount a service has at
// /workspace, where its command runs. It is empty when the checkout root is
// bound there.
func checkoutMountProblem(files []string, content map[string]string, service string) (string, error) {
	mounts, err := stackMounts(files, content, service)
	if err != nil {
		return "", err
	}
	m, ok := mounts["/workspace"]
	switch {
	case !ok:
		return fmt.Sprintf("service %s mounts nothing at /workspace: it tests the sources of its image, not this checkout", service), nil
	case m.Type != "bind" || m.Source == "" || path.Clean(m.Source) != ".":
		return fmt.Sprintf("service %s mounts %s %q at /workspace; want a bind mount of the checkout root (.)", service, m.Type, m.Source), nil
	}
	return "", nil
}

// stackSuites are the packages the compose stack can serve: they need no more
// than the TPM simulator and SoftHSM.
var stackSuites = []string{"./test/integration/pkcs8", "./test/integration/crypto", "./test/integration/pkcs11"}

// suiteCommandProblem says what is wrong with the command of a service that
// runs integration suites. The last file that sets one wins. It must be a plain
// go test of exactly stackSuites with -count=1, because a cached result does
// not reach the simulator. A flag that is not known here is refused: it could
// leave tests out, or take the next word as its value.
func suiteCommandProblem(files []string, content map[string]string, service string) (string, error) {
	var words []string
	for _, f := range files {
		var doc struct {
			Services map[string]struct {
				Command yaml.Node `yaml:"command"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(content[f]), &doc); err != nil {
			return "", fmt.Errorf("parse %s: %w", f, err)
		}
		command := doc.Services[service].Command
		if command.Kind == 0 {
			continue
		}
		words = strings.Fields(command.Value)
		for _, n := range command.Content {
			words = append(words, n.Value)
		}
	}
	if len(words) == 0 {
		return fmt.Sprintf("service %s names no command: it runs the default of its image", service), nil
	}
	if len(words) < 2 || words[0] != "go" || words[1] != "test" {
		return fmt.Sprintf("service %s runs %q; want a plain go test command", service, words), nil
	}
	uncached := false
	var packages []string
	for _, w := range words[2:] {
		switch {
		case w == "-count=1":
			uncached = true
		case w == "-v", strings.HasPrefix(w, "-tags="), strings.HasPrefix(w, "-timeout="):
		case strings.HasPrefix(w, "-"):
			return fmt.Sprintf("service %s passes %s to go test; want only -v, -count=1, -tags= and -timeout=", service, w), nil
		case !slices.Contains(stackSuites, w):
			return fmt.Sprintf("service %s runs %s; its stack can serve only %q", service, w, stackSuites), nil
		default:
			packages = append(packages, w)
		}
	}
	for _, p := range stackSuites {
		if !slices.Contains(packages, p) {
			return fmt.Sprintf("service %s does not run %s, which its stack can serve", service, p), nil
		}
	}
	if !uncached {
		return fmt.Sprintf("service %s runs go test without -count=1: a cached result does not use the simulator", service), nil
	}
	return "", nil
}

// finalStageInstalls reports whether an apt install in the last stage of a
// Dockerfile, the one its image is made of, names the package.
func finalStageInstalls(dockerfile, pkg string) bool {
	installs := false
	continued := false
	var words []string
	for line := range strings.Lines(dockerfile) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if !continued {
			words = nil
		}
		line, continued = strings.CutSuffix(line, "\\")
		words = append(words, strings.Fields(line)...)
		if continued || len(words) == 0 {
			continue
		}
		switch words[0] {
		case "FROM":
			installs = false
		case "RUN":
			at := slices.Index(words, "install")
			if at < 0 {
				continue
			}
			args := words[at:]
			if end := slices.Index(args, "&&"); end >= 0 {
				args = args[:end]
			}
			installs = installs || slices.Contains(args, pkg)
		}
	}
	return installs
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
	problem, err := checkoutMountProblem(testStackFiles, content, "test-runner")
	if err != nil {
		t.Fatal(err)
	}
	if problem != "" {
		t.Error(problem)
	}
	problem, err = suiteCommandProblem(testStackFiles, content, "integration-test")
	if err != nil {
		t.Fatal(err)
	}
	if problem != "" {
		t.Error(problem)
	}
	if !finalStageInstalls(readCacheFile(t, "Dockerfile"), "jq") {
		t.Error("the last stage of the root Dockerfile installs no jq: test-runner runs make test in it, and the script tests need jq")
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

// TestComposeCheckoutMountCheckCatchesARegression: only a bind mount of the
// checkout root at /workspace passes, read after the overlay is merged.
func TestComposeCheckoutMountCheckCatchesARegression(t *testing.T) {
	for _, c := range []struct {
		name, base, overlay string
		ok                  bool
	}{
		{"the root", "{volumes: ['.:/workspace']}", "{}", true},
		{"the root with an option", "{volumes: ['./:/workspace/:cached']}", "{}", true},
		{"the root in the long form", "{volumes: [{type: bind, source: ., target: /workspace}]}", "{}", true},
		{"the root from the overlay", "{volumes: ['./test:/workspace']}", "{volumes: ['.:/workspace:cached']}", true},
		{"an overlay with another target", "{volumes: ['.:/workspace']}", "{volumes: ['./test:/x']}", true},
		{"the wrong directory", "{volumes: ['./test:/workspace']}", "{}", false},
		{"the wrong directory in the long form", "{volumes: [{type: bind, source: ./test, target: /workspace}]}", "{}", false},
		{"no volumes", "{image: x}", "{}", false},
		{"no mount at the target", "{volumes: ['.:/src', 'tokens:/tokens']}", "{}", false},
		{"a named volume", "{volumes: ['sources:/workspace']}", "{}", false},
		{"a named volume in the long form", "{volumes: [{type: volume, source: sources, target: /workspace}]}", "{}", false},
		{"an anonymous volume", "{volumes: [/workspace]}", "{}", false},
		{"a long form without a source", "{volumes: [{type: bind, target: /workspace}]}", "{}", false},
		{"an overlay with the wrong directory", "{volumes: ['.:/workspace']}", "{volumes: ['./test:/workspace:cached']}", false},
		{"an overlay with the wrong directory in the long form", "{volumes: ['.:/workspace']}", "{volumes: [{type: bind, source: ./test, target: /workspace}]}", false},
		{"an overlay that overrides the list", "{volumes: ['.:/workspace']}", "{volumes: !override ['tokens:/tokens']}", false},
		{"an overlay that resets the list", "{volumes: ['.:/workspace']}", "{volumes: !reset []}", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			content := map[string]string{"base": "services: {s: " + c.base + "}", "overlay": "services: {s: " + c.overlay + "}"}
			problem, err := checkoutMountProblem([]string{"base", "overlay"}, content, "s")
			if err != nil {
				t.Fatal(err)
			}
			if (problem == "") != c.ok {
				t.Errorf("got problem %q; want a pass: %t", problem, c.ok)
			}
		})
	}
}

// TestComposeSuiteCommandCheckCatchesARegression: only an uncached go test of
// exactly the supported packages passes, read from the last file that sets it.
func TestComposeSuiteCommandCheckCatchesARegression(t *testing.T) {
	const three = "./test/integration/pkcs8, ./test/integration/crypto, ./test/integration/pkcs11"
	const good = "{command: [go, test, -v, -count=1, '-tags=integration,pkcs11', " + three + "]}"
	for _, c := range []struct {
		name, base, overlay string
		ok                  bool
	}{
		{"the supported packages", good, "{restart: 'no'}", true},
		{"the supported packages in one line", "{command: go test -count=1 ./test/integration/pkcs11 ./test/integration/crypto ./test/integration/pkcs8}", "{}", true},
		{"the supported packages from the overlay", "{command: [go, test, ./...]}", good, true},
		{"a package left out", "{command: [go, test, -count=1, ./test/integration/pkcs8, ./test/integration/crypto]}", "{}", false},
		{"an unsupported package added", "{command: [go, test, -count=1, " + three + ", ./test/integration/api]}", "{}", false},
		{"the packages below a supported one", "{command: [go, test, -count=1, " + three + "/...]}", "{}", false},
		{"no -count=1", "{command: [go, test, -v, " + three + "]}", "{}", false},
		{"another count after it", "{command: [go, test, -count=1, -count=0, " + three + "]}", "{}", false},
		{"no -count=1 from the overlay", good, "{command: [go, test, " + three + "]}", false},
		{"a test filter", "{command: [go, test, -count=1, -run=TestRand, " + three + "]}", "{}", false},
		{"a package that is a flag's value", "{command: [go, test, -count=1, -run, " + three + "]}", "{}", false},
		{"every suite", "{command: [go, test, -count=1, ./test/integration/...]}", "{}", false},
		{"every suite beside the supported packages", "{command: [go, test, -count=1, " + three + ", ./test/integration/...]}", "{}", false},
		{"every package", "{command: [go, test, -count=1, ./...]}", "{}", false},
		{"a shell line", "{command: \"sh -c 'go test -count=1 ./test/integration/...'\"}", "{}", false},
		{"another command", "{command: [make, integration-test]}", "{}", false},
		{"no command", "{image: x}", "{}", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			content := map[string]string{"base": "services: {s: " + c.base + "}", "overlay": "services: {s: " + c.overlay + "}"}
			problem, err := suiteCommandProblem([]string{"base", "overlay"}, content, "s")
			if err != nil {
				t.Fatal(err)
			}
			if (problem == "") != c.ok {
				t.Errorf("got problem %q; want a pass: %t", problem, c.ok)
			}
		})
	}
}

// TestComposeRunnerImageCheckCatchesARegression: only an apt install in the
// last stage counts.
func TestComposeRunnerImageCheckCatchesARegression(t *testing.T) {
	for _, c := range []struct {
		name, dockerfile string
		want             bool
	}{
		{"the last stage", "FROM a AS b\nFROM c\nRUN apt update && apt install -y \\\n    x \\\n    jq \\\n    && rm -rf /y\n", true},
		{"an earlier stage", "FROM a AS b\nRUN apt install -y jq\nFROM c\nRUN apt install -y x\n", false},
		{"a comment", "FROM a\nRUN apt install -y \\\n    # jq\n    x\n", false},
		{"a word after the install", "FROM a\nRUN apt install -y x && echo jq\n", false},
		{"another package", "FROM a\nRUN apt install -y jq-doc\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := finalStageInstalls(c.dockerfile, "jq"); got != c.want {
				t.Errorf("got %t; want %t", got, c.want)
			}
		})
	}
}
