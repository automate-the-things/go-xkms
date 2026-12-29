package buildgates

import (
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A proxy or cache address reaches an image build only as a BuildKit secret
// (Makefile GOPROXY_SECRET, the apt_proxy and apk_mirror secrets). A build
// argument, an ARG or an ENV that carries one lands in the image history, so
// the scan below fails on any of them (#2784).

var (
	buildArgFlag = regexp.MustCompile(`--build-arg[= ]+["']?([A-Za-z_][A-Za-z0-9_]*)(=[^ \t]*)?`)
	varReference = regexp.MustCompile(`\$[({]+([A-Za-z_][A-Za-z0-9_]*)`)
	argLine      = regexp.MustCompile(`^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)`)
	envLine      = regexp.MustCompile(`^\s*ENV\s+(.*)$`)
	envPair      = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|[^ \t]*)`)
)

// proxyName reports whether a variable name names a proxy or a LAN cache.
func proxyName(name string) bool {
	upper := strings.ToUpper(name)
	return strings.Contains(upper, "PROXY") || strings.Contains(upper, "DEVCACHE_")
}

// fixedProxyValue reports whether an ENV proxy value is a fixed public
// literal: off, direct, an in-image file:/// path, or https URLs on a public
// host name, joined by `,`
// or `|`, with no variable expansion.
func fixedProxyValue(value string) bool {
	value = strings.Trim(value, `"'`)
	if value == "" || strings.Contains(value, "$") {
		return false
	}
	for _, entry := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '|' }) {
		// A file:// entry is a fixed path inside the image (the devcontainer's
		// seeded module cache), not a network address.
		if entry == "off" || entry == "direct" || strings.HasPrefix(entry, "file:///") {
			continue
		}
		host, ok := strings.CutPrefix(entry, "https://")
		if !ok {
			return false
		}
		host, _, _ = strings.Cut(host, "/")
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if net.ParseIP(host) != nil || !strings.Contains(host, ".") || strings.HasSuffix(host, ".lan") ||
			strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return false
		}
	}
	return true
}

// buildArgProblems returns the --build-arg flags in a build recipe or script
// whose name, or a variable whose value they expand, names a proxy or cache.
func buildArgProblems(path, body string) []string {
	var problems []string
	for i, line := range strings.Split(body, "\n") {
		for _, m := range buildArgFlag.FindAllStringSubmatch(line, -1) {
			bad := proxyName(m[1])
			for _, ref := range varReference.FindAllStringSubmatch(m[2], -1) {
				bad = bad || proxyName(ref[1])
			}
			if bad {
				problems = append(problems, path+":"+strconv.Itoa(i+1)+": --build-arg "+m[1]+" passes a proxy or cache address; use a BuildKit secret")
			}
		}
	}
	return problems
}

// dockerfileProxyProblems returns the ARG and ENV instructions of a
// Dockerfile that carry a proxy or cache address into the image.
func dockerfileProxyProblems(path, body string) []string {
	var problems []string
	lines := strings.Split(strings.ReplaceAll(body, "\\\n", " "), "\n")
	for i, line := range lines {
		if m := argLine.FindStringSubmatch(line); m != nil && proxyName(m[1]) {
			problems = append(problems, path+": instruction "+strconv.Itoa(i+1)+": ARG "+m[1]+" declares a proxy or cache address; use a BuildKit secret")
		}
		m := envLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pairs := envPair.FindAllStringSubmatch(m[1], -1)
		if pairs == nil {
			// Legacy form: ENV NAME value.
			if f := strings.Fields(m[1]); len(f) > 0 {
				pairs = [][]string{{"", f[0], strings.Join(f[1:], " ")}}
			}
		}
		for _, p := range pairs {
			if proxyName(p[1]) && (strings.Contains(strings.ToUpper(p[1]), "DEVCACHE_") || !fixedProxyValue(p[2])) {
				problems = append(problems, path+": instruction "+strconv.Itoa(i+1)+": ENV "+p[1]+" is not a fixed public value (off, direct or a public https URL)")
			}
		}
	}
	return problems
}

// proxySecretProblems scans root's Makefile, every *.mk, scripts/** and
// every Dockerfile under the root, build/ and test/.
func proxySecretProblems(root string) ([]string, error) {
	var problems []string
	read := func(path string) (string, error) {
		b, err := os.ReadFile(path)
		return string(b), err
	}
	rel := func(path string) string {
		if r, err := filepath.Rel(root, path); err == nil {
			return filepath.ToSlash(r)
		}
		return path
	}
	isDockerfile := func(name string) bool {
		return strings.HasPrefix(name, "Dockerfile") || strings.HasSuffix(name, ".Dockerfile")
	}

	rootEntries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	for _, e := range rootEntries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		path := filepath.Join(root, name)
		switch {
		case name == "Makefile" || strings.HasSuffix(name, ".mk"):
			body, err := read(path)
			if err != nil {
				return nil, err
			}
			problems = append(problems, buildArgProblems(rel(path), body)...)
		case isDockerfile(name):
			body, err := read(path)
			if err != nil {
				return nil, err
			}
			problems = append(problems, dockerfileProxyProblems(rel(path), body)...)
		}
	}

	for _, dir := range []string{"scripts", "build", "test"} {
		start := filepath.Join(root, dir)
		if _, err := os.Stat(start); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(start, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			name := d.Name()
			docker := isDockerfile(name)
			if !docker && dir != "scripts" && !strings.HasSuffix(name, ".mk") {
				return nil
			}
			body, err := read(path)
			if err != nil {
				return err
			}
			if docker {
				problems = append(problems, dockerfileProxyProblems(rel(path), body)...)
			} else {
				problems = append(problems, buildArgProblems(rel(path), body)...)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return problems, nil
}

func TestImageBuildsTakeProxiesOnlyAsSecrets(t *testing.T) {
	problems, err := proxySecretProblems(repoRoot)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func TestProxySecretProblemsCatchAPlantedProxy(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"Makefile": "build:\n\tdocker build \\\n\t\t--build-arg GO_IMAGE=$(GO_IMAGE) \\\n" +
			"\t\t--build-arg GO_BUILD_PROXY=$(GO_BUILD_PROXY) \\\n\t\t-f build/Dockerfile .\n",
		"scripts/build.sh": "docker build --build-arg \"GOPATH_HINT=${DEVCACHE_GOPROXY}\" .\n",
		"build/Dockerfile": "FROM scratch\nARG GO_IMAGE\nARG GO_BUILD_PROXY\n" +
			"ENV GOPROXY=$GO_BUILD_PROXY\nENV GOPROXY=off\nENV GOPROXY=https://proxy.golang.org,direct\n",
		"test/x/Dockerfile.test": "FROM scratch\nENV HTTPS_PROXY=${DEVCACHE_APT_PROXY}\nENV GOPROXY=direct\n",
	}
	for name, body := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	problems, err := proxySecretProblems(root)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	want := []string{
		"Makefile:4: --build-arg GO_BUILD_PROXY",
		"scripts/build.sh:1: --build-arg GOPATH_HINT",
		"build/Dockerfile: instruction 3: ARG GO_BUILD_PROXY",
		"build/Dockerfile: instruction 4: ENV GOPROXY",
		"test/x/Dockerfile.test: instruction 2: ENV HTTPS_PROXY",
	}
	if len(problems) != len(want) {
		t.Fatalf("want %d problems, got %d: %q", len(want), len(problems), problems)
	}
	for _, w := range want {
		found := false
		for _, p := range problems {
			found = found || strings.HasPrefix(p, w)
		}
		if !found {
			t.Errorf("no problem starting %q in %q", w, problems)
		}
	}
}
