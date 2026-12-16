package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestToolchainGrpcurlModulePins guards DS-11403: Trivy refuses the toolchain
// image over fixed HIGH vulnerabilities in the modules grpcurl is built
// with. The grpcurl `go get` in the devcontainer Dockerfile must raise
// go-jose to v4.1.6 or later and golang.org/x/net to v0.62.0 or later,
// directly or through a scripts/tool-pins.sh pin.
func TestToolchainGrpcurlModulePins(t *testing.T) {
	df, err := os.ReadFile(filepath.Join(repoRoot, "build/docker/devcontainer/Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	pinsSrc, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "tool-pins.sh"))
	if err != nil {
		t.Fatalf("read scripts/tool-pins.sh: %v", err)
	}
	pins := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^([A-Z0-9_]+)=(\S+)\s*$`).FindAllStringSubmatch(string(pinsSrc), -1) {
		pins[m[1]] = m[2]
	}

	// golang.org/x/net is pinned once, as XNET_VERSION: every go get that
	// raises it names the pin, never a literal version.
	xnet, ok := pins["XNET_VERSION"]
	if !ok {
		t.Error("scripts/tool-pins.sh has no XNET_VERSION pin for golang.org/x/net")
	} else if !versionAtLeast(t, xnet, "v0.62.0") {
		t.Errorf("scripts/tool-pins.sh XNET_VERSION=%s; Trivy needs v0.62.0 or later", xnet)
	}
	lines := strings.Split(string(df), "\n")
	for i, line := range lines {
		if strings.Contains(line, "golang.org/x/net@v") {
			t.Errorf("Dockerfile:%d names a literal golang.org/x/net@v version; use ${XNET_VERSION}", i+1)
		}
	}

	var getLine string
	for _, line := range lines {
		if strings.Contains(line, "go get github.com/fullstorydev/grpcurl/cmd/grpcurl@") {
			getLine = line
			break
		}
	}
	if getLine == "" {
		t.Fatal("Dockerfile: no `go get github.com/fullstorydev/grpcurl/cmd/grpcurl@` line")
	}

	for _, want := range []struct{ module, min, pin string }{
		{"github.com/go-jose/go-jose/v4", "v4.1.6", ""},
		{"golang.org/x/net", "v0.62.0", "XNET_VERSION"},
	} {
		m := regexp.MustCompile(regexp.QuoteMeta(want.module) + `@(\S+)`).FindStringSubmatch(getLine)
		if m == nil {
			t.Errorf("grpcurl go get does not name %s (needs %s or later)", want.module, want.min)
			continue
		}
		v := m[1]
		ref := regexp.MustCompile(`^\$\{?([A-Z0-9_]+)\}?$`).FindStringSubmatch(v)
		if want.pin != "" && (ref == nil || ref[1] != want.pin) {
			t.Errorf("grpcurl go get names %s@%s; it must name ${%s}", want.module, v, want.pin)
			continue
		}
		if ref != nil {
			pinned, ok := pins[ref[1]]
			if !ok {
				t.Errorf("grpcurl go get names %s@%s, but scripts/tool-pins.sh has no %s", want.module, v, ref[1])
				continue
			}
			v = pinned
		}
		if !versionAtLeast(t, v, want.min) {
			t.Errorf("grpcurl go get names %s@%s; Trivy needs %s or later", want.module, v, want.min)
		}
	}
}

// versionAtLeast compares vMAJOR.MINOR.PATCH release versions.
func versionAtLeast(t *testing.T, got, min string) bool {
	t.Helper()
	parse := func(s string) [3]int {
		var out [3]int
		parts := strings.SplitN(strings.TrimPrefix(s, "v"), ".", 3)
		if len(parts) != 3 {
			t.Fatalf("version %q is not vMAJOR.MINOR.PATCH", s)
		}
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil {
				t.Fatalf("version %q is not vMAJOR.MINOR.PATCH", s)
			}
			out[i] = n
		}
		return out
	}
	g, m := parse(got), parse(min)
	for i := range g {
		if g[i] != m[i] {
			return g[i] > m[i]
		}
	}
	return true
}
