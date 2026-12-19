package buildgates

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// devcontainerCompose is the compose file the integration content tags read.
const devcontainerCompose = "build/docker/devcontainer/compose.yaml"

// contentTags runs `make integration-content-images` with DEVCONTAINER_COMPOSE
// set to a compose file with the given content, and returns the dev, softhsm
// and swtpm tags it prints.
func contentTags(t *testing.T, compose string) [3]string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "compose.yaml")
	if err := os.WriteFile(path, []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("make", "-s", "--no-print-directory", "-C", repoRoot, "integration-content-images", "DEVCONTAINER_COMPOSE="+path) // #nosec G204 -- a fixed target and a test file
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("make integration-content-images: %v\n%s", err, stderr.String())
	}
	f := strings.Fields(string(out))
	if len(f) != 3 {
		t.Fatalf("integration-content-images printed %q, want three tags", out)
	}
	return [3]string{f[0], f[1], f[2]}
}

// readCompose returns the devcontainer compose file.
func readCompose(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, devcontainerCompose))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// replaceOnce replaces old, which must occur exactly once in s.
func replaceOnce(t *testing.T, s, old, repl string) string {
	t.Helper()
	if n := strings.Count(s, old); n != 1 {
		t.Fatalf("%q occurs %d times in the compose file, want once", old, n)
	}
	return strings.Replace(s, old, repl, 1)
}

// changed reports, per image (dev, softhsm, swtpm), whether its tag differs.
func changed(a, b [3]string) [3]bool {
	return [3]bool{a[0] != b[0], a[1] != b[1], a[2] != b[2]}
}

// #3132: an edit to one service renames that service's image and no other,
// whether its key is plain or quoted, and an edit outside services renames
// all three.
func TestContentTagHashesItsOwnService(t *testing.T) {
	base := readCompose(t)
	const softhsmKey = "\n  softhsm:\n"
	edit := func(c, key string) string {
		return replaceOnce(t, c, key, key+"    labels: [edited]\n")
	}
	quoted := replaceOnce(t, base, softhsmKey, "\n  \"softhsm\":\n")
	single := replaceOnce(t, base, softhsmKey, "\n  'softhsm':\n")
	for _, tc := range []struct {
		name      string
		before    string
		after     string
		wantDelta [3]bool
	}{
		{"softhsm", base, edit(base, softhsmKey), [3]bool{false, true, false}},
		{"quoted softhsm", quoted, edit(quoted, "\n  \"softhsm\":\n"), [3]bool{false, true, false}},
		{"single-quoted softhsm", single, edit(single, "\n  'softhsm':\n"), [3]bool{false, true, false}},
		{"swtpm", base, edit(base, "\n  swtpm:\n"), [3]bool{false, false, true}},
		{"devcontainer", base, edit(base, "\n  devcontainer:\n"), [3]bool{true, false, false}},
		{"another service", base, edit(base, "\n  softfido:\n"), [3]bool{false, false, false}},
		{"top-level secrets", base, replaceOnce(t, base, "\nsecrets:\n", "\nsecrets:\n  edited:\n    environment: EDITED\n"), [3]bool{true, true, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := changed(contentTags(t, tc.before), contentTags(t, tc.after)); got != tc.wantDelta {
				t.Errorf("tags changed (dev, softhsm, swtpm) = %v, want %v", got, tc.wantDelta)
			}
		})
	}
}

// #3132: a layout the extractor cannot place is refused, with nothing on
// stdout, so no service's change can fall out of its tag; the Makefile then
// hashes the whole file, which an edit to any service changes.
func TestComposeServicePartRefusesUnsupportedLayouts(t *testing.T) {
	const head = "name: t\nx-a: &a\n  init: true\n"
	for _, tc := range []struct{ name, compose string }{
		{"flow services", head + "services: {softhsm: {image: x}}\n"},
		{"inline service value", head + "services:\n  softhsm: {image: x}\n"},
		{"anchor on the service key", head + "services:\n  softhsm: &s\n    image: x\n"},
		{"complex key", head + "services:\n  ? softhsm\n  : image: x\n"},
		{"merge into services", head + "services:\n  <<: *a\n  softhsm:\n    image: x\n"},
		{"under-indented line", head + "services:\n    softhsm:\n      image: x\n  swtpm:\n    image: y\n"},
		{"service named twice", head + "services:\n  softhsm:\n    image: x\n  softhsm:\n    image: y\n"},
		{"no such service", head + "services:\n  swtpm:\n    image: x\n"},
		{"no services", head},
		{"alias into another service", head + "services:\n  swtpm:\n    build: &b\n      context: .\n  softhsm:\n    build: *b\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, stderr, err := composeServicePart(t, tc.compose, "softhsm")
			if err == nil {
				t.Fatalf("accepted, printing %q", out)
			}
			if out != "" {
				t.Errorf("printed %q on a refusal", out)
			}
			if !strings.Contains(stderr, "compose-service-part.sh:") {
				t.Errorf("no reason on stderr: %q", stderr)
			}
		})
	}
	// The Makefile's fallback: a refused layout still renames the image on
	// an edit to another service.
	refused := replaceOnce(t, readCompose(t), "\n  swtpm:\n", "\n  swtpm: &refused\n")
	if got := changed(contentTags(t, refused), contentTags(t, replaceOnce(t, refused, "\n  softfido:\n", "\n  softfido:\n    labels: [edited]\n"))); got != [3]bool{true, true, true} {
		t.Errorf("with a refused layout an edit to another service changed (dev, softhsm, swtpm) = %v, want all", got)
	}
}

// The extractor keeps the header, its own block, its comments and the
// top-level sections after services, and drops the other services.
func TestComposeServicePartKeepsItsOwnBlock(t *testing.T) {
	const compose = "name: t\nx-a: &a\n  init: true\nservices:\n  one:\n    <<: *a\n    image: one # c\n\n  # two's comment\n  \"two\":\n    image: two\nvolumes:\n  v:\n"
	out, stderr, err := composeServicePart(t, compose, "two")
	if err != nil {
		t.Fatalf("refused: %v\n%s", err, stderr)
	}
	want := "name: t\nx-a: &a\n  init: true\nservices:\n  \"two\":\n    image: two\nvolumes:\n  v:\n"
	if out != want {
		t.Errorf("two's part = %q, want %q", out, want)
	}
	out, stderr, err = composeServicePart(t, compose, "one")
	if err != nil {
		t.Fatalf("refused: %v\n%s", err, stderr)
	}
	want = "name: t\nx-a: &a\n  init: true\nservices:\n  one:\n    <<: *a\n    image: one # c\n\n  # two's comment\nvolumes:\n  v:\n"
	if out != want {
		t.Errorf("one's part = %q, want %q", out, want)
	}
	for _, svc := range []string{"devcontainer", "softhsm", "swtpm"} {
		if _, stderr, err := composeServicePart(t, readCompose(t), svc); err != nil {
			t.Errorf("%s of %s refused: %v\n%s", svc, devcontainerCompose, err, stderr)
		}
	}
}

// #3132: make reads integration-images-push's immediate export of the content
// tags on every run, whatever the target; it must stand below the variables
// the tags read, so it holds the tags integration-content-images prints, and
// no run, an unrelated target's included, waits on its standard input.
func TestIntegrationImagesPushExportsTheContentTags(t *testing.T) {
	tags, err := exec.Command("make", "-s", "--no-print-directory", "-C", repoRoot, "integration-content-images").Output() // #nosec G204 -- a fixed target
	if err != nil {
		t.Fatalf("make integration-content-images: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// -p prints make's database: the target-specific value as make read it.
	cmd := exec.CommandContext(ctx, "make", "-p", "-n", "--no-print-directory", "-C", repoRoot, "help") // #nosec G204 -- a fixed target
	stdin, err := cmd.StdinPipe()                                                                       // held open: a read of it would wait
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close() }()
	db, err := cmd.Output()
	if ctx.Err() != nil {
		t.Fatal("make help waited on its standard input")
	}
	if err != nil {
		t.Fatalf("make -p help: %v", err)
	}
	const prefix = "integration-images-push: INTEGRATION_CONTENT_TAGS := "
	var got []string
	for _, line := range strings.Split(string(db), "\n") {
		if v, ok := strings.CutPrefix(line, prefix); ok {
			got = append(got, v)
		}
	}
	want := strings.TrimSpace(string(tags))
	if len(got) != 1 || got[0] != want {
		t.Errorf("integration-images-push exports INTEGRATION_CONTENT_TAGS %q, want once %q", got, want)
	}
}

// composeServicePart runs scripts/compose-service-part.sh on a compose file
// with the given content.
func composeServicePart(t *testing.T, compose, service string) (stdout, stderr string, err error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "compose.yaml")
	if err := os.WriteFile(path, []byte(compose), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(repoRoot, "scripts", "compose-service-part.sh"), path, service) // #nosec G204 -- the repository's script on a test file
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	return o.String(), e.String(), err
}
