package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestDevcontainerDockerCLINegotiatesAPI guards PR #3446's Integration shard
// 10: the Kubernetes harness drives the devcontainer's docker CLI over the
// host's socket, and bookworm's apt docker.io (20.10, API 1.41) is refused
// by a Docker 29 daemon ("client version 1.41 is too old. Minimum supported
// API version is 1.44"). The devcontainer's docker is the pinned static
// client of DOCKER_CLI_VERSION (Docker 25 or later, API 1.44 or later), which
// negotiates the API version with daemons from Docker 25 to 29; it is
// sha256-checked, apt's docker.io is not installed, and nothing pins the API
// version with DOCKER_API_VERSION.
func TestDevcontainerDockerCLINegotiatesAPI(t *testing.T) {
	df, err := os.ReadFile(filepath.Join(repoRoot, "build/docker/devcontainer/Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	pins, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "tool-pins.sh"))
	if err != nil {
		t.Fatalf("read scripts/tool-pins.sh: %v", err)
	}

	m := regexp.MustCompile(`(?m)^DOCKER_CLI_VERSION=(\d+)\.\d+\.\d+\s*$`).FindSubmatch(pins)
	if m == nil {
		t.Fatal("scripts/tool-pins.sh has no DOCKER_CLI_VERSION=MAJOR.MINOR.PATCH pin")
	}
	if major, _ := strconv.Atoi(string(m[1])); major < 25 {
		t.Errorf("DOCKER_CLI_VERSION major %d: a client older than Docker 25 speaks below API 1.44, which Docker 29 refuses", major)
	}
	for _, pin := range []string{"DOCKER_CLI_SHA256_LINUX_AMD64", "DOCKER_CLI_SHA256_LINUX_ARM64"} {
		if !regexp.MustCompile(`(?m)^` + pin + `=[0-9a-f]{64}\s*$`).Match(pins) {
			t.Errorf("scripts/tool-pins.sh has no %s=<64 hex> pin", pin)
		}
	}

	src := string(df)
	for _, want := range []string{
		`docker-${DOCKER_CLI_VERSION}.tgz`,
		`https://download.docker.com/linux/static/stable/${docker_arch}/${docker_tgz}`,
		`echo "${docker_sum}  ${docker_tgz}" | sha256sum -c -`,
		`-C /devout --strip-components=1 docker/docker`,
		`COPY --from=tools /devout/ /usr/local/bin/`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("Dockerfile lacks %q: the devcontainer's docker is not the checked static client of DOCKER_CLI_VERSION", want)
		}
	}
	if regexp.MustCompile(`(?m)^\s*docker\.io\s*\\?\s*$`).MatchString(src) {
		t.Error("Dockerfile installs apt's docker.io (20.10, API 1.41), which a Docker 29 daemon refuses")
	}

	for _, f := range []string{"Makefile", "build/docker/devcontainer/Dockerfile", "test/integration/kubernetes/harness.go"} {
		b, err := os.ReadFile(filepath.Join(repoRoot, f))
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if strings.Contains(string(b), "DOCKER_API_VERSION=") {
			t.Errorf("%s sets DOCKER_API_VERSION: the docker CLI must negotiate the API version with the daemon", f)
		}
	}
}
