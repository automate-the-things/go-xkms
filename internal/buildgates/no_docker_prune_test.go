package buildgates

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// dockerPrune matches a docker prune call. A prune on a shared Docker daemon
// is host-global: it deletes the pull leases of every other job on the host
// (#2591), so a CI job removes only the images it built, by name.
var dockerPrune = regexp.MustCompile(`docker( buildx)? (image|system|builder|container|volume|network) prune`)

// prunesIn returns "line: text" for each non-comment line of data that runs a
// docker prune.
func prunesIn(data []byte) []string {
	var hits []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || !dockerPrune.MatchString(line) {
			continue
		}
		hits = append(hits, strconv.Itoa(n)+": "+line)
	}
	return hits
}

// TestNoDockerPruneInCIPaths fails on any docker prune in the workflows, the
// root Makefile or scripts/*.sh.
func TestNoDockerPruneInCIPaths(t *testing.T) {
	var files []string
	err := filepath.WalkDir(filepath.Join(repoRoot, ".github", "workflows"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk workflows: %v", err)
	}
	scripts, err := filepath.Glob(filepath.Join(repoRoot, "scripts", "*.sh"))
	if err != nil {
		t.Fatalf("glob scripts: %v", err)
	}
	files = append(files, filepath.Join(repoRoot, "Makefile"))
	files = append(files, scripts...)
	for _, f := range files {
		data, err := os.ReadFile(f) // #nosec G304 -- the repository's own files
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, hit := range prunesIn(data) {
			t.Errorf("%s:%s: docker prune in a CI path; remove only the images the job built, by name", f, hit)
		}
	}
}

// TestNoDockerPruneScanCatchesEachForm checks the scan itself: each prune form
// is caught and comment lines are not.
func TestNoDockerPruneScanCatchesEachForm(t *testing.T) {
	for _, line := range []string{
		"docker image prune -f || true",
		"docker builder prune -af || true",
		"docker image prune --all --force",
		"sudo docker system prune -af --volumes",
		"docker buildx builder prune -f",
		"docker container prune -f",
		"docker volume prune -f",
		"docker network prune -f",
	} {
		if got := prunesIn([]byte("run: |\n  " + line + "\n")); len(got) != 1 || !strings.HasPrefix(got[0], "2: ") {
			t.Errorf("%q: got %v, want one hit on line 2", line, got)
		}
	}
	for _, line := range []string{
		"# docker image prune -f",
		"    # `sudo docker system prune -af --volumes` is host-global",
		"docker rmi go-xkms-ci-cli:1-1",
		"find . -name .git -prune -o -print",
	} {
		if got := prunesIn([]byte(line + "\n")); len(got) != 0 {
			t.Errorf("%q: got %v, want no hit", line, got)
		}
	}
}
