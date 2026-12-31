package buildgates

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// minioName matches the removed backend name in any spelling (tag, WITH_
// toggle, prose). The minio/minlz compression module that go.mod pulls in
// indirectly is not the backend.
var minioName = regexp.MustCompile(`(?i)minio(/minlz)?`)

// namesMinio reports whether line names the removed backend.
func namesMinio(line string) bool {
	for _, m := range minioName.FindAllString(line, -1) {
		if !strings.HasSuffix(m, "/minlz") {
			return true
		}
	}
	return false
}

func TestNamesMinio(t *testing.T) {
	for _, line := range []string{
		"WITH_MINIO ?= 1",
		"BUILD_TAGS += minio",
		"MinIO object storage",
		"github.com/minio/minlz and minio",
	} {
		if !namesMinio(line) {
			t.Errorf("%q names the backend but is not matched", line)
		}
	}
	for _, line := range []string{
		"github.com/minio/minlz v1.1.0 // indirect",
		"SERVER_BUILD_TAGS := awss3 gcpstorage",
	} {
		if namesMinio(line) {
			t.Errorf("%q does not name the backend but is matched", line)
		}
	}
}

// TestMinioBackendRemoved: go-objstore has no minio provider or build tag, an
// S3-compatible server is reached by its s3 provider with the endpoint setting
// (#3958). The Makefile, the workflows, the docs and the sources must not name
// the backend again.
func TestMinioBackendRemoved(t *testing.T) {
	check := func(path string) error {
		data, err := os.ReadFile(path) // #nosec G304 -- a file of this repository
		if err != nil {
			return err
		}
		if !minioName.Match(data) {
			return nil
		}
		for i, line := range strings.Split(string(data), "\n") {
			if namesMinio(line) {
				t.Errorf("%s:%d names the removed minio backend; use the s3 backend with endpoint: %s",
					filepath.ToSlash(path), i+1, strings.TrimSpace(line))
			}
		}
		return nil
	}

	if err := check(filepath.Join(repoRoot, "Makefile")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{".github", "docs", "scripts", "configs", "deploy", "cmd", "pkg", "sdk", "internal", "test"} {
		checked := 0
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Name() == "removed_minio_test.go" {
				return nil
			}
			switch filepath.Ext(path) {
			case ".go", ".md", ".mk", ".sh", ".yaml", ".yml":
			default:
				return nil
			}
			checked++
			return check(path)
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
		if checked == 0 {
			t.Errorf("%s: no file checked", dir)
		}
	}
}
