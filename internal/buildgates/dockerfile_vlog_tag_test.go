package buildgates

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// minServerDockerfiles is the floor on Dockerfiles that build xkmsd
// (Dockerfile, .server, .rest, .grpc, .quic, .mcp, and the acmeadmin and
// cluster ones under test/integration), so a walk or a parse that misses
// some fails instead of passing.
const minServerDockerfiles = 8

// serverGoBuild matches one `go build` or `go install` command of a
// Dockerfile instruction that compiles xkmsd: its package is cmd/xkmsd,
// cmd/... or ... , from ./ or by import path.
var serverGoBuild = regexp.MustCompile(`\bgo (?:build|install)\b[^&|;]*\s(?:\./|github\.com/jeremyhahn/go-xkms/)(?:cmd/xkmsd/?|(?:cmd/)?\.\.\.)(?:\s|$)`)

// goBuildTags captures the tag list of a go build command.
var goBuildTags = regexp.MustCompile(`\s-tags[= ](?:"([^"]*)"|'([^']*)'|(\S+))`)

// serverBuildsWithoutVlog returns the line of every go build of xkmsd in a
// Dockerfile whose tag list lacks qrdb_vlog, and how many such builds it read.
func serverBuildsWithoutVlog(content string) (missing []int, builds int) {
	for _, line := range logicalDockerLines(content) {
		if keyword, _ := instruction(line); keyword != "RUN" {
			continue
		}
		for _, command := range serverGoBuild.FindAllString(line.text, -1) {
			builds++
			tags := goBuildTags.FindStringSubmatch(command)
			if tags == nil || !qrdbVlogWord.MatchString(tags[1]+tags[2]+tags[3]) {
				missing = append(missing, line.n)
			}
		}
	}
	return missing, builds
}

// TestRootDockerfileBuildsServerWithVlog: the API integration suite runs the
// xkmsd of the root Dockerfile. go-qrdb has its verifiable log only under
// qrdb_vlog, so without the tag that server answers every transparency log
// verb with "subsystem not configured" (#1601).
func TestRootDockerfileBuildsServerWithVlog(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	missing, builds := serverBuildsWithoutVlog(string(data))
	if builds < 2 {
		t.Errorf("Dockerfile: found %d go build commands of ./cmd/xkmsd/ or ./..., want at least 2", builds)
	}
	for _, line := range missing {
		t.Errorf("Dockerfile:%d: go build of xkmsd lacks the qrdb_vlog tag, so its server has no transparency log", line)
	}
}

// repoDockerfiles returns the path, relative to root, of every Dockerfile
// under root, outside the directories that hold none of its images.
func repoDockerfiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !isDockerfile(d.Name()) {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files = append(files, rel)
		return nil
	})
	return files, err
}

// TestDockerfilesBuildServerWithVlog: every image of the repository that
// builds xkmsd builds it with qrdb_vlog. Without the tag its server answers
// every transparency log verb with "subsystem not configured" (#1601).
func TestDockerfilesBuildServerWithVlog(t *testing.T) {
	files, err := repoDockerfiles(repoRoot)
	if err != nil {
		t.Fatalf("find Dockerfiles: %v", err)
	}
	servers := 0
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(repoRoot, file))
		if err != nil {
			t.Fatal(err)
		}
		missing, builds := serverBuildsWithoutVlog(string(data))
		if builds > 0 {
			servers++
		}
		for _, line := range missing {
			t.Errorf("%s:%d: go build of xkmsd lacks the qrdb_vlog tag, so its server has no transparency log", file, line)
		}
	}
	if servers < minServerDockerfiles {
		t.Errorf("only %d of %d Dockerfiles build xkmsd, want at least %d", servers, len(files), minServerDockerfiles)
	}
}

// TestRepoDockerfilesFindsNestedFiles checks the walk itself.
func TestRepoDockerfilesFindsNestedFiles(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{
		"Dockerfile", "Dockerfile.rest", "a/b/Dockerfile.xkmsd", "a/server.Dockerfile",
		"a/dockerfile_test.go", ".git/Dockerfile", "web/node_modules/x/Dockerfile",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := repoDockerfiles(root)
	if err != nil {
		t.Fatal(err)
	}
	want := "Dockerfile Dockerfile.rest a/b/Dockerfile.xkmsd a/server.Dockerfile"
	if got := strings.Join(files, " "); got != want {
		t.Errorf("found %q, want %q", got, want)
	}
}

// TestServerBuildsWithoutVlogCatchesAMissingTag checks the parse itself.
func TestServerBuildsWithoutVlogCatchesAMissingTag(t *testing.T) {
	for name, tc := range map[string]struct {
		content         string
		missing, builds int
	}{
		"tag present":         {"RUN go build -tags \"pkcs8,qrdb_vlog\" \\\n  -o /app/xkmsd ./cmd/xkmsd/\n", 0, 1},
		"tag missing":         {"RUN go build -tags \"pkcs8,frost\" \\\n  -o /app/xkmsd ./cmd/xkmsd/\n", 1, 1},
		"no tag list":         {"RUN go build ./...\n", 1, 1},
		"longer tag name":     {"RUN go build -tags=qrdb_vlog_x ./cmd/xkmsd\n", 1, 1},
		"tag outside list":    {"RUN go build -tags pkcs8 -o /qrdb_vlog ./cmd/xkmsd\n", 1, 1},
		"second of two lacks": {"RUN go build -tags qrdb_vlog ./cmd/xkmsd && go build -tags pkcs8 ./...\n", 1, 2},
		"import path":         {"RUN go build -tags pkcs8 github.com/jeremyhahn/go-xkms/cmd/xkmsd\n", 1, 1},
		"every command":       {"RUN go install -tags pkcs8 ./cmd/...\n", 1, 1},
		"other command":       {"RUN go build -tags pkcs8 ./cmd/xkmsctl\n", 0, 0},
		"comment":             {"# RUN go build ./...\n", 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			missing, builds := serverBuildsWithoutVlog(tc.content)
			if len(missing) != tc.missing || builds != tc.builds {
				t.Errorf("got %d missing of %d builds, want %d of %d", len(missing), builds, tc.missing, tc.builds)
			}
		})
	}
}
