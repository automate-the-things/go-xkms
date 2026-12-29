package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// serverGoBuild matches one `go build` command of a Dockerfile instruction
// that compiles xkmsd: its package is ./cmd/xkmsd or ./... .
var serverGoBuild = regexp.MustCompile(`\bgo build\b[^&|;]*\s\./(?:cmd/xkmsd/?|\.\.\.)(?:\s|$)`)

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
