package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// qrdbVlogWord matches qrdb_vlog as a whole build-tag word in a space- or
// comma-separated tag list.
var qrdbVlogWord = regexp.MustCompile(`(^|[^A-Za-z0-9_])qrdb_vlog([^A-Za-z0-9_]|$)`)

// readRepoLines returns the lines of a file under the repository root.
func readRepoLines(t *testing.T, rel string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return strings.Split(string(data), "\n")
}

// requireVlogOnMatches checks every line of rel matched by sel carries
// qrdb_vlog, and that sel matches at least want lines.
func requireVlogOnMatches(t *testing.T, rel, what string, lines []string, want int, sel func(i int) bool) {
	t.Helper()
	found := 0
	for i, line := range lines {
		if !sel(i) {
			continue
		}
		found++
		if !qrdbVlogWord.MatchString(line) {
			t.Errorf("%s:%d: %s lacks qrdb_vlog (go-qrdb builds its verifiable log only under that tag): %s",
				rel, i+1, what, strings.TrimSpace(line))
		}
	}
	if found < want {
		t.Errorf("%s: found %d %s, want at least %d", rel, found, what, want)
	}
}

// TestQRDBVlogInXkmsdAndTestTagSets: go-qrdb compiles its verifiable-log
// service only with the qrdb_vlog build tag, and xkmsd's embedded node signs
// transparency-log checkpoints through it (row 1601). Every tag set that
// builds xkmsd or runs the unit suite must carry the tag, or the binary
// serves no log and the node log test skips.
func TestQRDBVlogInXkmsdAndTestTagSets(t *testing.T) {
	t.Run("Makefile", func(t *testing.T) {
		const rel = "Makefile"
		lines := readRepoLines(t, rel)
		for _, name := range []string{"TEST_TAGS", "BUILD_TAGS", "SERVER_BUILD_TAGS", "ALL_TAGS"} {
			def := regexp.MustCompile(`^` + name + `\s*:=`)
			seen := false
			requireVlogOnMatches(t, rel, name+" (base := line)", lines, 1, func(i int) bool {
				if seen || !def.MatchString(lines[i]) {
					return false
				}
				seen = true
				return true
			})
		}
		// The CI unit suite (make coverage-unit-shard, coverage-race-rest)
		// builds with COVERAGE_UNIT_TAGS, so it must take TEST_TAGS whole.
		unitTags := regexp.MustCompile(`^COVERAGE_UNIT_TAGS\s*:=.*\$\(TEST_TAGS\)`)
		found := 0
		for _, line := range lines {
			if unitTags.MatchString(line) {
				found++
			}
		}
		if found != 1 {
			t.Errorf("%s: want one COVERAGE_UNIT_TAGS := line that takes $(TEST_TAGS), found %d", rel, found)
		}
	})

	t.Run("ci.yml", func(t *testing.T) {
		const rel = ".github/workflows/ci.yml"
		lines := readRepoLines(t, rel)
		tagsLine := regexp.MustCompile(`^\s*TAGS=`)
		buildsXkmsd := regexp.MustCompile(`go build .*\./cmd/xkmsd`)
		requireVlogOnMatches(t, rel, "TAGS= line before a go build of ./cmd/xkmsd", lines, 2, func(i int) bool {
			if !tagsLine.MatchString(lines[i]) {
				return false
			}
			for j := i + 1; j < len(lines) && j <= i+4; j++ {
				if buildsXkmsd.MatchString(lines[j]) {
					return true
				}
			}
			return false
		})
		// The unit suite runs once, under -race, through the Makefile's
		// coverage targets (#3475 removed the race jobs and their literal
		// -tags lists): coverage-unit-shard and coverage-race-rest build with
		// COVERAGE_UNIT_TAGS, which the Makefile subtest ties to TEST_TAGS.
		for _, target := range []string{"coverage-unit-shard", "coverage-race-rest"} {
			runs := regexp.MustCompile(`make ` + target + `\b`)
			found := 0
			for _, line := range lines {
				if runs.MatchString(line) {
					found++
				}
			}
			if found == 0 {
				t.Errorf("%s: no step runs make %s, so the unit suite does not take the Makefile's qrdb_vlog tag set", rel, target)
			}
		}
	})

	// The release builds its binaries with scripts/release-build.sh (the
	// standard and FIPS variants) and the xkmsd image with Dockerfile.release.
	t.Run("release-build.sh", func(t *testing.T) {
		const rel = "scripts/release-build.sh"
		lines := readRepoLines(t, rel)
		tagsLine := regexp.MustCompile(`^\s*tags=`)
		requireVlogOnMatches(t, rel, "tags= line of a release binary variant", lines, 2, func(i int) bool {
			return tagsLine.MatchString(lines[i])
		})
	})

	t.Run("Dockerfile.release", func(t *testing.T) {
		const rel = "Dockerfile.release"
		lines := readRepoLines(t, rel)
		imageBuild := regexp.MustCompile(`^\s*-tags="[^"$]+"\s*\\$`)
		requireVlogOnMatches(t, rel, "-tags list of the xkmsd image build", lines, 1, func(i int) bool {
			if !imageBuild.MatchString(lines[i]) {
				return false
			}
			for j := i + 1; j < len(lines) && j <= i+4; j++ {
				if strings.Contains(lines[j], "./cmd/xkmsd") {
					return true
				}
			}
			return false
		})
	})
}
