package buildgates

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// go-xkms#3947: SoftHSM takes minutes to compile, and each image compiled it
// in a stage of its own. BuildKit keys a layer by its base image, the
// instructions before it and the files they copy, so a stage that is the same
// in every Dockerfile is compiled once per builder and reused by the others.
// These checks keep it the same.

const (
	softhsmScript = "scripts/build-softhsm.sh"
	softhsmStage  = "softhsm"
	// softhsmReference is the Dockerfile whose softhsm stage the others match:
	// the suite image's, which the integration-images job also builds alone
	// (compose.suite.yml, target softhsm).
	softhsmReference = "test/integration/Dockerfile.suite"
)

// softhsmStageFloor are the images that must carry the shared stage.
var softhsmStageFloor = []string{
	"Dockerfile", "Dockerfile.ci", "Dockerfile.cli", "Dockerfile.grpc", "Dockerfile.mcp",
	"Dockerfile.quic", "Dockerfile.rest", "Dockerfile.server", softhsmReference,
}

// softhsmOwnBuild are the Dockerfiles that copy the script from the
// repository root and still compile SoftHSM in a stage of their own. The
// toolchain image's native stage builds its other C dependencies in the same
// place; CI builds that image only when its content tag changes.
var softhsmOwnBuild = []string{"build/docker/devcontainer/Dockerfile"}

var (
	softhsmBuildRun = regexp.MustCompile(`build-softhsm\.sh`)
	dockerArgUse    = regexp.MustCompile(`\$\{(\w+)\}`)
)

// softhsmStageLines returns the instructions of df's softhsm stage, its base
// image with the ARG defaults filled in and without its digest, and the
// problems of the way df builds SoftHSM. A base named by digest is the same
// image as its tag as long as the tag has not moved.
func softhsmStageLines(name, df string) (stage, problems []string) {
	args := map[string]string{}
	current, copied := "", false
	for _, l := range logicalDockerLines(df) {
		keyword, rest := instruction(l)
		switch keyword {
		case "ARG":
			if k, v, ok := strings.Cut(rest, "="); ok && current == "" {
				args[k] = v
			}
		case "FROM":
			fields := strings.Fields(rest)
			current = fmt.Sprintf("the unnamed stage of line %d", l.n)
			if len(fields) == 3 && strings.EqualFold(fields[1], "AS") {
				current = fields[2]
			}
			if current == softhsmStage {
				base := dockerArgUse.ReplaceAllStringFunc(fields[0], func(use string) string {
					return args[dockerArgUse.FindStringSubmatch(use)[1]]
				})
				base, _, _ = strings.Cut(base, "@")
				stage = append(stage, "FROM "+base)
				continue
			}
		}
		if current == softhsmStage {
			stage = append(stage, keyword+" "+rest)
			continue
		}
		if softhsmBuildRun.MatchString(rest) {
			problems = append(problems, fmt.Sprintf("%s:%d: %s builds SoftHSM outside the shared %s stage: it is compiled again for this image", name, l.n, current, softhsmStage))
		}
		if keyword == "COPY" && strings.HasPrefix(rest, "--from="+softhsmStage+" ") {
			copied = true
		}
	}
	if len(stage) == 0 {
		problems = append(problems, name+" has no "+softhsmStage+" stage")
	}
	if !copied {
		problems = append(problems, name+" copies nothing from the "+softhsmStage+" stage")
	}
	return stage, problems
}

// softhsmStageProblems checks one Dockerfile against the reference stage.
func softhsmStageProblems(name, df string, want []string) []string {
	stage, problems := softhsmStageLines(name, df)
	if len(stage) > 0 && !slices.Equal(stage, want) {
		problems = append(problems, fmt.Sprintf("%s: its %s stage differs from the one in %s, so SoftHSM is compiled again for this image:\n got %q\nwant %q", name, softhsmStage, softhsmReference, stage, want))
	}
	return problems
}

func TestSoftHSMIsCompiledInOneSharedStage(t *testing.T) {
	want, problems := softhsmStageLines(softhsmReference, readCacheFile(t, softhsmReference))
	if len(problems) != 0 || len(want) < 3 {
		t.Fatalf("the reference stage: %d instructions, problems %v", len(want), problems)
	}
	// Only a build context that is the repository root has scripts/; the
	// Alpine and slim sidecars take the script from a named context and
	// build on another base image, so they cannot share the stage.
	files := dockerfilesRunning(t, softhsmBuildRun)
	var checked []string
	for _, f := range files {
		df := readCacheFile(t, f)
		if !strings.Contains(df, "\nCOPY "+softhsmScript+" ") || slices.Contains(softhsmOwnBuild, f) {
			continue
		}
		checked = append(checked, f)
		for _, p := range softhsmStageProblems(f, df, want) {
			t.Error(p)
		}
	}
	for _, f := range softhsmStageFloor {
		if !slices.Contains(checked, f) {
			t.Errorf("%s was not checked (checked %v): it no longer builds SoftHSM from %s, or the walk missed it", f, checked, softhsmScript)
		}
	}
	for _, f := range softhsmOwnBuild {
		if !slices.Contains(files, f) {
			t.Errorf("%s is exempt but builds no SoftHSM: drop the exemption", f)
		}
	}
}

// TestSoftHSMStageChecksCatchARegression: each broken form is refused.
func TestSoftHSMStageChecksCatchARegression(t *testing.T) {
	const (
		stage = "RUN apt-get install -y autoconf\nCOPY scripts/build-softhsm.sh /build/build-softhsm.sh\nRUN DESTDIR=/build/softhsm-install sh /build/build-softhsm.sh\n"
		final = "FROM debian\nCOPY --from=softhsm /build/softhsm-install/ /\n"
		good  = "FROM golang:1 AS softhsm\n" + stage + final
	)
	want, problems := softhsmStageLines("f", good)
	if len(problems) != 0 {
		t.Fatalf("a correct Dockerfile fails: %v", problems)
	}
	for name, df := range map[string]string{
		"the same":           good,
		"other comments":     "# a comment\n" + good,
		"the base by ARG":    "ARG GO_IMAGE=golang:1@sha256:abc\nFROM ${GO_IMAGE} AS softhsm\n" + stage + final,
		"a stage before":     "FROM golang:1 AS builder\nRUN go build ./...\n" + good,
		"a lower-case as":    strings.Replace(good, " AS ", " as ", 1),
		"the base by digest": strings.Replace(good, "golang:1 ", "golang:1@sha256:def ", 1),
	} {
		if p := softhsmStageProblems("f", df, want); len(p) != 0 {
			t.Errorf("%s fails: %v", name, p)
		}
	}
	for name, df := range map[string]string{
		"another base":            strings.Replace(good, "golang:1", "golang:2", 1),
		"another package":         strings.Replace(good, "autoconf", "autoconf automake", 1),
		"an ENV before the build": strings.Replace(good, "RUN apt-get", "ENV A=b\nRUN apt-get", 1),
		"built in the builder":    "FROM golang:1 AS builder\n" + stage + "FROM debian\nCOPY --from=builder /build/softhsm-install/ /\n",
		"built a second time":     good + "RUN sh /build/build-softhsm.sh\n",
		"never copied":            "FROM golang:1 AS softhsm\n" + stage + "FROM debian\n",
	} {
		if p := softhsmStageProblems("f", df, want); len(p) == 0 {
			t.Errorf("%s passed", name)
		}
	}
}
