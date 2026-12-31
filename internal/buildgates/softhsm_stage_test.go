package buildgates

import (
	"fmt"
	"path"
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
	toolPinsFile     = "scripts/tool-pins.sh"
)

// softhsmStageFloor are the images that must carry the shared stage.
var softhsmStageFloor = []string{
	"Dockerfile", "Dockerfile.ci", "Dockerfile.cli", "Dockerfile.grpc", "Dockerfile.mcp",
	"Dockerfile.quic", "Dockerfile.rest", "Dockerfile.server", softhsmReference,
	"test/integration/acmeadmin/Dockerfile.test", "test/integration/pkcs11/module/Dockerfile",
}

// softhsmOwnBuild are the Dockerfiles that copy the script from the
// repository root and still compile SoftHSM in a stage of their own. The
// toolchain image's native stage builds its other C dependencies in the same
// place; CI builds that image only when its content tag changes.
var softhsmOwnBuild = []string{"build/docker/devcontainer/Dockerfile"}

var (
	softhsmBuildRun = regexp.MustCompile(`build-softhsm\.sh`)
	dockerArgUse    = regexp.MustCompile(`\$\{(\w+)\}`)
	goImageRef      = regexp.MustCompile(`^[\w./:-]+:[\w.-]+@sha256:[0-9a-f]{64}$`)
)

// dockerFlags splits the leading --name=value options of an instruction from
// its other words.
func dockerFlags(rest string) (flags, words []string) {
	words = strings.Fields(rest)
	for len(words) > 0 && strings.HasPrefix(words[0], "--") {
		flags, words = append(flags, words[0]), words[1:]
	}
	return flags, words
}

// copiesSoftHSMScript reports whether df copies the script from its build
// context, the repository root. A COPY --from takes it from elsewhere.
func copiesSoftHSMScript(df string) bool {
	for _, l := range logicalDockerLines(df) {
		keyword, rest := instruction(l)
		flags, words := dockerFlags(rest)
		if keyword != "COPY" || len(words) < 2 || slices.ContainsFunc(flags, func(f string) bool { return strings.HasPrefix(f, "--from=") }) {
			continue
		}
		if slices.ContainsFunc(words[:len(words)-1], func(w string) bool { return path.Clean(w) == softhsmScript }) {
			return true
		}
	}
	return false
}

// softhsmStageLines returns the instructions of df's softhsm stage, its FROM
// with the platform and the full image reference, the ARG defaults filled in,
// and the problems of the way df builds SoftHSM. A base with a digest and the
// same tag without one are two references: the tag can move, and the layers
// then differ.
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
			flags, words := dockerFlags(rest)
			current = fmt.Sprintf("the unnamed stage of line %d", l.n)
			if len(words) == 3 && strings.EqualFold(words[1], "AS") {
				current = words[2]
			}
			if current == softhsmStage {
				base := strings.Join(append(flags, words[0]), " ")
				stage = append(stage, "FROM "+dockerArgUse.ReplaceAllStringFunc(base, func(use string) string {
					if v, ok := args[dockerArgUse.FindStringSubmatch(use)[1]]; ok {
						return v
					}
					return use // set by BuildKit or the build, such as TARGETPLATFORM
				}))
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
		if flags, _ := dockerFlags(rest); keyword == "COPY" && slices.Contains(flags, "--from="+softhsmStage) {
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

// goImagePin reads the GO_IMAGE pin from the text of scripts/tool-pins.sh, whose
// lines are plain KEY=value pairs. A pin that is missing, repeated or not a full
// reference with a digest is an error.
func goImagePin(pins string) (string, error) {
	var found []string
	for line := range strings.Lines(pins) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "GO_IMAGE="); ok {
			found = append(found, v)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("%s has %d GO_IMAGE pins; want one", toolPinsFile, len(found))
	}
	if !goImageRef.MatchString(found[0]) {
		return "", fmt.Errorf("%s pins GO_IMAGE to %q; want name:tag@sha256:<64 hex>", toolPinsFile, found[0])
	}
	return found[0], nil
}

// softhsmPinProblem says how the base of the reference stage differs from the
// GO_IMAGE pin. The other Dockerfiles are only compared with that stage, so a
// pin that moves alone shows here and nowhere else.
func softhsmPinProblem(pins string, reference []string) string {
	pin, err := goImagePin(pins)
	if err != nil {
		return err.Error()
	}
	from := strings.Fields(reference[0]) // FROM [--platform=...] image
	if base := from[len(from)-1]; base != pin {
		return fmt.Sprintf("the %s stage of %s is built on %s; %s pins GO_IMAGE to %s", softhsmStage, softhsmReference, base, toolPinsFile, pin)
	}
	return ""
}

func TestSoftHSMIsCompiledInOneSharedStage(t *testing.T) {
	want, problems := softhsmStageLines(softhsmReference, readCacheFile(t, softhsmReference))
	if len(problems) != 0 || len(want) < 3 {
		t.Fatalf("the reference stage: %d instructions, problems %v", len(want), problems)
	}
	if p := softhsmPinProblem(readCacheFile(t, toolPinsFile), want); p != "" {
		t.Error(p)
	}
	// Only a build context that is the repository root has scripts/; the
	// Alpine and slim sidecars take the script from a named context and
	// build on another base image, so they cannot share the stage.
	files := dockerfilesRunning(t, softhsmBuildRun)
	var checked []string
	for _, f := range files {
		df := readCacheFile(t, f)
		if !copiesSoftHSMScript(df) || slices.Contains(softhsmOwnBuild, f) {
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
		good  = "FROM golang:1@sha256:abc AS softhsm\n" + stage + final
	)
	want, problems := softhsmStageLines("f", good)
	if len(problems) != 0 {
		t.Fatalf("a correct Dockerfile fails: %v", problems)
	}
	for name, df := range map[string]string{
		"the same":        good,
		"a linked copy":   strings.Replace(good, "COPY --from=softhsm", "COPY --link --from=softhsm --chown=a:b", 1),
		"other comments":  "# a comment\n" + good,
		"the base by ARG": "ARG GO_IMAGE=golang:1@sha256:abc\nFROM ${GO_IMAGE} AS softhsm\n" + stage + final,
		"a stage before":  "FROM golang:1 AS builder\nRUN go build ./...\n" + good,
		"a lower-case as": strings.Replace(good, " AS ", " as ", 1),
	} {
		if p := softhsmStageProblems("f", df, want); len(p) != 0 {
			t.Errorf("%s fails: %v", name, p)
		}
	}
	for name, df := range map[string]string{
		"another base":            strings.Replace(good, "golang:1", "golang:2", 1),
		"another digest":          strings.Replace(good, "sha256:abc", "sha256:def", 1),
		"no digest":               strings.Replace(good, "@sha256:abc", "", 1),
		"another digest by ARG":   "ARG GO_IMAGE=golang:1@sha256:def\nFROM ${GO_IMAGE} AS softhsm\n" + stage + final,
		"a platform":              strings.Replace(good, "FROM golang", "FROM --platform=linux/arm64 golang", 1),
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

// TestSoftHSMPinCheckCatchesARegression: the reference stage must be built on the
// one GO_IMAGE pin, by its full reference.
func TestSoftHSMPinCheckCatchesARegression(t *testing.T) {
	image := "golang:1-bookworm@sha256:" + strings.Repeat("a", 64)
	other := "golang:1-bookworm@sha256:" + strings.Repeat("b", 64)
	pins := "# the base\nGO_IMAGE=" + image + "\nOTHER_GO_IMAGE=" + other + "\n"
	stage := []string{"FROM " + image, "RUN true"}
	for _, c := range []struct {
		name, pins string
		stage      []string
		ok         bool
	}{
		{"the pinned base", pins, stage, true},
		{"the pinned base with a platform", pins, []string{"FROM --platform=linux/amd64 " + image}, true},
		{"only the pin moves", strings.Replace(pins, image, other, 1), stage, false},
		{"only the tag of the pin moves", strings.Replace(pins, "golang:1-", "golang:2-", 1), stage, false},
		{"only the stage moves", pins, []string{"FROM " + other}, false},
		{"a stage without the digest", pins, []string{"FROM golang:1-bookworm"}, false},
		{"no pin", "OTHER_GO_IMAGE=" + image + "\n", stage, false},
		{"a pin in a comment", "# GO_IMAGE=" + image + "\n", stage, false},
		{"an empty pin", "GO_IMAGE=\n", stage, false},
		{"a pin without a digest", "GO_IMAGE=golang:1-bookworm\n", []string{"FROM golang:1-bookworm"}, false},
		{"the pin twice", pins + "GO_IMAGE=" + image + "\n", stage, false},
		{"a second pin", pins + "GO_IMAGE=" + other + "\n", stage, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if p := softhsmPinProblem(c.pins, c.stage); (p == "") != c.ok {
				t.Errorf("got problem %q; want a pass: %t", p, c.ok)
			}
		})
	}
}

// TestSoftHSMStageReadsFROMAndCOPYOptions: a stage with a platform is found and
// compared by it, and a COPY of the script is found with its options.
func TestSoftHSMStageReadsFROMAndCOPYOptions(t *testing.T) {
	const rest = " golang:1 AS softhsm\nRUN true\nFROM debian\nCOPY --from=softhsm /a /\n"
	stages := map[string]string{}
	for _, platform := range []string{"linux/amd64", "linux/arm64", "${BUILDPLATFORM}", "${TARGETPLATFORM}"} {
		stage, problems := softhsmStageLines("f", "FROM --platform="+platform+rest)
		if len(problems) != 0 || len(stage) != 2 {
			t.Errorf("platform %s: stage %q, problems %v", platform, stage, problems)
			continue
		}
		if other, ok := stages[stage[0]]; ok {
			t.Errorf("platforms %s and %s both read as %q", other, platform, stage[0])
		}
		stages[stage[0]] = platform
	}
	for line, want := range map[string]bool{
		"COPY scripts/build-softhsm.sh /build/":                            true,
		"COPY --link --chmod=0755 scripts/build-softhsm.sh /build/":        true,
		"COPY scripts/apk-mirror.sh ./scripts/build-softhsm.sh /build/":    true,
		"COPY --from=softhsm-pin build-softhsm.sh /build/build-softhsm.sh": false,
		"COPY --link --from=other scripts/build-softhsm.sh /build/":        false,
		"COPY scripts/apk-mirror.sh scripts/build-softhsm.sh":              false,
	} {
		if got := copiesSoftHSMScript("FROM golang:1\n" + line + "\n"); got != want {
			t.Errorf("%s: read as a copy of the script from the context: %t; want %t", line, got, want)
		}
	}
}
