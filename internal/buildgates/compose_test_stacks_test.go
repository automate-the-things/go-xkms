package buildgates

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// testStackFiles are the compose files loaded from the repository root, in the
// order `make compose-test-integration` names them. Compose resolves the
// relative paths of all of them from the directory of the first.
var testStackFiles = []string{"docker-compose.yml", "test/docker/docker-compose.test.yml"}

// rootSoftHSMBuild finds the root Dockerfile's SoftHSM build and the prefix it
// passes to scripts/build-softhsm.sh, if any. softhsmDefaultPrefix finds the
// prefix the script uses when it is given none.
var (
	rootSoftHSMBuild     = regexp.MustCompile(`(?m)^RUN DESTDIR=\S+ sh /build/build-softhsm\.sh(?: (\S+))?$`)
	softhsmDefaultPrefix = regexp.MustCompile(`(?m)^prefix=\$\{1:-(/[^}\s]+)\}$`)
)

// installedSoftHSM is the PKCS#11 library the root Dockerfile installs.
func installedSoftHSM(t *testing.T) string {
	t.Helper()
	m := rootSoftHSMBuild.FindStringSubmatch(readCacheFile(t, "Dockerfile"))
	if m == nil {
		t.Fatal("the root Dockerfile runs no build-softhsm.sh: there is no installed library to compare with")
	}
	prefix := m[1]
	if prefix == "" {
		d := softhsmDefaultPrefix.FindStringSubmatch(readCacheFile(t, softhsmScript))
		if d == nil {
			t.Fatalf("the root Dockerfile passes no prefix and %s names no default: there is no installed library to compare with", softhsmScript)
		}
		prefix = d[1]
	}
	return prefix + "/lib/softhsm/libsofthsm2.so"
}

// stackPairs reads a compose value written as a list of key<sep>value entries
// or as a mapping.
func stackPairs(n yaml.Node, sep string) map[string]string {
	pairs := map[string]string{}
	switch n.Kind {
	case yaml.SequenceNode:
		for _, e := range n.Content {
			k, v, _ := strings.Cut(e.Value, sep)
			pairs[k] = v
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			pairs[n.Content[i].Value] = n.Content[i+1].Value
		}
	}
	return pairs
}

// leavesCheckout reports whether a path relative to the repository root points
// outside it. An absolute path and a volume name do not.
func leavesCheckout(p string) bool {
	c := path.Clean(p)
	return c == ".." || strings.HasPrefix(c, "../")
}

// testStackProblems: no build context or bind mount of the files, merged by
// service, leaves the checkout, and a service of the root Dockerfile's image
// names no PKCS#11 library but lib. It returns the problems and the number of
// library settings it compared.
// stackBuild is what the checks read of a compose build. The context and the
// Dockerfile are nodes, so that a merge can tell one that is not named from one
// that is empty or has a tag.
type stackBuild struct {
	Context            yaml.Node `yaml:"context"`
	Dockerfile         yaml.Node `yaml:"dockerfile"`
	AdditionalContexts yaml.Node `yaml:"additional_contexts"`
}

// parseStackBuild reads a build in its long form or as the context alone.
func parseStackBuild(n yaml.Node) (stackBuild, error) {
	var b stackBuild
	n = aliasTarget(n)
	switch {
	case n.Kind == 0 || n.Tag == "!!null":
		return b, nil
	case n.Kind == yaml.ScalarNode:
		b.Context = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: n.Value}
		return b, nil
	}
	if err := n.Decode(&b); err != nil {
		return b, err
	}
	for _, field := range []*yaml.Node{&b.Context, &b.Dockerfile} {
		*field = aliasTarget(*field)
		if field.Kind != 0 && field.Kind != yaml.ScalarNode {
			return b, fmt.Errorf("line %d: a context or dockerfile that is no string", field.Line)
		}
	}
	return b, nil
}

// merge returns b with the context and the Dockerfile that a later file names.
// Compose keeps those that it does not.
func (b stackBuild) merge(later stackBuild) stackBuild {
	b.Context = mergeBuildField(b.Context, later.Context)
	b.Dockerfile = mergeBuildField(b.Dockerfile, later.Dockerfile)
	return b
}

// mergeBuildField returns a field of a build after a later file: compose keeps
// it when that file does not name it or gives it no value, and !reset takes it
// away.
func mergeBuildField(earlier, later yaml.Node) yaml.Node {
	switch {
	case later.Kind == 0 || later.Tag == "!!null":
		return earlier
	case later.Tag == "!reset":
		return yaml.Node{}
	}
	return later
}

// ofRootDockerfile reports whether the build is the root Dockerfile's. It is
// asked after the last file: only then does a field that is missing have its
// default, the root for the context and Dockerfile for the other.
func (b stackBuild) ofRootDockerfile() bool {
	dockerfile := b.Dockerfile.Value
	if dockerfile == "" {
		dockerfile = "Dockerfile"
	}
	return path.Join(b.Context.Value, dockerfile) == "Dockerfile"
}

func testStackProblems(files []string, content map[string]string, lib string) ([]string, int, error) {
	type service struct {
		Build       yaml.Node   `yaml:"build"`
		Volumes     []yaml.Node `yaml:"volumes"`
		Environment yaml.Node   `yaml:"environment"`
	}
	var problems []string
	builds := map[string]stackBuild{}
	env := map[string]map[string]string{}
	for _, f := range files {
		var doc struct {
			Services map[string]service `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(content[f]), &doc); err != nil {
			return nil, 0, fmt.Errorf("parse %s: %w", f, err)
		}
		for name, svc := range doc.Services {
			build, err := parseStackBuild(svc.Build)
			if err != nil {
				return nil, 0, fmt.Errorf("%s service %s: its build does not parse: %w", f, name, err)
			}
			if svc.Build.Tag == "!override" || svc.Build.Tag == "!reset" {
				delete(builds, name)
			}
			if svc.Build.Kind != 0 && svc.Build.Tag != "!reset" && svc.Build.Tag != "!!null" {
				builds[name] = builds[name].merge(build)
				contexts := []string{mergeBuildField(yaml.Node{}, build.Context).Value}
				for _, c := range stackPairs(build.AdditionalContexts, "=") {
					contexts = append(contexts, c)
				}
				for _, c := range contexts {
					if leavesCheckout(c) {
						problems = append(problems, fmt.Sprintf("%s service %s builds from %s, outside the checkout: the path is resolved from the repository root", f, name, c))
					}
				}
			}
			for _, v := range svc.Volumes {
				source, _, _ := strings.Cut(v.Value, ":")
				if v.Kind == yaml.MappingNode {
					source = stackPairs(v, "")["source"]
				}
				if leavesCheckout(source) {
					problems = append(problems, fmt.Sprintf("%s service %s mounts %s, outside the checkout: the path is resolved from the repository root", f, name, source))
				}
			}
			if env[name] == nil {
				env[name] = map[string]string{}
			}
			for k, v := range stackPairs(svc.Environment, "=") {
				env[name][k] = v
			}
		}
	}
	compared := 0
	for name, vars := range env {
		if build, ok := builds[name]; !ok || !build.ofRootDockerfile() {
			continue
		}
		for k, v := range vars {
			if !strings.HasSuffix(k, "PKCS11_LIBRARY") && path.Base(v) != path.Base(lib) {
				continue
			}
			compared++
			if v != lib {
				problems = append(problems, fmt.Sprintf("service %s sets %s=%s; the root Dockerfile installs %s", name, k, v, lib))
			}
		}
	}
	slices.Sort(problems)
	return problems, compared, nil
}

// stackMounts returns the mounts of one service by target, as compose merges
// them: a later file replaces the mount at a target, and the whole list only
// with the tags !override and !reset.
func stackMounts(files []string, content map[string]string, service string) (map[string]stackMount, error) {
	mounts := map[string]stackMount{}
	for _, f := range files {
		var doc struct {
			Services map[string]struct {
				Volumes yaml.Node `yaml:"volumes"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(content[f]), &doc); err != nil {
			return nil, fmt.Errorf("parse %s: %w", f, err)
		}
		volumes := doc.Services[service].Volumes
		if volumes.Tag == "!override" || volumes.Tag == "!reset" {
			clear(mounts)
		}
		if volumes.Tag == "!reset" {
			continue
		}
		for _, v := range volumes.Content {
			var m stackMount
			var short string
			if v.Decode(&short) == nil {
				m = shortMount(short)
			} else if err := v.Decode(&m); err != nil {
				return nil, fmt.Errorf("%s service %s: a volume does not parse: %w", f, service, err)
			}
			mounts[path.Clean(m.Target)] = m
		}
	}
	return mounts, nil
}

// stackMount is a compose volume entry in its long form.
type stackMount struct {
	Type   string `yaml:"type"`
	Source string `yaml:"source"`
	Target string `yaml:"target"`
}

// shortMount reads source:target[:options]. A source that is no path names a
// volume, and an entry without a source is an anonymous one.
func shortMount(entry string) stackMount {
	source, rest, found := strings.Cut(entry, ":")
	if !found {
		return stackMount{Type: "volume", Target: entry}
	}
	target, _, _ := strings.Cut(rest, ":")
	m := stackMount{Type: "volume", Source: source, Target: target}
	if strings.HasPrefix(source, ".") || strings.HasPrefix(source, "/") || strings.HasPrefix(source, "~") {
		m.Type = "bind"
	}
	return m
}

// checkoutMountProblem says what is wrong with the mount a service has at
// /workspace, where its command runs. It is empty when the checkout root is
// bound there.
func checkoutMountProblem(files []string, content map[string]string, service string) (string, error) {
	mounts, err := stackMounts(files, content, service)
	if err != nil {
		return "", err
	}
	m, ok := mounts["/workspace"]
	switch {
	case !ok:
		return fmt.Sprintf("service %s mounts nothing at /workspace: it tests the sources of its image, not this checkout", service), nil
	case m.Type != "bind" || m.Source == "" || path.Clean(m.Source) != ".":
		return fmt.Sprintf("service %s mounts %s %q at /workspace; want a bind mount of the checkout root (.)", service, m.Type, m.Source), nil
	}
	return "", nil
}

// stackSuites are the packages the compose stack can serve, and so those the
// integration-test service runs: they need no more than the TPM simulator and
// SoftHSM. suiteTags are the build tags without which one of them has no test
// to compile.
var (
	stackSuites = []string{"./test/integration/pkcs8", "./test/integration/crypto", "./test/integration/pkcs11"}
	suiteTags   = []string{"integration", "pkcs11"}
)

// suiteTestFlag matches the go test flags a suite command may have. None of
// them can leave tests out, as -run, -skip, -list or -count=0 would, or take
// the next word as its value.
var suiteTestFlag = regexp.MustCompile(`^-(?:v|race|count=1|timeout=\S+|tags=\S+)$`)

// composeGoflags is what the environment of a service gives GOFLAGS. problem is
// set when the files do not say which value the container gets.
type composeGoflags struct {
	value, problem string
}

// aliasTarget returns the node a YAML alias stands for, or n itself.
func aliasTarget(n yaml.Node) yaml.Node {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = *n.Alias
	}
	return n
}

// merge returns g after the environment of a later file, as compose merges it:
// by variable, and the whole only with the tags !override and !reset.
func (g composeGoflags) merge(env yaml.Node) (composeGoflags, error) {
	const caller = "names GOFLAGS without a value: it comes from the caller's environment"
	env = aliasTarget(env)
	switch env.Tag {
	case "!reset":
		return composeGoflags{}, nil
	case "!override":
		g = composeGoflags{}
	}
	switch env.Kind {
	case yaml.MappingNode:
		var vars map[string]yaml.Node // with the merge keys (<<) resolved
		if err := env.Decode(&vars); err != nil {
			return g, err
		}
		v, ok := vars["GOFLAGS"]
		if !ok {
			return g, nil
		}
		switch v = aliasTarget(v); v.Tag {
		case "!reset":
			return composeGoflags{}, nil
		case "!!null":
			return composeGoflags{problem: caller}, nil
		}
		return composeGoflags{value: v.Value}, nil
	case yaml.SequenceNode:
		for _, e := range env.Content {
			entry := aliasTarget(*e)
			name, value, found := strings.Cut(entry.Value, "=")
			switch {
			case strings.Contains(name, "$"):
				g = composeGoflags{problem: fmt.Sprintf("has the environment entry %q: the caller's environment names the variable, and it can be GOFLAGS", entry.Value)}
			case name != "GOFLAGS":
			case entry.Tag != "!!str":
				g = composeGoflags{problem: fmt.Sprintf("sets GOFLAGS in a list entry with the tag %s: write the environment as a mapping", entry.Tag)}
			case !found:
				g = composeGoflags{problem: caller}
			default:
				g = composeGoflags{value: value}
			}
		}
	}
	return g, nil
}

// refusedGoflag returns the first word of a GOFLAGS value that the command
// itself may not have either, or that the caller's environment fills in.
func refusedGoflag(value string) string {
	for _, w := range strings.Fields(value) {
		if strings.Contains(w, "$") || !suiteTestFlag.MatchString(w) {
			return w
		}
	}
	return ""
}

// suiteGoflagsProblem says what is wrong with the GOFLAGS that the files give a
// service that runs integration suites: go test reads its flags as it does those
// of the command. An env_file is refused, because what it sets is not in the
// compose files.
func suiteGoflagsProblem(files []string, content map[string]string, service string) (string, error) {
	var goflags composeGoflags
	envFile := false
	for _, f := range files {
		var doc struct {
			Services map[string]struct {
				Environment yaml.Node `yaml:"environment"`
				EnvFile     yaml.Node `yaml:"env_file"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(content[f]), &doc); err != nil {
			return "", fmt.Errorf("parse %s: %w", f, err)
		}
		svc := doc.Services[service]
		var err error
		if goflags, err = goflags.merge(svc.Environment); err != nil {
			return "", fmt.Errorf("%s service %s: its environment does not parse: %w", f, service, err)
		}
		list := aliasTarget(svc.EnvFile)
		if list.Tag == "!reset" || list.Tag == "!override" {
			envFile = false
		}
		names := list.Kind == yaml.ScalarNode && list.Tag != "!!null" || len(list.Content) > 0
		envFile = envFile || names && list.Tag != "!reset"
	}
	if envFile {
		return fmt.Sprintf("service %s has an env_file: it can set GOFLAGS, and with it leave tests out; name the variables under environment", service), nil
	}
	if goflags.problem != "" {
		return fmt.Sprintf("service %s %s", service, goflags.problem), nil
	}
	if w := refusedGoflag(goflags.value); w != "" {
		return fmt.Sprintf("service %s passes %s to go test in GOFLAGS; want only -v, -race, -count=1, -tags= and -timeout=, written out: another flag may leave tests out", service, w), nil
	}
	return "", nil
}

// imageGoflags matches an ENV instruction that sets GOFLAGS alone, to a value
// written out.
var imageGoflags = regexp.MustCompile(`^GOFLAGS(?:=|\s+)"?([^"'\\$]*)"?$`)

// imageGoflagsProblem says what is wrong with the GOFLAGS a Dockerfile sets,
// which a service has when its environment names none. The flags are those a
// suite command may have, and -buildvcs=false, which selects no test. An ENV of
// any stage counts, since a later stage may be built on it.
func imageGoflagsProblem(dockerfile string) string {
	for _, l := range logicalDockerLines(dockerfile) {
		keyword, rest := instruction(l)
		if keyword != "ENV" || !strings.Contains(rest, "GOFLAGS") {
			continue
		}
		m := imageGoflags.FindStringSubmatch(rest)
		if m == nil {
			return fmt.Sprintf("line %d: ENV %s: want GOFLAGS alone, with its value written out", l.n, rest)
		}
		for _, w := range strings.Fields(m[1]) {
			if w != "-buildvcs=false" && refusedGoflag(w) != "" {
				return fmt.Sprintf("line %d: ENV %s: go test in the image gets %s, which may leave tests out", l.n, rest, w)
			}
		}
	}
	return ""
}

// setsEntrypoint reports whether an entrypoint that a file names is one that
// runs. An empty list, an empty string, no value and !reset clear the one of an
// earlier file.
func setsEntrypoint(n yaml.Node) bool {
	n = aliasTarget(n)
	if n.Tag == "!reset" || n.Tag == "!!null" {
		return false
	}
	return len(n.Content) > 0 || len(strings.Fields(n.Value)) > 0
}

// suiteCommandProblem says what is wrong with the command of a service that
// runs integration suites. The last file that sets one wins. It must be a plain
// go test of exactly stackSuites, with the suiteTags and with -count=1, because
// a cached result does not reach the simulator. A shell line is refused: its
// exit code need not be that of the tests. The GOFLAGS of the service follow the
// same rule (suiteGoflagsProblem).
func suiteCommandProblem(files []string, content map[string]string, service string) (string, error) {
	var words []string
	entrypoint := false
	for _, f := range files {
		var doc struct {
			Services map[string]struct {
				Command    yaml.Node `yaml:"command"`
				Entrypoint yaml.Node `yaml:"entrypoint"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(content[f]), &doc); err != nil {
			return "", fmt.Errorf("parse %s: %w", f, err)
		}
		svc := doc.Services[service]
		if svc.Entrypoint.Kind != 0 {
			entrypoint = setsEntrypoint(svc.Entrypoint)
		}
		if svc.Command.Kind == 0 {
			continue
		}
		words = strings.Fields(svc.Command.Value)
		for _, n := range svc.Command.Content {
			words = append(words, n.Value)
		}
	}
	switch {
	case entrypoint:
		return fmt.Sprintf("service %s sets an entrypoint: its command is an argument of that and need not run", service), nil
	case len(words) == 0:
		return fmt.Sprintf("service %s names no command: it runs the default of its image", service), nil
	case len(words) < 2 || words[0] != "go" || words[1] != "test":
		return fmt.Sprintf("service %s runs %q, not go test", service, words), nil
	}
	uncached := false
	var tags, packages []string
	for _, w := range words[2:] {
		if !strings.HasPrefix(w, "-") {
			if !slices.Contains(stackSuites, w) {
				return fmt.Sprintf("service %s runs %s; its stack can serve only %q", service, w, stackSuites), nil
			}
			packages = append(packages, w)
			continue
		}
		if !suiteTestFlag.MatchString(w) {
			return fmt.Sprintf("service %s passes %s to go test; want only -v, -race, -count=1, -tags= and -timeout=: another flag may leave tests out", service, w), nil
		}
		if w == "-count=1" {
			uncached = true
		}
		if list, ok := strings.CutPrefix(w, "-tags="); ok {
			tags = strings.Split(list, ",")
		}
	}
	for _, tag := range suiteTags {
		if !slices.Contains(tags, tag) {
			return fmt.Sprintf("service %s runs go test without the build tag %s: a suite has no test to compile", service, tag), nil
		}
	}
	for _, p := range stackSuites {
		if !slices.Contains(packages, p) {
			return fmt.Sprintf("service %s does not run %s, which its stack can serve", service, p), nil
		}
	}
	if !uncached {
		return fmt.Sprintf("service %s runs go test without -count=1: a cached result does not use the simulator", service), nil
	}
	return suiteGoflagsProblem(files, content, service)
}

// checkoutServices are the services that test the sources of the checkout and
// not those baked into their image.
var checkoutServices = []string{"integration-test", "test-runner"}

// testStacksProblems is every check of the stack of `make
// compose-test-integration`: testStackProblems, the checkout mount of the
// checkoutServices and the command of integration-test.
func testStacksProblems(files []string, content map[string]string, lib string) ([]string, int, error) {
	problems, compared, err := testStackProblems(files, content, lib)
	if err != nil {
		return nil, 0, err
	}
	for _, service := range checkoutServices {
		problem, err := checkoutMountProblem(files, content, service)
		if err != nil {
			return nil, 0, err
		}
		if problem != "" {
			problems = append(problems, problem)
		}
	}
	problem, err := suiteCommandProblem(files, content, "integration-test")
	if err != nil {
		return nil, 0, err
	}
	if problem != "" {
		problems = append(problems, problem)
	}
	return problems, compared, nil
}

// finalStageInstalls reports whether an apt install in the last stage of a
// Dockerfile, the one its image is made of, names the package.
func finalStageInstalls(dockerfile, pkg string) bool {
	installs := false
	continued := false
	var words []string
	for line := range strings.Lines(dockerfile) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if !continued {
			words = nil
		}
		line, continued = strings.CutSuffix(line, "\\")
		words = append(words, strings.Fields(line)...)
		if continued || len(words) == 0 {
			continue
		}
		switch words[0] {
		case "FROM":
			installs = false
		case "RUN":
			at := slices.Index(words, "install")
			if at < 0 {
				continue
			}
			args := words[at:]
			if end := slices.Index(args, "&&"); end >= 0 {
				args = args[:end]
			}
			installs = installs || slices.Contains(args, pkg)
		}
	}
	return installs
}

// TestComposeTestStacksStartWhatTheyName: the stack of `make
// compose-test-integration` builds and mounts this checkout, and its test
// services load the PKCS#11 library their image has.
func TestComposeTestStacksStartWhatTheyName(t *testing.T) {
	content := map[string]string{}
	for _, f := range testStackFiles {
		content[f] = readCacheFile(t, f)
	}
	problems, compared, err := testStacksProblems(testStackFiles, content, installedSoftHSM(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	if !finalStageInstalls(readCacheFile(t, "Dockerfile"), "jq") {
		t.Error("the last stage of the root Dockerfile installs no jq: test-runner runs make test in it, and the script tests need jq")
	}
	if p := imageGoflagsProblem(readCacheFile(t, "Dockerfile")); p != "" {
		t.Error("the root Dockerfile, " + p)
	}
	if compared < 3 {
		t.Errorf("compared %d PKCS#11 library settings; want at least those of integration-test, dev and test-runner: the parse found too little", compared)
	}
}

// TestComposeTestStackCheckCatchesARegression: the check fails each broken form
// and leaves a service with an image of its own alone.
func TestComposeTestStackCheckCatchesARegression(t *testing.T) {
	const lib = "/usr/lib/softhsm/libsofthsm2.so"
	const other = "/usr/local/lib/softhsm/libsofthsm2.so"
	for _, c := range []struct {
		name, base, overlay string
		want                int
	}{
		{"a correct stack", "{build: ., volumes: ['.:/workspace', 'tokens:/tokens', '/run/x:/x'], environment: [PKCS11_LIBRARY=" + lib + "]}", "{restart: 'no'}", 0},
		{"another image's library", "{build: {context: test/docker/softhsm}, environment: [PKCS11_LIBRARY=" + other + "]}", "{}", 0},
		{"another image's library with an overlay's build arguments", "{build: {context: test/docker/softhsm}, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: {args: {A: b}}}", 0},
		{"the root image's library with an overlay's build arguments", "{build: ., environment: [PKCS11_LIBRARY=" + other + "]}", "{build: {args: {A: b}}}", 1},
		{"another Dockerfile with an overlay's root context", "{build: {context: test/docker/softhsm, dockerfile: Dockerfile}, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: {context: .}}", 1},
		{"an overlay that overrides the build", "{build: {context: test/docker/softhsm}, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: !override {args: {A: b}}}", 1},
		{"an overlay that resets the build", "{build: ., environment: [PKCS11_LIBRARY=" + other + "]}", "{build: !reset null}", 0},
		{"another Dockerfile that an overlay resets", "{build: {context: ., dockerfile: other/Dockerfile}, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: {dockerfile: !reset null}}", 1},
		{"another Dockerfile that an overlay empties", "{build: {context: ., dockerfile: other/Dockerfile}, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: {dockerfile: ''}}", 1},
		{"another Dockerfile that an overlay gives no value", "{build: {context: ., dockerfile: other/Dockerfile}, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: {dockerfile: null}}", 0},
		{"another Dockerfile that an overlay overrides", "{build: {context: ., dockerfile: other/Dockerfile}, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: {dockerfile: !override Dockerfile}}", 1},
		{"another Dockerfile with a build that has no value", "{build: {context: ., dockerfile: other/Dockerfile}, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: null}", 0},
		{"the root Dockerfile with a build that has no value", "{build: ., environment: [PKCS11_LIBRARY=" + other + "]}", "{build: null}", 1},
		{"another context that an overlay resets", "{build: {context: test/docker/softhsm}, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: {context: !reset null}}", 1},
		{"another short context that an overlay resets", "{build: test/docker/softhsm, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: {context: !reset null}}", 1},
		{"the root context that an overlay resets", "{build: {context: ., dockerfile: other/Dockerfile}, environment: [PKCS11_LIBRARY=" + other + "]}", "{build: {context: !reset null}}", 0},
		{"a context above the root in a reset", "{build: .}", "{build: {context: !reset ../x}}", 0},
		{"a context above the root", "{build: {context: ..}}", "{}", 1},
		{"a short context above the root", "{build: ./../x}", "{}", 1},
		{"a named context above the root", "{build: {context: ., additional_contexts: {scripts: ../scripts}}}", "{}", 1},
		{"a mount above the root", "{volumes: ['..:/workspace:cached']}", "{}", 1},
		{"a long mount above the root", "{volumes: [{type: bind, source: ../x, target: /x}]}", "{}", 1},
		{"a library that is not installed", "{build: ., environment: {PKCS11_LIBRARY: " + other + "}}", "{}", 1},
		{"an overlay's library that is not installed", "{build: {context: .}}", "{environment: [SOFTHSM2_LIB=" + other + "]}", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			content := map[string]string{"base": "services: {s: " + c.base + "}", "overlay": "services: {s: " + c.overlay + "}"}
			problems, _, err := testStackProblems([]string{"base", "overlay"}, content, lib)
			if err != nil {
				t.Fatal(err)
			}
			if len(problems) != c.want {
				t.Errorf("got problems %q; want %d", problems, c.want)
			}
		})
	}

	// The same for the whole stack, from a correct one that an overlay breaks.
	const mount = "volumes: ['.:/workspace']"
	const suites = "./test/integration/pkcs8, ./test/integration/crypto, ./test/integration/pkcs11"
	const base = "services: {integration-test: {build: ., " + mount + ", command: [go, test, -v, -count=1, '-tags=integration,pkcs11', " + suites + "]}, test-runner: {build: ., " + mount + "}}"
	for _, c := range []struct {
		name, overlay string
		want          int
	}{
		{"a correct whole stack", "{integration-test: {restart: 'no'}}", 0},
		{"a command that is no test", "{integration-test: {command: ['true']}}", 1},
		{"a command without packages", "{integration-test: {command: [go, test, -count=1, '-tags=integration,pkcs11']}}", 1},
		{"a command with a wrong package set", "{integration-test: {command: [go, test, -count=1, '-tags=integration,pkcs11', ./test/integration/pkcs8, ./test/integration/crypto, ./test/integration/vault]}}", 1},
		{"integration-test without the checkout", "{integration-test: {volumes: !override ['tokens:/tokens']}}", 1},
		{"integration-test with another directory", "{integration-test: {volumes: ['./test:/workspace']}}", 1},
		{"test-runner without the checkout", "{test-runner: {volumes: !override ['tokens:/tokens']}}", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			content := map[string]string{"base": base, "overlay": "services: " + c.overlay}
			problems, _, err := testStacksProblems([]string{"base", "overlay"}, content, lib)
			if err != nil {
				t.Fatal(err)
			}
			if len(problems) != c.want {
				t.Errorf("got problems %q; want %d", problems, c.want)
			}
		})
	}
}

// TestComposeCheckoutMountCheckCatchesARegression: only a bind mount of the
// checkout root at /workspace passes, read after the overlay is merged.
func TestComposeCheckoutMountCheckCatchesARegression(t *testing.T) {
	for _, c := range []struct {
		name, base, overlay string
		ok                  bool
	}{
		{"the root", "{volumes: ['.:/workspace']}", "{}", true},
		{"the root with an option", "{volumes: ['./:/workspace/:cached']}", "{}", true},
		{"the root in the long form", "{volumes: [{type: bind, source: ., target: /workspace}]}", "{}", true},
		{"the root from the overlay", "{volumes: ['./test:/workspace']}", "{volumes: ['.:/workspace:cached']}", true},
		{"an overlay with another target", "{volumes: ['.:/workspace']}", "{volumes: ['./test:/x']}", true},
		{"the wrong directory", "{volumes: ['./test:/workspace']}", "{}", false},
		{"the wrong directory in the long form", "{volumes: [{type: bind, source: ./test, target: /workspace}]}", "{}", false},
		{"no volumes", "{image: x}", "{}", false},
		{"no mount at the target", "{volumes: ['.:/src', 'tokens:/tokens']}", "{}", false},
		{"a named volume", "{volumes: ['sources:/workspace']}", "{}", false},
		{"a named volume in the long form", "{volumes: [{type: volume, source: sources, target: /workspace}]}", "{}", false},
		{"an anonymous volume", "{volumes: [/workspace]}", "{}", false},
		{"a long form without a source", "{volumes: [{type: bind, target: /workspace}]}", "{}", false},
		{"an overlay with the wrong directory", "{volumes: ['.:/workspace']}", "{volumes: ['./test:/workspace:cached']}", false},
		{"an overlay with the wrong directory in the long form", "{volumes: ['.:/workspace']}", "{volumes: [{type: bind, source: ./test, target: /workspace}]}", false},
		{"an overlay that overrides the list", "{volumes: ['.:/workspace']}", "{volumes: !override ['tokens:/tokens']}", false},
		{"an overlay that resets the list", "{volumes: ['.:/workspace']}", "{volumes: !reset []}", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			content := map[string]string{"base": "services: {s: " + c.base + "}", "overlay": "services: {s: " + c.overlay + "}"}
			problem, err := checkoutMountProblem([]string{"base", "overlay"}, content, "s")
			if err != nil {
				t.Fatal(err)
			}
			if (problem == "") != c.ok {
				t.Errorf("got problem %q; want a pass: %t", problem, c.ok)
			}
		})
	}
}

// TestComposeSuiteCommandCheckCatchesARegression: only an uncached go test of
// exactly the supported packages, with their build tags, passes, read after the
// overlay is merged.
func TestComposeSuiteCommandCheckCatchesARegression(t *testing.T) {
	const three = "./test/integration/pkcs8, ./test/integration/crypto, ./test/integration/pkcs11"
	const flags = "-count=1, '-tags=integration,pkcs11'"
	const good = "{command: [go, test, -v, " + flags + ", " + three + "]}"
	for _, c := range []struct {
		name, base, overlay string
		ok                  bool
	}{
		{"the supported packages", good, "{restart: 'no'}", true},
		{"the supported packages in one line", "{command: 'go test -v -race -count=1 -timeout=20m -tags=codec_json,integration,pkcs11 ./test/integration/pkcs11 ./test/integration/crypto ./test/integration/pkcs8'}", "{}", true},
		{"the supported packages from the overlay", "{command: [go, test, ./...]}", good, true},
		{"a package left out", "{command: [go, test, " + flags + ", ./test/integration/pkcs8, ./test/integration/crypto]}", "{}", false},
		{"a wrong package", "{command: [go, test, " + flags + ", ./test/integration/pkcs8, ./test/integration/crypto, ./test/integration/vault]}", "{}", false},
		{"an unsupported package added", "{command: [go, test, " + flags + ", " + three + ", ./test/integration/api]}", "{}", false},
		{"the packages below a supported one", "{command: [go, test, " + flags + ", " + three + "/...]}", "{}", false},
		{"no packages", "{command: [go, test, " + flags + "]}", "{}", false},
		{"no -count=1", "{command: [go, test, -v, '-tags=integration,pkcs11', " + three + "]}", "{}", false},
		{"another count after it", "{command: [go, test, " + flags + ", -count=0, " + three + "]}", "{}", false},
		{"a flag that runs each test no time", "{command: [go, test, -count=0, '-tags=integration,pkcs11', " + three + "]}", "{}", false},
		{"no -count=1 from the overlay", good, "{command: [go, test, '-tags=integration,pkcs11', " + three + "]}", false},
		{"no build tags", "{command: [go, test, -count=1, " + three + "]}", "{}", false},
		{"a missing build tag", "{command: [go, test, -count=1, -tags=integration, " + three + "]}", "{}", false},
		{"a test filter", "{command: [go, test, " + flags + ", -run=TestRand, " + three + "]}", "{}", false},
		{"a flag that selects no test", "{command: [go, test, " + flags + ", '-run=^$', " + three + "]}", "{}", false},
		{"a package that is a flag's value", "{command: [go, test, " + flags + ", -run, " + three + "]}", "{}", false},
		{"every suite", "{command: [go, test, " + flags + ", ./test/integration/...]}", "{}", false},
		{"every suite from the overlay", good, "{command: [go, test, " + flags + ", ./test/integration/...]}", false},
		{"every suite beside the supported packages", "{command: [go, test, " + flags + ", " + three + ", ./test/integration/...]}", "{}", false},
		{"every package", "{command: [go, test, " + flags + ", ./...]}", "{}", false},
		{"a shell line", "{command: \"sh -c 'go test -count=1 ./test/integration/...'\"}", "{}", false},
		{"another command", "{command: [make, integration-test]}", "{}", false},
		{"another go command", "{command: [go, vet, " + flags + ", " + three + "]}", "{}", false},
		{"a command that prints it", "{command: [echo, go, test, " + flags + ", " + three + "]}", "{}", false},
		{"no command", "{image: x}", "{}", false},
		{"no test", "{command: ['true']}", "{}", false},
		{"no test from the overlay", good, "{command: ['true']}", false},
		{"an entrypoint from the overlay", good, "{entrypoint: ['true']}", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			content := map[string]string{"base": "services: {s: " + c.base + "}", "overlay": "services: {s: " + c.overlay + "}"}
			problem, err := suiteCommandProblem([]string{"base", "overlay"}, content, "s")
			if err != nil {
				t.Fatal(err)
			}
			if (problem == "") != c.ok {
				t.Errorf("got problem %q; want a pass: %t", problem, c.ok)
			}
		})
	}
}

// TestComposeSuiteEntrypointCheckCatchesARegression: an entrypoint that is set
// after the last file fails, and one that a later file clears does not.
func TestComposeSuiteEntrypointCheckCatchesARegression(t *testing.T) {
	const command = "command: [go, test, -count=1, '-tags=integration,pkcs11', ./test/integration/pkcs8, ./test/integration/crypto, ./test/integration/pkcs11]"
	for _, c := range []struct {
		name  string
		files []string // the entrypoint in each file, after one with the command
		ok    bool
	}{
		{"an empty list", []string{"[]"}, true},
		{"an empty string", []string{"''"}, true},
		{"a list", []string{"['true']"}, false},
		{"a string", []string{"'true'"}, false},
		{"cleared by an empty list", []string{"['true']", "[]"}, true},
		{"cleared by an empty string", []string{"['true']", "''"}, true},
		{"cleared by a blank string", []string{"['true']", "' '"}, true},
		{"cleared by no value", []string{"['true']", "null"}, true},
		{"cleared by a reset", []string{"['true']", "!reset ['true']"}, true},
		{"cleared by an overriding empty list", []string{"['true']", "!override []"}, true},
		{"overridden", []string{"[]", "!override ['true']"}, false},
		{"cleared and set again by a list", []string{"['true']", "[]", "['true']"}, false},
		{"cleared and set again by a string", []string{"['true']", "''", "'true'"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := []string{"0"}
			content := map[string]string{"0": "services: {s: {" + command + "}}"}
			for i, entrypoint := range c.files {
				name := fmt.Sprint(i + 1)
				files = append(files, name)
				content[name] = "services: {s: {entrypoint: " + entrypoint + "}}"
			}
			problem, err := suiteCommandProblem(files, content, "s")
			if err != nil {
				t.Fatal(err)
			}
			if (problem == "") != c.ok {
				t.Errorf("got problem %q; want a pass: %t", problem, c.ok)
			}
		})
	}
}

// TestComposeSuiteGoflagsCheckCatchesARegression: the GOFLAGS a service ends up
// with, read after the files are merged in order, have only the flags its
// command may have.
func TestComposeSuiteGoflagsCheckCatchesARegression(t *testing.T) {
	const command = "command: [go, test, -count=1, '-tags=integration,pkcs11', ./test/integration/pkcs8, ./test/integration/crypto, ./test/integration/pkcs11]"
	const filter = "{environment: ['GOFLAGS=-run=^$']}"
	for _, c := range []struct {
		name  string
		files []string // what each file gives the service, after one with the command
		ok    bool
	}{
		{"none", []string{"{environment: [CGO_ENABLED=1]}"}, true},
		{"none beside an empty environment", []string{"{environment: }"}, true},
		{"allowed flags in a list", []string{"{environment: ['GOFLAGS=-v -race -timeout=20m']}"}, true},
		{"allowed flags in a mapping", []string{"{environment: {GOFLAGS: '-v -count=1'}}"}, true},
		{"an empty value in a list", []string{"{environment: [GOFLAGS=]}"}, true},
		{"an empty value in a mapping", []string{"{environment: {GOFLAGS: ''}}"}, true},
		{"another variable", []string{"{environment: ['MY_GOFLAGS=-run=^$']}"}, true},
		{"a filter in a list", []string{filter}, false},
		{"a filter in a mapping", []string{"{environment: {GOFLAGS: '-run=^$'}}"}, false},
		{"a filter after an allowed flag", []string{"{environment: ['GOFLAGS=-v -skip=TestA']}"}, false},
		{"a list of tests", []string{"{environment: ['GOFLAGS=-list=.']}"}, false},
		{"a filter that a later file keeps", []string{filter, "{environment: {CGO_ENABLED: 1}}"}, false},
		{"a filter that a later file sets", []string{"{environment: [GOFLAGS=-v]}", "{environment: {GOFLAGS: -run=TestA}}"}, false},
		{"a filter that a later file replaces", []string{filter, "{environment: {GOFLAGS: -v}}"}, true},
		{"a filter that a later file resets", []string{filter, "{environment: {GOFLAGS: !reset null}}"}, true},
		{"a filter in an environment that is reset", []string{filter, "{environment: !reset []}"}, true},
		{"a filter in an environment that is overridden", []string{filter, "{environment: !override [CGO_ENABLED=1]}"}, true},
		{"a filter in an overriding list", []string{"{environment: [GOFLAGS=-v]}", "{environment: !override ['GOFLAGS=-run=^$']}"}, false},
		{"a filter in an overriding mapping", []string{"{environment: [GOFLAGS=-v]}", "{environment: !override {GOFLAGS: '-run=^$'}}"}, false},
		{"a filter in an overriding value", []string{"{environment: [GOFLAGS=-v]}", "{environment: {GOFLAGS: !override '-run=^$'}}"}, false},
		{"a filter set again after a reset", []string{filter, "{environment: !reset []}", filter}, false},
		{"a tag on a list entry", []string{filter, "{environment: [!reset GOFLAGS=-v]}"}, false},
		{"a filter through a merge key", []string{"{x-env: &e {GOFLAGS: '-run=^$'}, environment: {<<: *e, A: b}}"}, false},
		{"a filter through an alias", []string{"{x-env: &e ['GOFLAGS=-run=^$'], environment: *e}"}, false},
		{"the caller's value in a list", []string{"{environment: [GOFLAGS]}"}, false},
		{"the caller's value in a mapping", []string{"{environment: {GOFLAGS: }}"}, false},
		{"the caller's value over an allowed one", []string{"{environment: [GOFLAGS=-v]}", "{environment: {GOFLAGS: null}}"}, false},
		{"the caller's value replaced", []string{"{environment: [GOFLAGS]}", "{environment: [GOFLAGS=-v]}"}, true},
		{"a value the caller fills in", []string{"{environment: ['GOFLAGS=${GOFLAGS:-}']}"}, false},
		{"a flag the caller fills in", []string{"{environment: {GOFLAGS: '-tags=${TAGS}'}}"}, false},
		{"a variable the caller names", []string{"{environment: ['${EXTRA}']}"}, false},
		{"an env_file", []string{"{env_file: x.env}"}, false},
		{"a list of env_files", []string{"{env_file: [{path: x.env, required: false}]}"}, false},
		{"an env_file that a later file keeps", []string{"{env_file: [x.env]}", "{env_file: []}"}, false},
		{"an env_file beside an allowed value", []string{"{env_file: x.env, environment: [GOFLAGS=-v]}"}, false},
		{"an env_file that a later file resets", []string{"{env_file: x.env}", "{env_file: !reset x.env}"}, true},
		{"an env_file that a later file overrides", []string{"{env_file: x.env}", "{env_file: !override []}"}, true},
		{"no env_file in the list", []string{"{env_file: []}"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := []string{"0"}
			content := map[string]string{"0": "services: {s: {" + command + "}}"}
			for i, f := range c.files {
				name := fmt.Sprint(i + 1)
				files = append(files, name)
				content[name] = "services: {s: " + f + "}"
			}
			problem, err := suiteCommandProblem(files, content, "s")
			if err != nil {
				t.Fatal(err)
			}
			if (problem == "") != c.ok {
				t.Errorf("got problem %q; want a pass: %t", problem, c.ok)
			}
		})
	}
}

// TestComposeImageGoflagsCheckCatchesARegression: an ENV that filters the tests
// or that the check cannot read fails.
func TestComposeImageGoflagsCheckCatchesARegression(t *testing.T) {
	for line, ok := range map[string]bool{
		"ENV CGO_ENABLED=1":                    true,
		`ENV GOFLAGS="-buildvcs=false"`:        true,
		"ENV GOFLAGS -buildvcs=false -v":       true,
		"RUN GOFLAGS=-run=x go test ./...":     true,
		`ENV GOFLAGS="-buildvcs=false -run=x"`: false,
		"ENV GOFLAGS=-skip=x":                  false,
		"ENV GOFLAGS=$FLAGS":                   false,
		"ENV GOFLAGS='-run=x'":                 false,
		"ENV A=b GOFLAGS=-run=x":               false,
		"ENV A=b \\\n    GOFLAGS=-run=x":       false,
	} {
		if p := imageGoflagsProblem("FROM a AS b\n" + line + "\nFROM b\nRUN true\n"); (p == "") != ok {
			t.Errorf("%s: got problem %q; want a pass: %t", line, p, ok)
		}
	}
}

// TestComposeRunnerImageCheckCatchesARegression: only an apt install in the
// last stage counts.
func TestComposeRunnerImageCheckCatchesARegression(t *testing.T) {
	for _, c := range []struct {
		name, dockerfile string
		want             bool
	}{
		{"the last stage", "FROM a AS b\nFROM c\nRUN apt update && apt install -y \\\n    x \\\n    jq \\\n    && rm -rf /y\n", true},
		{"an earlier stage", "FROM a AS b\nRUN apt install -y jq\nFROM c\nRUN apt install -y x\n", false},
		{"a comment", "FROM a\nRUN apt install -y \\\n    # jq\n    x\n", false},
		{"a word after the install", "FROM a\nRUN apt install -y x && echo jq\n", false},
		{"another package", "FROM a\nRUN apt install -y jq-doc\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := finalStageInstalls(c.dockerfile, "jq"); got != c.want {
				t.Errorf("got %t; want %t", got, c.want)
			}
		})
	}
}
