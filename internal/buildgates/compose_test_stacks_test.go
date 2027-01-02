package buildgates

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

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

// stackDocs parses the compose files and applies the tags !reset and !override
// as compose does: both drop what the earlier files hold at the tagged key, and
// a reset drops its own value too, whatever it is. What is left of the files
// can be merged without a look at the tags.
func stackDocs(files []string, content map[string]string) ([]*yaml.Node, error) {
	var docs []*yaml.Node
	for _, f := range files {
		doc := &yaml.Node{}
		if err := yaml.Unmarshal([]byte(content[f]), doc); err != nil {
			return nil, fmt.Errorf("parse %s: %w", f, err)
		}
		if doc.Kind == yaml.DocumentNode {
			doc = doc.Content[0]
		}
		applyStackTags(doc, nil, docs)
		docs = append(docs, doc)
	}
	return docs, nil
}

// applyStackTags applies the tags below n, whose keys from the root of its file
// are at, to n and to the earlier files.
func applyStackTags(n *yaml.Node, at []string, earlier []*yaml.Node) {
	if n.Kind == yaml.SequenceNode {
		n.Content = slices.DeleteFunc(n.Content, func(e *yaml.Node) bool { return e.Tag == "!reset" })
		for _, e := range n.Content {
			applyStackTags(e, nil, nil)
		}
		return
	}
	if n.Kind != yaml.MappingNode {
		return
	}
	var kept []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		tag := value.Tag
		if value.Kind == yaml.AliasNode {
			tag = value.Alias.Tag
		}
		below := append(slices.Clone(at), key.Value)
		if tag == "!reset" || tag == "!override" {
			for _, doc := range earlier {
				dropStackKey(doc, below)
			}
		}
		if tag == "!reset" {
			continue
		}
		applyStackTags(value, below, earlier)
		kept = append(kept, key, value)
	}
	n.Content = kept
}

// dropStackKey removes the value that the keys at lead to.
func dropStackKey(n *yaml.Node, at []string) {
	if n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value != at[0] {
			continue
		}
		if len(at) > 1 {
			dropStackKey(n.Content[i+1], at[1:])
			return
		}
		n.Content = slices.Delete(n.Content, i, i+2)
		return
	}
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
// stackBuild is what the checks read of a compose build.
type stackBuild struct {
	Context            string    `yaml:"context"`
	Dockerfile         string    `yaml:"dockerfile"`
	AdditionalContexts yaml.Node `yaml:"additional_contexts"`
}

// parseStackBuild reads a build in its long form or as the context alone.
func parseStackBuild(n yaml.Node) (stackBuild, error) {
	var b stackBuild
	switch n.Kind {
	case 0:
		return b, nil
	case yaml.ScalarNode:
		b.Context = n.Value
		return b, nil
	}
	err := n.Decode(&b)
	return b, err
}

// merge returns b with the context and the Dockerfile that a later file names.
// Compose keeps those that it does not.
func (b stackBuild) merge(later stackBuild) stackBuild {
	if later.Context != "" {
		b.Context = later.Context
	}
	if later.Dockerfile != "" {
		b.Dockerfile = later.Dockerfile
	}
	return b
}

// ofRootDockerfile reports whether the merged build is the root Dockerfile's.
func (b stackBuild) ofRootDockerfile() bool {
	if b.Dockerfile == "" {
		b.Dockerfile = "Dockerfile"
	}
	return path.Join(b.Context, b.Dockerfile) == "Dockerfile"
}

func testStackProblems(files []string, content map[string]string, lib string) ([]string, int, error) {
	type service struct {
		Build       yaml.Node   `yaml:"build"`
		Volumes     []yaml.Node `yaml:"volumes"`
		Environment yaml.Node   `yaml:"environment"`
	}
	docs, err := stackDocs(files, content)
	if err != nil {
		return nil, 0, err
	}
	var problems []string
	builds := map[string]stackBuild{}
	env := map[string]map[string]string{}
	for i, f := range files {
		var doc struct {
			Services map[string]service `yaml:"services"`
		}
		if err := docs[i].Decode(&doc); err != nil {
			return nil, 0, fmt.Errorf("parse %s: %w", f, err)
		}
		for name, svc := range doc.Services {
			build, err := parseStackBuild(svc.Build)
			if err != nil {
				return nil, 0, fmt.Errorf("%s service %s: its build does not parse: %w", f, name, err)
			}
			if svc.Build.Kind != 0 {
				builds[name] = builds[name].merge(build)
				contexts := []string{build.Context}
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
	docs, err := stackDocs(files, content)
	if err != nil {
		return nil, err
	}
	mounts := map[string]stackMount{}
	for i, f := range files {
		var doc struct {
			Services map[string]struct {
				Volumes yaml.Node `yaml:"volumes"`
			} `yaml:"services"`
		}
		if err := docs[i].Decode(&doc); err != nil {
			return nil, fmt.Errorf("parse %s: %w", f, err)
		}
		volumes := doc.Services[service].Volumes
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

// suiteCommandProblem says what is wrong with the command of a service that
// runs integration suites. The last file that sets one wins, and a !reset leaves
// none, whatever words it holds. It must be a plain go test of exactly
// stackSuites, with the suiteTags and with -count=1, because a cached result
// does not reach the simulator. A shell line is refused: its exit code need not
// be that of the tests.
func suiteCommandProblem(files []string, content map[string]string, service string) (string, error) {
	docs, err := stackDocs(files, content)
	if err != nil {
		return "", err
	}
	var words []string
	entrypoint := false
	for i, f := range files {
		var doc struct {
			Services map[string]struct {
				Command    yaml.Node `yaml:"command"`
				Entrypoint yaml.Node `yaml:"entrypoint"`
			} `yaml:"services"`
		}
		if err := docs[i].Decode(&doc); err != nil {
			return "", fmt.Errorf("parse %s: %w", f, err)
		}
		svc := doc.Services[service]
		if svc.Entrypoint.Kind != 0 {
			entrypoint = true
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
	return "", nil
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

// shellCommands splits a shell line into its simple commands and those into
// words. A quoted separator is text, and a comment ends the line.
func shellCommands(script string) [][]string {
	var commands [][]string
	var words []string
	var word strings.Builder
	endWord := func() {
		if word.Len() > 0 {
			words = append(words, word.String())
			word.Reset()
		}
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 {
			commands = append(commands, words)
			words = nil
		}
	}
	var quote rune
	escaped := false
scan:
	for _, r := range script {
		switch {
		case escaped:
			word.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			escaped = true
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(r)
		case r == '\'' || r == '"':
			quote = r
		case r == '#' && word.Len() == 0:
			break scan
		case unicode.IsSpace(r):
			endWord()
		case strings.ContainsRune(";&|()", r):
			endCommand()
		default:
			word.WriteRune(r)
		}
	}
	endCommand()
	return commands
}

var (
	// aptCommands are the programs that install a package: aptx is the function
	// the Dockerfiles call apt-get through (aptFallbackDef).
	aptCommands = []string{"apt", "apt-get", "aptx"}
	// aptValueOptions take the next word as their value.
	aptValueOptions = []string{"-o", "--option", "-c", "--config-file", "-t", "--target-release", "--default-release", "-a", "--host-architecture"}
	// aptDryOptions make an install that leaves the package out of the image.
	aptDryOptions = []string{"-d", "--download-only", "-s", "--simulate", "--dry-run"}
	// commandPrefix is a word that can stand before the program of a command: a
	// flag of RUN, an assignment, a shell keyword or a wrapper.
	commandPrefix = regexp.MustCompile(`^(--.*|\w+=.*|[{!]|if|then|elif|else|do|while|until|env|exec|sudo)$`)
)

// aptInstalls reports whether a command is an apt install with the package
// among its package arguments.
func aptInstalls(command []string, pkg string) bool {
	for len(command) > 0 && commandPrefix.MatchString(command[0]) {
		command = command[1:]
	}
	if len(command) > 2 && command[0] == "timeout" {
		command = command[2:]
	}
	if len(command) == 0 || !slices.Contains(aptCommands, command[0]) {
		return false
	}
	install, named, value := false, false, false
	for _, w := range command[1:] {
		switch {
		case value:
			value = false
		case slices.Contains(aptValueOptions, w), strings.HasSuffix(w, ">"), strings.HasSuffix(w, "<"):
			value = true
		case slices.Contains(aptDryOptions, w):
			return false
		case strings.HasPrefix(w, "-"):
		case install:
			named = named || w == pkg
		case strings.HasPrefix(w, "$"): // options in a variable
		case w != "install":
			return false
		default:
			install = true
		}
	}
	return named
}

// finalStageInstalls reports whether a command in the last stage of a
// Dockerfile, the one its image is made of, installs the package with apt.
func finalStageInstalls(dockerfile, pkg string) bool {
	installs := false
	instruction := ""
	for line := range strings.Lines(dockerfile) {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		line, continued := strings.CutSuffix(strings.TrimRightFunc(line, unicode.IsSpace), "\\")
		instruction += line
		if continued {
			continue
		}
		words := strings.Fields(instruction)
		script := strings.TrimPrefix(strings.TrimSpace(instruction), "RUN")
		instruction = ""
		if len(words) == 0 {
			continue
		}
		switch words[0] {
		case "FROM":
			installs = false
		case "RUN":
			for _, command := range shellCommands(script) {
				installs = installs || aptInstalls(command, pkg)
			}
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
		{"an overlay that resets the build to null", "{build: ., environment: [PKCS11_LIBRARY=" + other + "]}", "{build: !reset null}", 0},
		{"a context above the root", "{build: {context: ..}}", "{}", 1},
		{"a short context above the root", "{build: ./../x}", "{}", 1},
		{"a named context above the root", "{build: {context: ., additional_contexts: {scripts: ../scripts}}}", "{}", 1},
		{"a mount above the root", "{volumes: ['..:/workspace:cached']}", "{}", 1},
		{"a long mount above the root", "{volumes: [{type: bind, source: ../x, target: /x}]}", "{}", 1},
		{"a library that is not installed", "{build: ., environment: {PKCS11_LIBRARY: " + other + "}}", "{}", 1},
		{"an overlay that resets the library", "{build: ., environment: [PKCS11_LIBRARY=" + other + "]}", "{environment: !reset []}", 0},
		{"an overlay that resets one variable", "{build: ., environment: {PKCS11_LIBRARY: " + other + "}}", "{environment: {PKCS11_LIBRARY: !reset null}}", 0},
		{"an overlay that overrides the variables", "{build: ., environment: [PKCS11_LIBRARY=" + other + "]}", "{environment: !override [X=y]}", 0},
		{"an overlay that resets the build", "{build: ., environment: [PKCS11_LIBRARY=" + other + "]}", "{image: x, build: !reset {context: .}}", 0},
		{"an overlay that resets mounts above the root", "{volumes: ['..:/workspace']}", "{volumes: !reset ['../x:/x']}", 0},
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
		{"an overlay that resets the list and names the root", "{volumes: ['.:/workspace']}", "{volumes: !reset ['.:/workspace']}", false},
		{"an overlay that resets the service", "{volumes: ['.:/workspace']}", "!reset {volumes: ['.:/workspace']}", false},
		{"an entry that is reset", "{volumes: [!reset '.:/workspace']}", "{}", false},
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
		{"an overlay that resets the entrypoint", "{entrypoint: ['true'], command: [go, test, " + flags + ", " + three + "]}", "{entrypoint: !reset null}", true},
		{"the supported packages in an override", "{command: [go, test, ./...]}", "{command: !override [go, test, " + flags + ", " + three + "]}", true},
		{"an overlay that resets the command", good, "{command: !reset null}", false},
		{"a reset that holds the supported packages", good, "{command: !reset [go, test, " + flags + ", " + three + "]}", false},
		{"a reset that holds them in one line", good, "{command: !reset go test -count=1 -tags=integration,pkcs11 ./test/integration/pkcs8 ./test/integration/crypto ./test/integration/pkcs11}", false},
		{"a reset in the only file with a command", "{command: !reset [go, test, " + flags + ", " + three + "]}", "{}", false},
		{"an overlay that resets the service", good, "!reset " + good, false},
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

// TestComposeRunnerImageCheckCatchesARegression: only a package argument of an
// apt install in the last stage counts.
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
		{"apt-get with options before the install", "FROM a\nRUN DEBIAN_FRONTEND=noninteractive timeout 300 apt-get $p -y install jq\n", true},
		{"aptx after its definition", "FROM a\nRUN --mount=type=secret,id=x \\\n    " + aptFallbackDef + "; \\\n    aptx update && aptx install -y jq\n", true},
		{"a later command of the chain", "FROM a\nRUN install -d /x && apt install -y y; apt install -y jq\n", true},
		{"a directory", "FROM a\nRUN install -d jq\n", false},
		{"a directory later in the chain", "FROM a\nRUN cd /opt/tools && install -d jq\n", false},
		{"a directory after an apt install", "FROM a\nRUN apt install -y x && install -d jq\n", false},
		{"another program's install", "FROM a\nRUN npm install jq\n", false},
		{"a word after a semicolon", "FROM a\nRUN apt install -y x; echo jq\n", false},
		{"a quoted command", "FROM a\nRUN echo 'x && apt install jq'\n", false},
		{"a printed command", "FROM a\nRUN echo apt install jq\n", false},
		{"a comment after the install", "FROM a\nRUN apt install -y x # jq\n", false},
		{"an option's value", "FROM a\nRUN apt install -y -t jq x\n", false},
		{"a download only", "FROM a\nRUN apt-get install -d jq\n", false},
		{"another apt command", "FROM a\nRUN apt-get remove install jq\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := finalStageInstalls(c.dockerfile, "jq"); got != c.want {
				t.Errorf("got %t; want %t", got, c.want)
			}
		})
	}
}
