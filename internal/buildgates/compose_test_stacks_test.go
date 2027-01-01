package buildgates

import (
	"encoding/json"
	"fmt"
	"maps"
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
// a reset drops its own value too, whatever it is. A list-form environment is a
// mapping by then, so that a tag reaches one variable of it. What is left of the
// files can be merged without a look at the tags.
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
		doc, err := resolveAliases(doc, nil)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", f, err)
		}
		mapEnvironments(doc)
		applyStackTags(doc, nil, docs)
		docs = append(docs, doc)
	}
	return docs, nil
}

// resolveAliases returns a copy of n without aliases and merge keys. Each use
// of an anchor gets a copy of its own, so that a tag applied to one user leaves
// the others alone. A second merge key in a mapping is an error, as any key
// that is there twice. within holds the anchors n is part of.
func resolveAliases(n *yaml.Node, within []*yaml.Node) (*yaml.Node, error) {
	if n.Kind == yaml.AliasNode {
		if slices.Contains(within, n.Alias) {
			return nil, fmt.Errorf("line %d: the anchor %s holds itself", n.Line, n.Value)
		}
		return resolveAliases(n.Alias, append(slices.Clone(within), n.Alias))
	}
	resolved := *n
	resolved.Anchor = ""
	resolved.Content = nil
	var merges []*yaml.Node
	mergeLine := 0 // the line of the mapping's merge key
	for i, e := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 && e.Kind == yaml.ScalarNode && e.Value == "<<" {
			if mergeLine != 0 {
				return nil, fmt.Errorf("line %d: the mapping has a merge key already, on line %d", e.Line, mergeLine)
			}
			mergeLine = e.Line
		}
		merged := n.Kind == yaml.MappingNode && n.Content[i-i%2].Tag == "!!merge"
		if merged && i%2 == 0 {
			continue
		}
		e, err := resolveAliases(e, within)
		if err != nil {
			return nil, err
		}
		switch {
		case !merged:
			resolved.Content = append(resolved.Content, e)
		case e.Kind == yaml.SequenceNode:
			merges = append(merges, e.Content...)
		default:
			merges = append(merges, e)
		}
	}
	for _, m := range merges {
		if m.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("line %d: a merge key takes a mapping or a list of mappings", m.Line)
		}
		mergeStackKeys(&resolved, m)
	}
	return &resolved, nil
}

// mergeStackKeys adds the keys of from that n does not have: a key beside the
// merge, and one of an earlier merge, wins.
func mergeStackKeys(n, from *yaml.Node) {
	for i := 0; i+1 < len(from.Content); i += 2 {
		held := false
		for j := 0; j+1 < len(n.Content); j += 2 {
			held = held || n.Content[j].Value == from.Content[i].Value
		}
		if !held {
			n.Content = append(n.Content, from.Content[i], from.Content[i+1])
		}
	}
}

// mapEnvironments turns the list-form environments of the services of a file
// without aliases into mappings.
func mapEnvironments(doc *yaml.Node) {
	services := stackValue(doc, "services")
	if services == nil || services.Kind != yaml.MappingNode {
		return
	}
	for i := 1; i < len(services.Content); i += 2 {
		if env := stackValue(services.Content[i], "environment"); env != nil && env.Kind == yaml.SequenceNode {
			mapEnvironment(env)
		}
	}
}

// stackValue returns the value of a key of n, or nil when n has none.
func stackValue(n *yaml.Node, key string) *yaml.Node {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// mapEnvironment turns a list of variables into a mapping and keeps the tag of
// the list. The last entry of a variable wins, and one without = has no value. A
// reset entry drops only itself, so it is left out here.
func mapEnvironment(env *yaml.Node) {
	entries := env.Content
	env.Kind, env.Content = yaml.MappingNode, nil
	if env.Tag == "!!seq" {
		env.Tag = "!!map"
	}
	for _, e := range entries {
		if e.Tag == "!reset" {
			continue
		}
		name, value, found := strings.Cut(e.Value, "=")
		tag := "!!str"
		if !found {
			tag = "!!null"
		}
		dropStackKey(env, []string{name})
		env.Content = append(env.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name, Line: e.Line},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value, Line: e.Line})
	}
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
	rootImage := map[string]bool{}
	env := map[string]map[string]string{}
	for i, f := range files {
		var doc struct {
			Services map[string]service `yaml:"services"`
		}
		if err := docs[i].Decode(&doc); err != nil {
			return nil, 0, fmt.Errorf("parse %s: %w", f, err)
		}
		for name, svc := range doc.Services {
			var build struct {
				Context            string    `yaml:"context"`
				Dockerfile         string    `yaml:"dockerfile"`
				AdditionalContexts yaml.Node `yaml:"additional_contexts"`
			}
			switch svc.Build.Kind {
			case 0:
			case yaml.ScalarNode:
				build.Context = svc.Build.Value
			default:
				if err := svc.Build.Decode(&build); err != nil {
					return nil, 0, fmt.Errorf("%s service %s: its build does not parse: %w", f, name, err)
				}
			}
			if svc.Build.Kind != 0 {
				if build.Dockerfile == "" {
					build.Dockerfile = "Dockerfile"
				}
				rootImage[name] = path.Join(build.Context, build.Dockerfile) == "Dockerfile"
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
		if !rootImage[name] {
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

// stackSuites are the packages the compose stack can serve: they need no more
// than the TPM simulator and SoftHSM.
var stackSuites = []string{"./test/integration/pkcs8", "./test/integration/crypto", "./test/integration/pkcs11"}

// suiteCommandProblem says what is wrong with the command of a service that
// runs integration suites. The last file that sets one wins, and a !reset leaves
// none, whatever words it holds. It must be a plain go test of exactly
// stackSuites with -count=1, because a cached result does not reach the
// simulator. A flag that is not known here is refused: it could leave tests
// out, or take the next word as its value.
func suiteCommandProblem(files []string, content map[string]string, service string) (string, error) {
	docs, err := stackDocs(files, content)
	if err != nil {
		return "", err
	}
	var words []string
	for i, f := range files {
		var doc struct {
			Services map[string]struct {
				Command yaml.Node `yaml:"command"`
			} `yaml:"services"`
		}
		if err := docs[i].Decode(&doc); err != nil {
			return "", fmt.Errorf("parse %s: %w", f, err)
		}
		command := doc.Services[service].Command
		if command.Kind == 0 {
			continue
		}
		words = strings.Fields(command.Value)
		for _, n := range command.Content {
			words = append(words, n.Value)
		}
	}
	if len(words) == 0 {
		return fmt.Sprintf("service %s names no command: it runs the default of its image", service), nil
	}
	if len(words) < 2 || words[0] != "go" || words[1] != "test" {
		return fmt.Sprintf("service %s runs %q; want a plain go test command", service, words), nil
	}
	uncached := false
	var packages []string
	for _, w := range words[2:] {
		switch {
		case w == "-count=1":
			uncached = true
		case w == "-v", strings.HasPrefix(w, "-tags="), strings.HasPrefix(w, "-timeout="):
		case strings.HasPrefix(w, "-"):
			return fmt.Sprintf("service %s passes %s to go test; want only -v, -count=1, -tags= and -timeout=", service, w), nil
		case !slices.Contains(stackSuites, w):
			return fmt.Sprintf("service %s runs %s; its stack can serve only %q", service, w, stackSuites), nil
		default:
			packages = append(packages, w)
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

var (
	// redirection is an operator of /bin/sh that takes the next word as its
	// file. For this shell &> is an & that ends the command and a > that opens a
	// file for the next one.
	redirection = regexp.MustCompile(`^(<<[<-]?|<[>&]?|>[>&|]?)`)
	// bashRedirection is redirection for a shell that has &> and &>> too.
	bashRedirection = regexp.MustCompile(`^(&>>?|<<[<-]?|<[>&]?|>[>&|]?)`)
	// descriptor is the number that can stand right before a redirection.
	descriptor = regexp.MustCompile(`^[0-9]+$`)
)

// shellCommands splits a shell line into its simple commands and those into
// words. A quoted separator is text, and a comment ends the line. A redirection
// and its file are left out: they are no arguments and do not end the command.
// operators matches a redirection of the shell that runs the line.
func shellCommands(script string, operators *regexp.Regexp) [][]string {
	var commands [][]string
	var words []string
	var word strings.Builder
	file := false // the next word is the file of a redirection
	endWord := func() {
		if word.Len() == 0 {
			return
		}
		if !file {
			words = append(words, word.String())
		}
		file = false
		word.Reset()
	}
	endCommand := func() {
		endWord()
		file = false
		if len(words) > 0 {
			commands = append(commands, words)
			words = nil
		}
	}
	var quote rune
	escaped := false
	next := 0 // the end of the last redirection operator
scan:
	for i, r := range script {
		switch {
		case i < next:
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
		case operators.MatchString(script[i:]):
			if r != '&' && descriptor.MatchString(word.String()) {
				word.Reset()
			}
			endWord()
			file = true
			next = i + len(operators.FindString(script[i:]))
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
	aptDryOptions = []string{"-d", "--download-only", "-s", "--simulate", "--just-print", "--dry-run", "--recon", "--no-act"}
	// commandPrefix is a word that can stand before the program of a command: a
	// flag of RUN, an assignment, a shell keyword or a wrapper.
	commandPrefix = regexp.MustCompile(`^(--.*|\w+=.*|[{!]|if|then|elif|else|do|while|until|env|exec|sudo)$`)
)

// aptInstalls reports whether a command is an apt install with the package
// among its package arguments.
// aptOption reads an option word of apt: whether it leaves the package out of
// the image, and whether it takes the next word as its value. Short options can
// share a word. One that takes a value ends them: what follows it is the value.
func aptOption(w string) (dry, value bool) {
	if strings.HasPrefix(w, "--") {
		return slices.Contains(aptDryOptions, w), slices.Contains(aptValueOptions, w)
	}
	for i, r := range w[1:] {
		option := "-" + string(r)
		switch {
		case slices.Contains(aptDryOptions, option):
			return true, false
		case slices.Contains(aptValueOptions, option):
			return false, i+2 == len(w)
		}
	}
	return false, false
}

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
		case strings.HasPrefix(w, "-"):
			var dry bool
			if dry, value = aptOption(w); dry {
				return false
			}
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

// shellRedirection returns the redirections of the shell that a SHELL
// instruction with these arguments selects.
func shellRedirection(args string) *regexp.Regexp {
	var shell []string
	if json.Unmarshal([]byte(args), &shell) == nil && len(shell) > 0 && slices.Contains([]string{"bash", "zsh"}, path.Base(shell[0])) {
		return bashRedirection
	}
	return redirection
}

// finalStageInstalls reports whether a command in the last stage of a
// Dockerfile, the one its image is made of, installs the package with apt.
// A RUN line is read as the shell in force there reads it: /bin/sh, or the one of
// the last SHELL before it in its stage or in the stage it is built from.
func finalStageInstalls(dockerfile, pkg string) bool {
	installs := false
	stage, operators := "", redirection
	stages := map[string]*regexp.Regexp{} // the redirections at the end of a named stage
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
		args := strings.TrimSpace(instruction)
		instruction = ""
		if len(words) == 0 {
			continue
		}
		args = strings.TrimPrefix(args, words[0])
		switch words[0] {
		case "FROM":
			installs = false
			stages[stage] = operators
			stage, operators = "", redirection
			from := slices.DeleteFunc(words[1:], func(w string) bool { return strings.HasPrefix(w, "--") })
			if len(from) > 0 && stages[strings.ToLower(from[0])] != nil {
				operators = stages[strings.ToLower(from[0])]
			}
			if len(from) == 3 && strings.EqualFold(from[1], "AS") {
				stage = strings.ToLower(from[2])
			}
		case "SHELL":
			operators = shellRedirection(args)
		case "RUN":
			for _, command := range shellCommands(args, operators) {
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
	problems, compared, err := testStackProblems(testStackFiles, content, installedSoftHSM(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	problem, err := checkoutMountProblem(testStackFiles, content, "test-runner")
	if err != nil {
		t.Fatal(err)
	}
	if problem != "" {
		t.Error(problem)
	}
	problem, err = suiteCommandProblem(testStackFiles, content, "integration-test")
	if err != nil {
		t.Fatal(err)
	}
	if problem != "" {
		t.Error(problem)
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
		{"a context above the root", "{build: {context: ..}}", "{}", 1},
		{"a short context above the root", "{build: ./../x}", "{}", 1},
		{"a named context above the root", "{build: {context: ., additional_contexts: {scripts: ../scripts}}}", "{}", 1},
		{"a mount above the root", "{volumes: ['..:/workspace:cached']}", "{}", 1},
		{"a long mount above the root", "{volumes: [{type: bind, source: ../x, target: /x}]}", "{}", 1},
		{"a library that is not installed", "{build: ., environment: {PKCS11_LIBRARY: " + other + "}}", "{}", 1},
		{"an overlay that resets the library", "{build: ., environment: [PKCS11_LIBRARY=" + other + "]}", "{environment: !reset []}", 0},
		{"an overlay that resets one variable", "{build: ., environment: {PKCS11_LIBRARY: " + other + "}}", "{environment: {PKCS11_LIBRARY: !reset null}}", 0},
		{"an overlay that resets one variable of a list", "{build: ., environment: [X=y, PKCS11_LIBRARY=" + other + "]}", "{environment: {PKCS11_LIBRARY: !reset null}}", 0},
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
}

// TestComposeListFormEnvironmentBecomesAMapping: an entry without = has no
// value, the last entry of a variable wins, and an entry that is reset is gone.
func TestComposeListFormEnvironmentBecomesAMapping(t *testing.T) {
	docs, err := stackDocs([]string{"base"}, map[string]string{"base": "services: {s: {environment: [A=1, B, C=, D=x=y, A=2, !reset E=3]}}"})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]struct {
			Environment map[string]*string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := docs[0].Decode(&doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for k, v := range doc.Services["s"].Environment {
		got[k] = "no value"
		if v != nil {
			got[k] = "=" + *v
		}
	}
	want := map[string]string{"A": "=2", "B": "no value", "C": "=", "D": "=x=y"}
	if !maps.Equal(got, want) {
		t.Errorf("got %q; want %q", got, want)
	}
}

// TestComposeCheckoutMountCheckCatchesARegression: only a bind mount of the
// checkout root at /workspace passes, read after the overlay is merged.
// TestComposeStackTagBelowAnAlias: a tag of the overlay reaches a service that
// is built from an anchor, and only that service: u, the second user of the
// anchor, keeps the library that is not installed.
func TestComposeStackTagBelowAnAlias(t *testing.T) {
	const lib = "/usr/lib/softhsm/libsofthsm2.so"
	const other = "/usr/local/lib/softhsm/libsofthsm2.so"
	const common = "x-common: &common {build: ., environment: {PKCS11_LIBRARY: " + other + "}}\n"
	const reset = "services: {s: {environment: !reset {}}}"
	for _, c := range []struct {
		name, base, overlay string
	}{
		{"an alias", common + "services: {s: *common, u: *common}", reset},
		{"an alias of the first service", "services: {u: &u {build: ., environment: [PKCS11_LIBRARY=" + other + "]}, s: *u}", reset},
		{"an alias of a later user", "services: {s: &s {build: ., environment: [PKCS11_LIBRARY=" + other + "]}, u: *s}", reset},
		{"a merge", common + "services: {s: {<<: *common, restart: 'no'}, u: {<<: *common}}", reset},
		{"a merge of a list", "x-image: &image {build: .}\n" + common + "services: {s: {<<: [*image, *common]}, u: {<<: [*image, *common]}}", reset},
		{"a merge of a merge", common + "x-more: &more {<<: *common, restart: 'no'}\nservices: {s: {<<: *more}, u: {<<: *more}}", reset},
		{"an alias below the service", "x-env: &env {PKCS11_LIBRARY: " + other + "}\nservices: {s: {build: ., environment: *env}, u: {build: ., environment: *env}}", "services: {s: {environment: {PKCS11_LIBRARY: !reset null}}}"},
		{"an alias of a list below the service", "x-env: &env [PKCS11_LIBRARY=" + other + "]\nservices: {s: {build: ., environment: *env}, u: {build: ., environment: *env}}", "services: {s: {environment: {PKCS11_LIBRARY: !reset null}}}"},
		{"a merge with a list", "x-list: &list {build: ., environment: [PKCS11_LIBRARY=" + other + "]}\nservices: {s: {<<: *list}, u: {<<: *list}}", "services: {s: {environment: {PKCS11_LIBRARY: !reset null}}}"},
		{"an override", common + "services: {s: *common, u: *common}", "services: {s: {environment: !override {X: y}}}"},
		{"a tag in the overlay's own anchor", common + "services: {s: *common, u: *common}", "x-none: &none {environment: !reset {}}\nservices: {s: *none}"},
		{"a tag in the overlay's own merge", common + "services: {s: *common, u: *common}", "x-none: &none {environment: !reset {}}\nservices: {s: {<<: *none}}"},
		{"a key beside the merge", common + "services: {s: {<<: *common, environment: {PKCS11_LIBRARY: " + lib + "}}, u: *common}", "services: {}"},
		{"a key of the first merge in a list", "x-lib: &lib {environment: {PKCS11_LIBRARY: " + lib + "}}\n" + common + "services: {s: {<<: [*lib, *common]}, u: *common}", "services: {}"},
	} {
		t.Run(c.name, func(t *testing.T) {
			content := map[string]string{"base": c.base, "overlay": c.overlay}
			problems, _, err := testStackProblems([]string{"base", "overlay"}, content, lib)
			if err != nil {
				t.Fatal(err)
			}
			if len(problems) != 1 || !strings.HasPrefix(problems[0], "service u sets PKCS11_LIBRARY=") {
				t.Errorf("got problems %q; want one, the library of service u", problems)
			}
		})
	}
	for _, c := range []struct {
		name, base, line string
	}{
		{"an anchor that holds itself", "services: {s: &s {build: ., environment: *s}}", "line 1:"},
		{"an anchor that merges itself", "services: {s: &s {<<: *s}}", "line 1:"},
		{"a merge of a word", "services: {s: {<<: x}}", "line 1:"},
		{"two merge keys", common + "services:\n  s:\n    <<: *common\n    <<: {restart: 'no'}\n", "line 5:"},
		{"two merge keys in an anchor", common + "x-more: &more\n  <<: *common\n  <<: {restart: 'no'}\nservices: {s: *more}", "line 4:"},
		{"a merge key and the same key in quotes", common + "services:\n  s:\n    <<: *common\n    '<<': {restart: 'no'}\n", "line 5:"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := testStackProblems([]string{"base"}, map[string]string{"base": c.base}, lib)
			if err == nil || !strings.Contains(err.Error(), c.line) {
				t.Errorf("got error %v; want one that names %q", err, c.line)
			}
		})
	}
}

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
// exactly the supported packages passes, read from the last file that sets it.
func TestComposeSuiteCommandCheckCatchesARegression(t *testing.T) {
	const three = "./test/integration/pkcs8, ./test/integration/crypto, ./test/integration/pkcs11"
	const good = "{command: [go, test, -v, -count=1, '-tags=integration,pkcs11', " + three + "]}"
	for _, c := range []struct {
		name, base, overlay string
		ok                  bool
	}{
		{"the supported packages", good, "{restart: 'no'}", true},
		{"the supported packages in one line", "{command: go test -count=1 ./test/integration/pkcs11 ./test/integration/crypto ./test/integration/pkcs8}", "{}", true},
		{"the supported packages from the overlay", "{command: [go, test, ./...]}", good, true},
		{"a package left out", "{command: [go, test, -count=1, ./test/integration/pkcs8, ./test/integration/crypto]}", "{}", false},
		{"an unsupported package added", "{command: [go, test, -count=1, " + three + ", ./test/integration/api]}", "{}", false},
		{"the packages below a supported one", "{command: [go, test, -count=1, " + three + "/...]}", "{}", false},
		{"no -count=1", "{command: [go, test, -v, " + three + "]}", "{}", false},
		{"another count after it", "{command: [go, test, -count=1, -count=0, " + three + "]}", "{}", false},
		{"no -count=1 from the overlay", good, "{command: [go, test, " + three + "]}", false},
		{"a test filter", "{command: [go, test, -count=1, -run=TestRand, " + three + "]}", "{}", false},
		{"a package that is a flag's value", "{command: [go, test, -count=1, -run, " + three + "]}", "{}", false},
		{"every suite", "{command: [go, test, -count=1, ./test/integration/...]}", "{}", false},
		{"every suite beside the supported packages", "{command: [go, test, -count=1, " + three + ", ./test/integration/...]}", "{}", false},
		{"every package", "{command: [go, test, -count=1, ./...]}", "{}", false},
		{"a shell line", "{command: \"sh -c 'go test -count=1 ./test/integration/...'\"}", "{}", false},
		{"another command", "{command: [make, integration-test]}", "{}", false},
		{"no command", "{image: x}", "{}", false},
		{"the supported packages in an override", "{command: [go, test, ./...]}", "{command: !override [go, test, -count=1, " + three + "]}", true},
		{"an overlay that resets the command", good, "{command: !reset null}", false},
		{"a reset that holds the supported packages", good, "{command: !reset [go, test, -count=1, " + three + "]}", false},
		{"a reset that holds them in one line", good, "{command: !reset go test -count=1 ./test/integration/pkcs8 ./test/integration/crypto ./test/integration/pkcs11}", false},
		{"a reset in the only file with a command", "{command: !reset [go, test, -count=1, " + three + "]}", "{}", false},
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
// TestComposeShellCommandsLeaveOutRedirections: a redirection and its file are
// no words of a command and do not end it; a plain & and && do, and so does the
// & of &> in a shell that has no such operator.
func TestComposeShellCommandsLeaveOutRedirections(t *testing.T) {
	joined := [][]string{{"a", "b"}}
	split := [][]string{{"a"}, {"b"}}
	// What bash reads otherwise than /bin/sh.
	inBash := map[string][][]string{
		"a &>file b":  joined,
		"a &> file b": joined,
		"a &>>file b": joined,
		"a 2&>file b": {{"a", "2", "b"}},
	}
	for _, c := range []struct {
		script string
		want   [][]string
	}{
		{"a 2>&1 b", joined},
		{"a 2>& 1 b", joined},
		{"a >&2 b", joined},
		{"a >& 2 b", joined},
		{"a &>file b", split},
		{"a &> file b", split},
		{"a &>>file b", split},
		{"a 2>file b", joined},
		{"a 2> file b", joined},
		{"a 2>>file b", joined},
		{"a >|file b", joined},
		{"a>file b", joined},
		{"a <file b", joined},
		{"a < 'file name' b", joined},
		{">file a b", joined},
		{"a b 2>&1", joined},
		{"a >file 2>&1 b", joined},
		{"a 2&>file b", [][]string{{"a", "2"}, {"b"}}},
		{"a & >file b", split},
		{"a & b", split},
		{"a&b", split},
		{"a && b", split},
		{"a&&b", split},
		{"a 2>&1 & b", split},
		{"a 2>&1 && b", split},
		{"a >file&b", split},
		{"a &>file && b", split},
		{"a > ; b", split},
		{"a2>file b", [][]string{{"a2", "b"}}},
		{"a 2 >file b", [][]string{{"a", "2", "b"}}},
		{"a '2>&1' b", [][]string{{"a", "2>&1", "b"}}},
		{"a \\> b", [][]string{{"a", ">", "b"}}},
	} {
		t.Run(c.script, func(t *testing.T) {
			if got := shellCommands(c.script, redirection); !slices.EqualFunc(got, c.want, slices.Equal[[]string]) {
				t.Errorf("sh: got %q; want %q", got, c.want)
			}
			want, ok := inBash[c.script]
			if !ok {
				want = c.want
			}
			if got := shellCommands(c.script, bashRedirection); !slices.EqualFunc(got, want, slices.Equal[[]string]) {
				t.Errorf("bash: got %q; want %q", got, want)
			}
		})
	}
}

func TestComposeRunnerImageCheckCatchesARegression(t *testing.T) {
	const bash = "SHELL [\"/bin/bash\", \"-o\", \"pipefail\", \"-c\"]\n"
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
		{"a simulation as --just-print", "FROM a\nRUN apt-get --just-print install -y jq\n", false},
		{"a simulation as --recon", "FROM a\nRUN apt-get install --recon -y jq\n", false},
		{"a simulation as --no-act", "FROM a\nRUN apt-get install -y --no-act jq\n", false},
		{"a simulation with a package after 2>&1", "FROM a\nRUN apt-get --just-print install -y 2>&1 jq\n", false},
		{"a download only in combined options", "FROM a\nRUN apt-get install -yd jq\n", false},
		{"a simulation in combined options", "FROM a\nRUN apt-get install -ys jq\n", false},
		{"combined options before the install", "FROM a\nRUN apt-get -qqd install jq\n", false},
		{"combined options that install", "FROM a\nRUN apt-get install -yqq jq\n", true},
		{"a release with an s in its option", "FROM a\nRUN apt-get install -y -tstable jq\n", true},
		{"a setting with a d in combined options", "FROM a\nRUN apt-get install -yodir::x=/d jq\n", true},
		{"a value after combined options", "FROM a\nRUN apt-get install -yt jq x\n", false},
		{"a package after 2>&1", "FROM a\nRUN apt-get install -y 2>&1 jq\n", true},
		{"a package after >&2", "FROM a\nRUN apt-get install -y >&2 jq\n", true},
		{"a package after &>file", "FROM a\nRUN apt-get install -y &>/x jq\n", false},
		{"a package after &> file", "FROM a\nRUN apt-get install -y &> /x jq\n", false},
		{"a package after &>>file", "FROM a\nRUN apt-get install -y &>>/x jq\n", false},
		{"a package after &>file in bash", "FROM a\n" + bash + "RUN apt-get install -y &>/x jq\n", true},
		{"a package after &>> file in bash", "FROM a\n" + bash + "RUN apt-get install -y &>> /x jq\n", true},
		{"a package after &>file before bash", "FROM a\nRUN apt-get install -y &>/x jq\n" + bash, false},
		{"a package after &>file when sh is back", "FROM a\n" + bash + "SHELL [\"/bin/sh\", \"-c\"]\nRUN apt-get install -y &>/x jq\n", false},
		{"a package after &>file with bash in another stage", "FROM a AS b\n" + bash + "FROM c\nRUN apt-get install -y &>/x jq\n", false},
		{"a package after &>file with bash in the base stage", "FROM a AS b\n" + bash + "FROM --platform=x B AS c\nRUN echo\nFROM c\nRUN apt-get install -y &>/x jq\n", true},
		{"a package after 2>file", "FROM a\nRUN apt-get install -y 2>/x jq\n", true},
		{"a package after 2> file", "FROM a\nRUN apt-get install -y 2> /x jq\n", true},
		{"a file after &>", "FROM a\nRUN apt-get install -y x &>jq\n", false},
		{"a file after &> and a space", "FROM a\nRUN apt-get install -y x &> jq\n", false},
		{"a file after 2>", "FROM a\nRUN apt-get install -y x 2>jq\n", false},
		{"a file after 2> and a space", "FROM a\nRUN apt-get install -y x 2> jq\n", false},
		{"a word after 2>&1 and &&", "FROM a\nRUN apt-get install -y x 2>&1 && echo jq\n", false},
		{"a word after &", "FROM a\nRUN apt-get install -y x & echo jq\n", false},
		{"an install after &", "FROM a\nRUN sleep 1 & apt-get install -y jq\n", true},
		{"another apt command", "FROM a\nRUN apt-get remove install jq\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := finalStageInstalls(c.dockerfile, "jq"); got != c.want {
				t.Errorf("got %t; want %t", got, c.want)
			}
		})
	}
}
