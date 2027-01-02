// Command exportsurface diffs the exported Go API of a set of modules
// between two revisions materialized as ordinary file trees.
//
// It deliberately does not invoke `go build`, `go list` or anything else
// that resolves a module graph: release-alpha.sh runs it as a precondition,
// before anything is written, and a step that needs `go mod download` to
// succeed is not fast or offline-safe enough for that job. Instead it parses
// only the .go files that make up each candidate package with go/parser and
// reads their top-level declarations directly, the same information `go doc`
// would show a consumer deciding whether a package changed shape.
//
// Usage:
//
//	exportsurface --old DIR --new DIR --module PATH [--module PATH ...]
//
// PATH is a module's directory relative to both --old and --new, e.g. ".",
// "sdk/go" -- repeat --module once per published module. Within a
// PATH, every directory that carries its own package -- except one that
// begins another Go module (has its own go.mod), is named "internal" or
// falls under a directory so named, is "testdata" or "vendor", or whose
// package clause is "main" -- contributes its exported declarations to that
// revision's symbol set.
//
// exportsurface prints one line per differing symbol, "+ <module>:<pkg>.<name>"
// for a symbol present only in --new, "- ..." for one present only in --old,
// and "~ <module>:<pkg>.<name>: <old form> -> <new form>" for one whose
// declaration differs, and exits 0 once the comparison completed. A
// difference is not a failure here: refusing a release over it is
// release-alpha.sh's policy, not this tool's -- this tool only ever reports
// what changed.
//
// A form is the declaration as the source states it, without the names of
// parameters, results and type parameters, without comments and without
// formatting. What the source does not state -- a type inferred from another
// package's function, the value of another package's constant -- is not in
// the form; docs/release-engineering/engineering.md lists those limits.
package main

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// usageError is returned for a malformed invocation, distinct from a
// moduleError so main can tell "fix the command line" apart from "fix the
// tree being compared" when it chooses an exit code.
type usageError struct {
	reason string
}

func (e *usageError) Error() string { return e.reason }

// pathEscapeError is returned when a --module argument would resolve outside
// the --old/--new tree it is supposed to name a directory under: an absolute
// path, a literal ".." segment, or (after joining and cleaning) a path Rel
// reports as outside root. --old/--new/--module are release-alpha.sh's own
// arguments, not attacker input in the usual sense, but this tool also runs
// against a fetched git ref's tree, and a module path that walks out of the
// two directories it is meant to compare is a bug worth refusing loudly
// rather than a filesystem walk worth having.
type pathEscapeError struct {
	module string
	root   string
	reason string
}

func (e *pathEscapeError) Error() string {
	return fmt.Sprintf("--module %q escapes %q: %s", e.module, e.root, e.reason)
}

// moduleError names the module and revision a failure happened under, so a
// parse error deep in a nested package does not read as "something in this
// program broke" -- it reads as "this file, under this module, in this tree".
type moduleError struct {
	revision string // "old" or "new"
	module   string
	path     string
	cause    error
}

func (e *moduleError) Error() string {
	return fmt.Sprintf("%s revision, module %q, %s: %v", e.revision, e.module, e.path, e.cause)
}

func (e *moduleError) Unwrap() error { return e.cause }

func main() {
	oldDir, newDir, modules, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "exportsurface: %v\n", err)
		fmt.Fprintln(os.Stderr, "usage: exportsurface --old DIR --new DIR --module PATH [--module PATH ...]")
		os.Exit(2)
	}

	lines, err := report(oldDir, newDir, modules)
	if err != nil {
		fmt.Fprintf(os.Stderr, "exportsurface: %v\n", err)
		os.Exit(1)
	}
	for _, l := range lines {
		fmt.Println(l)
	}
}

// report returns the lines main prints: the added names, then the removed
// ones, then the changed ones, each group sorted.
func report(oldDir, newDir string, modules []string) ([]string, error) {
	added, removed, changed, err := diff(oldDir, newDir, modules)
	if err != nil {
		return nil, err
	}
	lines := make([]string, 0, len(added)+len(removed)+len(changed))
	for _, s := range added {
		lines = append(lines, "+ "+s)
	}
	for _, s := range removed {
		lines = append(lines, "- "+s)
	}
	for _, s := range changed {
		lines = append(lines, "~ "+s)
	}
	return lines, nil
}

func parseArgs(args []string) (oldDir, newDir string, modules []string, err error) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--old":
			if i+1 >= len(args) {
				return "", "", nil, &usageError{"--old needs a value"}
			}
			i++
			oldDir = args[i]
		case "--new":
			if i+1 >= len(args) {
				return "", "", nil, &usageError{"--new needs a value"}
			}
			i++
			newDir = args[i]
		case "--module":
			if i+1 >= len(args) {
				return "", "", nil, &usageError{"--module needs a value"}
			}
			i++
			modules = append(modules, args[i])
		default:
			return "", "", nil, &usageError{fmt.Sprintf("unknown argument %q", args[i])}
		}
	}
	if oldDir == "" {
		return "", "", nil, &usageError{"--old is required"}
	}
	if newDir == "" {
		return "", "", nil, &usageError{"--new is required"}
	}
	if len(modules) == 0 {
		return "", "", nil, &usageError{"at least one --module is required"}
	}
	return oldDir, newDir, modules, nil
}

// diff computes the symbol sets for every module under oldDir and newDir and
// returns what was added, removed and changed, each sorted for a deterministic
// report. A changed entry carries both forms: "<symbol>: <old> -> <new>".
func diff(oldDir, newDir string, modules []string) (added, removed, changed []string, err error) {
	oldRoot, err := resolveRoot(oldDir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("--old %q: %w", oldDir, err)
	}
	newRoot, err := resolveRoot(newDir)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("--new %q: %w", newDir, err)
	}

	addedSet := map[string]struct{}{}
	removedSet := map[string]struct{}{}
	changedSet := map[string]struct{}{}

	for _, m := range modules {
		oldSyms, err := collectModule(oldRoot, m, "old")
		if err != nil {
			return nil, nil, nil, err
		}
		newSyms, err := collectModule(newRoot, m, "new")
		if err != nil {
			return nil, nil, nil, err
		}
		for s := range newSyms {
			if _, ok := oldSyms[s]; !ok {
				addedSet[s] = struct{}{}
				continue
			}
			if was, is := oldSyms.form(s), newSyms.form(s); was != is {
				changedSet[s+": "+was+" -> "+is] = struct{}{}
			}
		}
		for s := range oldSyms {
			if _, ok := newSyms[s]; !ok {
				removedSet[s] = struct{}{}
			}
		}
	}

	added = setToSortedSlice(addedSet)
	removed = setToSortedSlice(removedSet)
	changed = setToSortedSlice(changedSet)
	return added, removed, changed, nil
}

// surface is the exported symbols of one module at one revision, each with the
// written forms of its declaration. A symbol has several forms when files
// under different build constraints declare it differently: the tool reads
// every file and evaluates no constraint, so all of them count.
type surface map[string]map[string]struct{}

func (s surface) add(symbol, form string) {
	if s[symbol] == nil {
		s[symbol] = map[string]struct{}{}
	}
	// The report is one line per symbol, whatever a literal in the source holds.
	s[symbol][strings.ReplaceAll(form, "\n", `\n`)] = struct{}{}
}

// form returns the forms of symbol as one string, in an order that does not
// depend on which file holds which.
func (s surface) form(symbol string) string {
	return strings.Join(setToSortedSlice(s[symbol]), " or ")
}

func setToSortedSlice(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// resolveRoot makes a --old/--new argument absolute and clean, once, so every
// module path validated against it (resolveModuleRoot) and every filesystem
// call that follows is anchored to one unambiguous tree rather than
// re-deriving it, differently, at each call site.
func resolveRoot(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

// resolveModuleRoot validates module against an already-resolved root (see
// resolveRoot) and returns the directory it names, still under root. Three
// checks, in order: module must be relative (an absolute path ignores root
// entirely); no path segment may be a literal ".."; and, via escapesRoot,
// filepath.Rel(root, joined) must not itself start with ".." -- the check
// that actually PROVES containment, since Clean alone collapses a ".."
// against an earlier segment rather than refusing it, and a module value
// assembled from separator-escaped segments could still Join to something
// Clean resolves outside root without ever containing a literal ".."
// component the segment scan above would have caught.
//
// This is the first, string-level layer of defense; collectModule opens an
// os.Root at root as the second, syscall-level one, which is what actually
// stops a symlink under root from pointing outside it -- something no amount
// of string validation here can see.
func resolveModuleRoot(root, module string) (string, error) {
	if filepath.IsAbs(module) {
		return "", &pathEscapeError{module, root, "must be relative, not absolute"}
	}
	for _, seg := range strings.Split(filepath.ToSlash(module), "/") {
		if seg == ".." {
			return "", &pathEscapeError{module, root, `must not contain a ".." segment`}
		}
	}
	joined := filepath.Clean(filepath.Join(root, module))
	escaped, err := escapesRoot(root, joined)
	if err != nil {
		return "", &pathEscapeError{module, root, err.Error()}
	}
	if escaped {
		return "", &pathEscapeError{module, root, "resolves outside --old/--new"}
	}
	return joined, nil
}

// escapesRoot reports whether joined -- expected to already be root/module,
// Cleaned -- lies outside root, using filepath.Rel as the actual containment
// proof rather than trusting that Clean alone kept it inside. Kept as its own
// function so it is unit tested directly against crafted root/joined pairs,
// not only through cases resolveModuleRoot's earlier, coarser ".." segment
// scan happens to let reach it.
func escapesRoot(root, joined string) (bool, error) {
	rel, err := filepath.Rel(root, joined)
	if err != nil {
		return false, err
	}
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)), nil
}

// collectModule walks every package directory under root/module and returns
// the exported symbols they declare, labelled "<module>:<pkg>.<name>". root
// must already be resolved (resolveRoot); module is validated against it
// (resolveModuleRoot) before anything reaches the filesystem -- and, as a
// second, independent layer, every filesystem call below goes through an
// os.Root opened at root, which refuses at the syscall level (not merely a
// string check a symlink could defeat) to resolve any name that would leave
// the directory tree it was opened on
// (https://github.com/securego/gosec/issues/1721; Clean/Abs/Join alone
// evaluate a ".." instead of refusing it, so they cannot make this guarantee
// on their own).
func collectModule(root, module, revision string) (result surface, retErr error) {
	modRoot, err := resolveModuleRoot(root, module)
	if err != nil {
		return nil, &moduleError{revision, module, root, err}
	}
	relModule, err := filepath.Rel(root, modRoot)
	if err != nil {
		return nil, &moduleError{revision, module, root, err}
	}
	relModule = filepath.ToSlash(relModule)

	rootHandle, err := os.OpenRoot(root)
	if err != nil {
		return nil, &moduleError{revision, module, root, err}
	}
	defer func() {
		if cerr := rootHandle.Close(); cerr != nil && retErr == nil {
			result, retErr = nil, &moduleError{revision, module, root, cerr}
		}
	}()
	rootFS := rootHandle.FS()

	info, err := fs.Stat(rootFS, relModule)
	if err != nil {
		return nil, &moduleError{revision, module, modRoot, err}
	}
	if !info.IsDir() {
		return nil, &moduleError{revision, module, modRoot, fmt.Errorf("not a directory")}
	}

	out := surface{}
	walkErr := fs.WalkDir(rootFS, relModule, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		if p != relModule && skipDir(rootFS, p, d.Name()) {
			return fs.SkipDir
		}
		return collectDir(rootFS, p, relModule, module, out)
	})
	if walkErr != nil {
		return nil, &moduleError{revision, module, modRoot, walkErr}
	}
	return out, nil
}

// skipDir is true for a directory that never contributes to the exported
// surface: hidden directories, fixtures, vendored code, anything named or
// nested under "internal" (go-xkms#419/#421's growth gate is scoped to the
// PUBLISHED surface, and "internal" is the language's own boundary for what
// is not that), and the root of another Go module -- sdk/go is
// scanned as its own --module entry, so descending into them while
// scanning "." would double count their symbols under the wrong label. p is
// relative to the os.Root fsys was opened on, in io/fs's always-forward-slash
// form, joined with "path" rather than "path/filepath" accordingly.
func skipDir(fsys fs.FS, p, name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch name {
	case "testdata", "vendor", "internal":
		return true
	}
	if _, err := fs.Stat(fsys, path.Join(p, "go.mod")); err == nil {
		return true
	}
	return false
}

// collectDir parses the non-test .go files directly inside dir -- one Go
// package, by construction -- and adds their exported declarations to out.
// A "main" package is skipped: nothing ever imports it, so it has no
// consumer-visible surface for a bump-level check to protect. dir and
// modRootRel are both relative to fsys (an os.Root's FS()), in io/fs form.
func collectDir(fsys fs.FS, dir, modRootRel, module string, out surface) error {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return err
	}

	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		fp := path.Join(dir, name)
		src, err := fs.ReadFile(fsys, fp)
		if err != nil {
			return fmt.Errorf("read %s: %w", fp, err)
		}
		f, err := parser.ParseFile(fset, fp, src, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", fp, err)
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		return nil
	}
	if files[0].Name.Name == "main" {
		return nil
	}

	relDir, err := filepath.Rel(modRootRel, dir)
	if err != nil {
		return err
	}
	relDir = filepath.ToSlash(relDir)

	consts := constTable{}
	scopes := make([]scope, len(files))
	for i, f := range files {
		scopes[i] = scope{consts: consts, imports: importNames(f), iota: noIota}
		consts.collect(f, scopes[i])
	}
	for i, f := range files {
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				addFunc(out, module, relDir, d, scopes[i])
			case *ast.GenDecl:
				addGenDecl(out, module, relDir, d, scopes[i])
			}
		}
	}
	for name, decls := range consts {
		if !ast.IsExported(name) {
			continue
		}
		for _, d := range decls {
			out.add(label(module, relDir, name), d.form())
		}
	}
	return nil
}

func addFunc(out surface, module, relDir string, d *ast.FuncDecl, sc scope) {
	if !d.Name.IsExported() {
		return
	}
	if d.Recv == nil {
		sc = sc.bind(fieldNames(d.Type.TypeParams))
		out.add(label(module, relDir, d.Name.Name), "func"+sc.typeParams(d.Type.TypeParams)+sc.signature(d.Type))
		return
	}
	recv := receiverTypeName(d.Recv)
	if recv == "" || !ast.IsExported(recv) {
		return
	}
	// Whether the receiver is a pointer decides which method sets hold the
	// method, so it is part of the form; the names the receiver gives the type
	// parameters are not.
	star := ""
	if _, ok := d.Recv.List[0].Type.(*ast.StarExpr); ok {
		star = "*"
	}
	sc = sc.bind(receiverTypeParams(d.Recv)).bind(fieldNames(d.Type.TypeParams))
	out.add(label(module, relDir, recv+"."+d.Name.Name),
		"func ("+star+recv+") "+sc.typeParams(d.Type.TypeParams)+sc.signature(d.Type))
}

// receiverTypeParams returns the names a generic receiver gives the type
// parameters of its type, in order.
func receiverTypeParams(fl *ast.FieldList) []string {
	expr := fl.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	var args []ast.Expr
	switch t := expr.(type) {
	case *ast.IndexExpr:
		args = []ast.Expr{t.Index}
	case *ast.IndexListExpr:
		args = t.Indices
	}
	names := make([]string, 0, len(args))
	for _, a := range args {
		name := "_"
		if id, ok := a.(*ast.Ident); ok {
			name = id.Name
		}
		names = append(names, name)
	}
	return names
}

// receiverTypeName returns the bare type name a method is declared on,
// unwrapping a pointer receiver and a generic receiver's type parameters --
// `func (s *Store[K]) Get` and `func (s Store[K]) Get` name the same surface.
func receiverTypeName(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	expr := fl.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
	case *ast.IndexListExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

// addGenDecl records the exported variables and types of d. Constants are not
// recorded here: their value can depend on their neighbours, so collectDir
// records them from the package's constTable.
func addGenDecl(out surface, module, relDir string, d *ast.GenDecl, sc scope) {
	switch d.Tok {
	case token.VAR:
		for _, spec := range d.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, n := range vs.Names {
				if n.IsExported() {
					out.add(label(module, relDir, n.Name), sc.variable(vs, i))
				}
			}
		}
	case token.TYPE:
		for _, spec := range d.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || !ts.Name.IsExported() {
				continue
			}
			tsc := sc.bind(fieldNames(ts.TypeParams))
			form := "type" + tsc.typeParams(ts.TypeParams) + " "
			if ts.Assign.IsValid() {
				form += "= "
			}
			switch t := ts.Type.(type) {
			case *ast.StructType:
				// Every exported field is a symbol of its own.
				form += "struct"
				addFields(out, module, relDir, ts.Name.Name, t.Fields, tsc)
			case *ast.InterfaceType:
				form += tsc.expr(t)
				addMethods(out, module, relDir, ts.Name.Name, t.Methods, tsc)
			default:
				form += tsc.expr(t)
			}
			out.add(label(module, relDir, ts.Name.Name), form)
		}
	}
}

// addFields records a struct's exported fields, including an embedded
// field's promoted name -- `Store` embedding `sync.Mutex` promotes `Lock`
// and `Unlock`, but the embed itself, `Mutex`, is also part of the surface.
func addFields(out surface, module, relDir, typeName string, fl *ast.FieldList, sc scope) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		if len(f.Names) == 0 {
			if name := embeddedName(f.Type); name != "" && ast.IsExported(name) {
				out.add(label(module, relDir, typeName+"."+name), "embedded field "+sc.expr(f.Type))
			}
			continue
		}
		for _, n := range f.Names {
			if n.IsExported() {
				out.add(label(module, relDir, typeName+"."+n.Name), "field "+sc.expr(f.Type))
			}
		}
	}
}

func embeddedName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return t.Sel.Name
	case *ast.StarExpr:
		return embeddedName(t.X)
	}
	return ""
}

// addMethods records an interface's own exported methods. An embedded
// interface has no Names and contributes nothing here -- its methods surface
// through its own type's entry, not duplicated onto the embedder.
func addMethods(out surface, module, relDir, typeName string, fl *ast.FieldList, sc scope) {
	if fl == nil {
		return
	}
	for _, f := range fl.List {
		if len(f.Names) == 0 {
			continue
		}
		for _, n := range f.Names {
			if n.IsExported() {
				out.add(label(module, relDir, typeName+"."+n.Name), "interface method "+sc.expr(f.Type))
			}
		}
	}
}

func label(module, relDir, name string) string {
	if relDir == "." {
		return module + ":" + name
	}
	return module + ":" + relDir + "." + name
}

// noIota is scope.iota outside a constant declaration.
const noIota = -1

// scope is what a declaration's identifiers mean, as far as its own package's
// source tells: the constants of the package, the packages the file imports,
// the type parameters in force and the value of iota.
type scope struct {
	consts  constTable
	imports map[string]string // name in the file -> import path
	params  map[string]string // type parameter -> its position, "$1"
	nparams int
	iota    int
}

// bind returns sc with names as further type parameters. They are written by
// position, so renaming one is no difference.
func (sc scope) bind(names []string) scope {
	if len(names) == 0 {
		return sc
	}
	params := make(map[string]string, len(sc.params)+len(names))
	for k, v := range sc.params {
		params[k] = v
	}
	for _, n := range names {
		sc.nparams++
		if n != "_" {
			params[n] = "$" + strconv.Itoa(sc.nparams)
		}
	}
	sc.params = params
	return sc
}

func fieldNames(fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var names []string
	for _, f := range fl.List {
		for _, n := range f.Names {
			names = append(names, n.Name)
		}
	}
	return names
}

var (
	majorVersionElem = regexp.MustCompile(`^v[0-9]+$`)
	versionSuffix    = regexp.MustCompile(`\.v[0-9]+$`)
)

// importNames maps the names a file refers to its imports by to their paths.
// The package clause of an import without an explicit name is in another
// module's source, so its name is taken from the path by the usual
// conventions; a reference no name matches keeps the qualifier as written.
func importNames(f *ast.File) map[string]string {
	names := map[string]string{}
	var guesses [][2]string
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		if spec.Name != nil {
			names[spec.Name.Name] = p
			continue
		}
		base := path.Base(p)
		guesses = append(guesses, [2]string{base, p})
		if majorVersionElem.MatchString(base) {
			base = path.Base(path.Dir(p))
		}
		base = versionSuffix.ReplaceAllString(base, "")
		guesses = append(guesses, [2]string{base, p},
			[2]string{strings.TrimSuffix(strings.TrimPrefix(base, "go-"), "-go"), p})
	}
	for _, g := range guesses {
		if _, ok := names[g[0]]; !ok {
			names[g[0]] = g[1]
		}
	}
	return names
}

// expr writes a type, or a constant expression, in its stable form.
func (sc scope) expr(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.ParenExpr:
		return sc.expr(e.X)
	case *ast.Ident:
		return sc.ident(e.Name)
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok {
			if p, ok := sc.imports[id.Name]; ok {
				return p + "." + e.Sel.Name
			}
		}
		return sc.expr(e.X) + "." + e.Sel.Name
	case *ast.StarExpr:
		return "*" + sc.expr(e.X)
	case *ast.Ellipsis:
		return "..." + sc.expr(e.Elt)
	case *ast.ArrayType:
		return "[" + sc.arrayLen(e.Len) + "]" + sc.expr(e.Elt)
	case *ast.MapType:
		return "map[" + sc.expr(e.Key) + "]" + sc.expr(e.Value)
	case *ast.ChanType:
		switch e.Dir {
		case ast.SEND:
			return "chan<- " + sc.expr(e.Value)
		case ast.RECV:
			return "<-chan " + sc.expr(e.Value)
		}
		return "chan " + sc.expr(e.Value)
	case *ast.FuncType:
		return "func" + sc.signature(e)
	case *ast.StructType:
		return sc.structType(e)
	case *ast.InterfaceType:
		return sc.interfaceType(e)
	case *ast.IndexExpr:
		return sc.expr(e.X) + "[" + sc.expr(e.Index) + "]"
	case *ast.IndexListExpr:
		return sc.expr(e.X) + "[" + sc.exprList(e.Indices) + "]"
	case *ast.CallExpr:
		return sc.expr(e.Fun) + "(" + sc.exprList(e.Args) + ")"
	case *ast.UnaryExpr:
		return e.Op.String() + sc.operand(e.X)
	case *ast.BinaryExpr:
		if e.Op == token.OR { // a union; its terms have no order
			terms := sc.unionTerms(e)
			sort.Strings(terms)
			return strings.Join(terms, " | ")
		}
		return sc.operand(e.X) + " " + e.Op.String() + " " + sc.operand(e.Y)
	case *ast.BasicLit:
		return literal(e)
	}
	return types.ExprString(e)
}

func (sc scope) ident(name string) string {
	if p, ok := sc.params[name]; ok {
		return p
	}
	switch name {
	case "byte":
		return "uint8"
	case "rune":
		return "int32"
	case "iota":
		if sc.iota != noIota {
			return strconv.Itoa(sc.iota)
		}
	}
	return name
}

func (sc scope) exprList(list []ast.Expr) string {
	out := make([]string, 0, len(list))
	for _, e := range list {
		out = append(out, sc.expr(e))
	}
	return strings.Join(out, ", ")
}

// operand is expr with the parentheses a nested binary expression needs.
func (sc scope) operand(e ast.Expr) string {
	if _, ok := ast.Unparen(e).(*ast.BinaryExpr); ok {
		return "(" + sc.expr(e) + ")"
	}
	return sc.expr(e)
}

func (sc scope) unionTerms(e ast.Expr) []string {
	if b, ok := ast.Unparen(e).(*ast.BinaryExpr); ok && b.Op == token.OR {
		return append(sc.unionTerms(b.X), sc.unionTerms(b.Y)...)
	}
	return []string{sc.operand(e)}
}

// literal writes a basic literal; a string is written with quotes however the
// source spells it.
func literal(l *ast.BasicLit) string {
	if l.Kind == token.STRING {
		if v, err := strconv.Unquote(l.Value); err == nil {
			return strconv.Quote(v)
		}
	}
	return l.Value
}

func (sc scope) arrayLen(e ast.Expr) string {
	switch e := e.(type) {
	case nil:
		return ""
	case *ast.Ellipsis:
		return "..."
	default:
		if v, ok := sc.eval(e); ok {
			return v.val.ExactString()
		}
		return sc.expr(e)
	}
}

// typeList writes the type of every parameter or result of fl, one entry per
// parameter however the source groups them.
func (sc scope) typeList(fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var out []string
	for _, f := range fl.List {
		t := sc.expr(f.Type)
		for range max(1, len(f.Names)) {
			out = append(out, t)
		}
	}
	return out
}

// typeParams writes the constraints of a type parameter list; the parameters
// themselves are their positions in it.
func (sc scope) typeParams(fl *ast.FieldList) string {
	if fl == nil {
		return ""
	}
	return "[" + strings.Join(sc.typeList(fl), ", ") + "]"
}

func (sc scope) signature(ft *ast.FuncType) string {
	out := "(" + strings.Join(sc.typeList(ft.Params), ", ") + ")"
	switch results := sc.typeList(ft.Results); len(results) {
	case 0:
		return out
	case 1:
		return out + " " + results[0]
	default:
		return out + " (" + strings.Join(results, ", ") + ")"
	}
}

// structType writes an anonymous struct type whole: field names, order and
// tags are all part of its identity.
func (sc scope) structType(st *ast.StructType) string {
	var fields []string
	for _, f := range st.Fields.List {
		form := sc.expr(f.Type)
		if f.Tag != nil {
			form += " " + literal(f.Tag)
		}
		if len(f.Names) == 0 {
			fields = append(fields, form)
		}
		for _, n := range f.Names {
			fields = append(fields, n.Name+" "+form)
		}
	}
	return "struct{" + strings.Join(fields, "; ") + "}"
}

// interfaceType writes an interface's methods, unexported ones too (one seals
// the interface), its embedded interfaces and its type set, sorted: their
// order in the source has no meaning.
func (sc scope) interfaceType(it *ast.InterfaceType) string {
	var elems []string
	for _, f := range it.Methods.List {
		ft, isMethod := f.Type.(*ast.FuncType)
		if !isMethod || len(f.Names) == 0 {
			elems = append(elems, sc.expr(f.Type))
			continue
		}
		for _, n := range f.Names {
			elems = append(elems, n.Name+sc.signature(ft))
		}
	}
	if len(elems) == 0 {
		return "any"
	}
	sort.Strings(elems)
	return "interface{" + strings.Join(elems, "; ") + "}"
}

// variable writes the type of the i-th variable of vs: the stated one, or the
// one its initializer states. An initializer whose type is declared elsewhere,
// a function call above all, leaves the type unknown to a source reader.
func (sc scope) variable(vs *ast.ValueSpec, i int) string {
	if vs.Type != nil {
		return "var " + sc.expr(vs.Type)
	}
	if len(vs.Values) == len(vs.Names) {
		if t := sc.initializerType(vs.Values[i]); t != "" {
			return "var " + t
		}
	}
	return "var (inferred type)"
}

func (sc scope) initializerType(e ast.Expr) string {
	switch e := ast.Unparen(e).(type) {
	case *ast.CompositeLit:
		return sc.expr(e.Type)
	case *ast.UnaryExpr:
		if lit, ok := ast.Unparen(e.X).(*ast.CompositeLit); ok && e.Op == token.AND {
			return "*" + sc.expr(lit.Type)
		}
	case *ast.FuncLit:
		return sc.expr(e.Type)
	case *ast.TypeAssertExpr:
		return sc.expr(e.Type)
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "make" && len(e.Args) > 0 {
			return sc.expr(e.Args[0])
		}
	case *ast.BasicLit:
		switch e.Kind {
		case token.INT:
			return "int"
		case token.FLOAT:
			return "float64"
		case token.IMAG:
			return "complex128"
		case token.CHAR:
			return "int32"
		case token.STRING:
			return "string"
		}
	case *ast.Ident:
		if e.Name == "true" || e.Name == "false" {
			return "bool"
		}
	}
	return ""
}

// constTable holds the package-level constants of one package by name. A name
// has several declarations when files under different build constraints each
// declare it.
type constTable map[string][]*constDecl

// constDecl is one constant with the type and expression that apply to it,
// its own or the ones it repeats from the specification above it. known and
// result are the evaluation, done at most once.
type constDecl struct {
	typ    ast.Expr
	value  ast.Expr
	scope  scope
	done   bool
	known  bool
	result constValue
}

// constValue is an evaluated constant: its type, or "untyped <kind>", and its
// value.
type constValue struct {
	typ string
	val constant.Value
}

func (t constTable) collect(f *ast.File, sc scope) {
	for _, decl := range f.Decls {
		d, ok := decl.(*ast.GenDecl)
		if !ok || d.Tok != token.CONST {
			continue
		}
		var typ ast.Expr
		var values []ast.Expr
		for i, spec := range d.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			if vs.Type != nil || len(vs.Values) > 0 {
				typ, values = vs.Type, vs.Values
			}
			sc.iota = i
			for j, n := range vs.Names {
				c := &constDecl{typ: typ, scope: sc}
				if j < len(values) {
					c.value = values[j]
				}
				t[n.Name] = append(t[n.Name], c)
			}
		}
	}
}

// eval evaluates the constant once. One that refers to itself finds itself
// done and not known.
func (d *constDecl) eval() (constValue, bool) {
	if d.done || d.value == nil {
		return d.result, d.known
	}
	d.done = true
	v, ok := d.scope.eval(d.value)
	if ok && d.typ != nil {
		v.typ = d.scope.expr(d.typ)
	}
	d.result, d.known = v, ok
	return v, ok
}

// form writes the constant's type and value; an expression the reader does
// not evaluate is written as it stands.
func (d *constDecl) form() string {
	if v, ok := d.eval(); ok {
		return "const " + v.typ + " = " + v.val.ExactString()
	}
	form := "const"
	if d.typ != nil {
		form += " " + d.scope.expr(d.typ)
	}
	if d.value != nil {
		form += " = " + d.scope.expr(d.value)
	}
	return form
}

// maxShift bounds the shifts eval carries out; the compiler's own bound on
// constants is of the same size.
const maxShift = 1024

// untypedRank orders the untyped kinds: an operation on two of them has the
// later one.
var untypedRank = map[string]int{
	"untyped bool": 1, "untyped string": 1, "untyped int": 1, "untyped rune": 2, "untyped float": 3,
}

var literalType = map[token.Token]string{
	token.INT: "untyped int", token.CHAR: "untyped rune", token.FLOAT: "untyped float", token.STRING: "untyped string",
}

// eval evaluates the constant expressions whose result does not depend on
// anything outside the package: literals, iota, the package's own constants,
// conversions and the arithmetic below. It reports false for the rest --
// division among them, whose meaning depends on types this reader does not
// resolve -- rather than give a value that could be wrong.
func (sc scope) eval(e ast.Expr) (constValue, bool) {
	switch e := ast.Unparen(e).(type) {
	case *ast.BasicLit:
		typ, ok := literalType[e.Kind]
		if !ok {
			return constValue{}, false
		}
		v := constant.MakeFromLiteral(e.Value, e.Kind, 0)
		return constValue{typ, v}, v.Kind() != constant.Unknown
	case *ast.Ident:
		return sc.evalIdent(e.Name)
	case *ast.UnaryExpr:
		x, ok := sc.eval(e.X)
		if !ok {
			return constValue{}, false
		}
		if (e.Op == token.SUB || e.Op == token.ADD) && isNumber(x.val) ||
			e.Op == token.NOT && x.val.Kind() == constant.Bool {
			return constValue{x.typ, constant.UnaryOp(e.Op, x.val, 0)}, true
		}
	case *ast.BinaryExpr:
		return sc.evalBinary(e)
	case *ast.CallExpr:
		// Apart from the built-in functions, a call in a constant expression
		// is a conversion.
		if len(e.Args) != 1 || isBuiltinCall(e.Fun) {
			return constValue{}, false
		}
		x, ok := sc.eval(e.Args[0])
		return constValue{sc.expr(e.Fun), x.val}, ok
	}
	return constValue{}, false
}

func (sc scope) evalIdent(name string) (constValue, bool) {
	switch decls := sc.consts[name]; len(decls) {
	case 0:
	case 1:
		return decls[0].eval()
	default: // which one holds depends on the build constraints
		return constValue{}, false
	}
	switch name {
	case "true", "false":
		return constValue{"untyped bool", constant.MakeBool(name == "true")}, true
	case "iota":
		return constValue{"untyped int", constant.MakeInt64(int64(sc.iota))}, sc.iota != noIota
	}
	return constValue{}, false
}

func (sc scope) evalBinary(e *ast.BinaryExpr) (constValue, bool) {
	x, okX := sc.eval(e.X)
	y, okY := sc.eval(e.Y)
	if !okX || !okY {
		return constValue{}, false
	}
	ints := x.val.Kind() == constant.Int && y.val.Kind() == constant.Int
	defined := false
	switch e.Op {
	case token.SHL, token.SHR:
		if !ints {
			return constValue{}, false
		}
		n, exact := constant.Uint64Val(y.val)
		if !exact || n > maxShift {
			return constValue{}, false
		}
		return constValue{x.typ, constant.Shift(x.val, e.Op, uint(n))}, true
	case token.ADD:
		defined = isNumber(x.val) && isNumber(y.val) ||
			x.val.Kind() == constant.String && y.val.Kind() == constant.String
	case token.SUB, token.MUL:
		defined = isNumber(x.val) && isNumber(y.val)
	case token.AND, token.OR, token.XOR, token.AND_NOT:
		defined = ints
	}
	if !defined {
		return constValue{}, false
	}
	// A typed operand gives the result its type; of two untyped ones the later
	// kind does.
	typ := x.typ
	if rx, ry := untypedRank[x.typ], untypedRank[y.typ]; rx > 0 && (ry == 0 || ry > rx) {
		typ = y.typ
	}
	return constValue{typ, constant.BinaryOp(x.val, e.Op, y.val)}, true
}

func isNumber(v constant.Value) bool {
	return v.Kind() == constant.Int || v.Kind() == constant.Float
}

func isBuiltinCall(fun ast.Expr) bool {
	switch f := ast.Unparen(fun).(type) {
	case *ast.Ident:
		switch f.Name {
		case "len", "cap", "min", "max", "real", "imag", "complex":
			return true
		}
	case *ast.SelectorExpr:
		id, ok := f.X.(*ast.Ident)
		return ok && id.Name == "unsafe"
	}
	return false
}
