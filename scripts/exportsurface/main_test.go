package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestResolveRoot(t *testing.T) {
	t.Run("accepts a relative directory and returns it absolute and clean", func(t *testing.T) {
		wd, err := os.Getwd()
		if err != nil {
			t.Fatalf("os.Getwd: %v", err)
		}
		got, err := resolveRoot(".")
		if err != nil {
			t.Fatalf("resolveRoot(\".\"): %v", err)
		}
		want := filepath.Clean(wd)
		if got != want {
			t.Errorf("resolveRoot(\".\") = %q, want %q", got, want)
		}
	})

	t.Run("is idempotent on an already-absolute, already-clean directory", func(t *testing.T) {
		dir := t.TempDir()
		got, err := resolveRoot(dir)
		if err != nil {
			t.Fatalf("resolveRoot(%q): %v", dir, err)
		}
		if got != filepath.Clean(dir) {
			t.Errorf("resolveRoot(%q) = %q, want %q", dir, got, filepath.Clean(dir))
		}
	})
}

func TestResolveModuleRoot_Accepts(t *testing.T) {
	root := t.TempDir()

	cases := []struct {
		name   string
		module string
		want   string
	}{
		{"the root itself", ".", root},
		{"a single-segment subdirectory", "sdk", filepath.Join(root, "sdk")},
		{"a multi-segment subdirectory", "sdk/go", filepath.Join(root, "sdk", "go")},
		{"a trailing slash is cleaned away", "sdk/go/", filepath.Join(root, "sdk", "go")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := resolveModuleRoot(root, c.module)
			if err != nil {
				t.Fatalf("resolveModuleRoot(%q, %q): %v", root, c.module, err)
			}
			if got != c.want {
				t.Errorf("resolveModuleRoot(%q, %q) = %q, want %q", root, c.module, got, c.want)
			}
		})
	}
}

// TestResolveModuleRoot_RejectsEscapes is the gosec G703 regression: every
// one of these used to reach os.Stat/filepath.WalkDir unvalidated.
func TestResolveModuleRoot_RejectsEscapes(t *testing.T) {
	root := t.TempDir()

	cases := []struct {
		name   string
		module string
	}{
		{"an absolute path ignores root entirely", "/etc/passwd"},
		{"a bare \"..\"", ".."},
		{"a leading \"..\" segment", "../outside"},
		{"a trailing \"..\" segment", "sdk/.."},
		{"a \"..\" segment in the middle", "sdk/../../etc"},
		{"repeated \"..\" segments", "../../../../etc/passwd"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := resolveModuleRoot(root, c.module)
			if err == nil {
				t.Fatalf("resolveModuleRoot(%q, %q) = %q, nil -- want a rejection", root, c.module, got)
			}
			var pe *pathEscapeError
			if !errors.As(err, &pe) {
				t.Fatalf("resolveModuleRoot(%q, %q) error is %T (%v), want *pathEscapeError", root, c.module, err, err)
			}
			if pe.module != c.module {
				t.Errorf("pathEscapeError.module = %q, want %q", pe.module, c.module)
			}
			if got != "" {
				t.Errorf("resolveModuleRoot(%q, %q) returned a non-empty path %q on error", root, c.module, got)
			}
		})
	}
}

func TestEscapesRoot(t *testing.T) {
	t.Run("a path under root does not escape", func(t *testing.T) {
		escaped, err := escapesRoot("/a/b", "/a/b/c")
		if err != nil {
			t.Fatalf("escapesRoot: %v", err)
		}
		if escaped {
			t.Errorf("escapesRoot(/a/b, /a/b/c) = true, want false")
		}
	})

	t.Run("root itself does not escape", func(t *testing.T) {
		escaped, err := escapesRoot("/a/b", "/a/b")
		if err != nil {
			t.Fatalf("escapesRoot: %v", err)
		}
		if escaped {
			t.Errorf("escapesRoot(/a/b, /a/b) = true, want false")
		}
	})

	// This is the case resolveModuleRoot's earlier ".." segment scan makes
	// unreachable from a real --module argument today -- exercised directly
	// here so the containment proof itself is verified, not only the coarser
	// check that currently happens to precede every call reaching it.
	t.Run("a sibling directory escapes, with no \"..\" in sight", func(t *testing.T) {
		escaped, err := escapesRoot("/a/b", "/a/c")
		if err != nil {
			t.Fatalf("escapesRoot: %v", err)
		}
		if !escaped {
			t.Errorf("escapesRoot(/a/b, /a/c) = false, want true")
		}
	})

	t.Run("a parent directory escapes", func(t *testing.T) {
		escaped, err := escapesRoot("/a/b", "/a")
		if err != nil {
			t.Fatalf("escapesRoot: %v", err)
		}
		if !escaped {
			t.Errorf("escapesRoot(/a/b, /a) = false, want true")
		}
	})
}

// TestCollectModule_RejectsModuleEscape is the end-to-end case for the
// string-level layer: a module argument that resolveModuleRoot refuses never
// reaches os.OpenRoot at all.
func TestCollectModule_RejectsModuleEscape(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("seed go.mod: %v", err)
	}

	_, err := collectModule(root, "../escape", "old")
	if err == nil {
		t.Fatal("collectModule with an escaping module succeeded, want an error")
	}
	var me *moduleError
	if !errors.As(err, &me) {
		t.Fatalf("collectModule error is %T (%v), want *moduleError", err, err)
	}
	var pe *pathEscapeError
	if !errors.As(err, &pe) {
		t.Fatalf("collectModule error does not wrap *pathEscapeError: %v", err)
	}
}

// TestCollectModule_RejectsSymlinkEscape proves the second, syscall-level
// layer earns its place: a module name with no ".." anywhere in it, naming a
// symlink that itself points outside root, passes every string check in
// resolveModuleRoot and is refused only because collectModule resolves it
// through an os.Root opened at root rather than through a raw os.Stat or
// filepath.WalkDir call.
func TestCollectModule_RejectsSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs elevated privileges on windows")
	}

	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.go"), []byte("package secret\n\nfunc Exfiltrated() {}\n"), 0o600); err != nil {
		t.Fatalf("seed outside package: %v", err)
	}

	link := filepath.Join(root, "escape-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("os.Symlink: %v", err)
	}

	// The string-level layer alone would accept this: no "..", not absolute,
	// and it resolves (lexically) to a path under root.
	if _, err := resolveModuleRoot(root, "escape-link"); err != nil {
		t.Fatalf("resolveModuleRoot(%q, \"escape-link\") = %v, want nil (this case is exactly what it CANNOT see)", root, err)
	}

	_, err := collectModule(root, "escape-link", "old")
	if err == nil {
		t.Fatal("collectModule followed a symlink out of root and succeeded, want an error")
	}
}

func TestCollectModule_AcceptsAWellFormedModule(t *testing.T) {
	root := t.TempDir()
	pkgDir := filepath.Join(root, "pkg", "foo")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	src := "package foo\n\n// Exported is a symbol collectModule should find.\nfunc Exported() {}\n"
	if err := os.WriteFile(filepath.Join(pkgDir, "foo.go"), []byte(src), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	got, err := collectModule(root, ".", "new")
	if err != nil {
		t.Fatalf("collectModule(%q, \".\", \"new\") = %v", root, err)
	}
	const want = ".:pkg/foo.Exported"
	if _, ok := got[want]; !ok {
		t.Errorf("collectModule result = %v, want it to contain %q", got, want)
	}
}

// writeTree materializes files (slash-separated path to source) under a new
// temporary directory and returns it.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, src := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	return root
}

// requireReport compares the report of module "." between two trees.
func requireReport(t *testing.T, oldFiles, newFiles map[string]string, want ...string) {
	t.Helper()
	got, err := report(writeTree(t, oldFiles), writeTree(t, newFiles), []string{"."})
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("report:\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// TestReport_OneFile compares two versions of one package, each written as
// the body of a single file. No want lines means the two are the same API.
func TestReport_OneFile(t *testing.T) {
	cases := []struct {
		name     string
		old, new string
		want     []string
	}{
		// Names.
		{"an added function", `func A() {}`, "func A() {}\nfunc B() {}", []string{"+ .:p.B"}},
		{"a removed function", "func A() {}\nfunc B() {}", `func A() {}`, []string{"- .:p.B"}},
		{"added, removed and changed, in that order", "func A() {}\nfunc C() {}", "func B() {}\nfunc C() int { return 0 }",
			[]string{"+ .:p.B", "- .:p.A", "~ .:p.C: func() -> func() int"}},
		{"unexported names", "func a() {}\ntype t struct{ A int }", "func a() int { return 0 }\ntype t struct{ A string }", nil},

		// Functions and methods.
		{"a changed parameter type", `func F(a int) {}`, `func F(a string) {}`,
			[]string{"~ .:p.F: func(int) -> func(string)"}},
		{"a changed result", `func F() (n int, err error) { return }`, `func F() int { return 0 }`,
			[]string{"~ .:p.F: func() (int, error) -> func() int"}},
		{"an added variadic parameter", `func F(a int) {}`, `func F(a int, o ...string) {}`,
			[]string{"~ .:p.F: func(int) -> func(int, ...string)"}},
		{"renamed, grouped and unnamed parameters and results", `func F(a, b int, c string) (n int, err error) { return }`,
			"// F has a comment.\nfunc F(\n\tx int,\n\ty int,\n\t_ string,\n) (int, error) {\n\treturn 0, nil\n}", nil},
		{"a changed method", "type T struct{}\nfunc (t *T) M(a int) {}", "type T struct{}\nfunc (t *T) M(a int64) {}",
			[]string{"~ .:p.T.M: func (*T) (int) -> func (*T) (int64)"}},
		{"a receiver that became a pointer", "type T struct{}\nfunc (t T) M() {}", "type T struct{}\nfunc (x *T) M() {}",
			[]string{"~ .:p.T.M: func (T) () -> func (*T) ()"}},
		{"a method on an unexported type", "type t struct{}\nfunc (t) M() {}", "type t struct{}\nfunc (t) M() int { return 0 }", nil},

		// Type parameters.
		{"a changed constraint", `func F[T any](v T) {}`, `func F[T comparable](v T) {}`,
			[]string{"~ .:p.F: func[any]($1) -> func[comparable]($1)"}},
		{"swapped type parameters", `func F[K, V any](k K, v V) {}`, `func F[K, V any](v V, k K) {}`,
			[]string{"~ .:p.F: func[any, any]($1, $2) -> func[any, any]($2, $1)"}},
		{"renamed type parameters", "type S[K comparable, V any] struct{ M map[K]V }\nfunc (s *S[K, V]) Get(k K) V { panic(0) }",
			"type S[A comparable, B any] struct{ M map[A]B }\nfunc (s *S[X, Y]) Get(k X) Y { panic(0) }", nil},
		{"an added type parameter", `type S[K any] struct{}`, `type S[K, V any] struct{}`,
			[]string{"~ .:p.S: type[any] struct -> type[any, any] struct"}},

		// Types.
		{"a changed underlying type", `type T int`, `type T string`, []string{"~ .:p.T: type int -> type string"}},
		{"a changed kind", `type T struct{}`, `type T interface{ m() }`,
			[]string{"~ .:p.T: type struct -> type interface{m()}"}},
		{"a definition that became an alias", `type T int`, `type T = int`, []string{"~ .:p.T: type int -> type = int"}},
		{"changed map, channel, array and function types",
			"type A map[string]int\ntype B chan int\ntype C [4]byte\ntype D func(a int) error",
			"type A map[string]*int\ntype B <-chan int\ntype C [8]byte\ntype D func(a, b int) error",
			[]string{
				"~ .:p.A: type map[string]int -> type map[string]*int",
				"~ .:p.B: type chan int -> type <-chan int",
				"~ .:p.C: type [4]uint8 -> type [8]uint8",
				"~ .:p.D: type func(int) error -> type func(int, int) error",
			}},
		{"two spellings of one type", `func F(a interface{}, b []byte, c rune, d (*int)) {}`, `func F(a any, b []uint8, c int32, d *int) {}`, nil},
		{"an array length given by a constant", "const size = 4\ntype T [size]int", "const size = 5\ntype T [size]int",
			[]string{"~ .:p.T: type [4]int -> type [5]int"}},

		// Struct fields.
		{"a changed field type", `type T struct{ A int; b int }`, `type T struct{ A []int; b string }`,
			[]string{"~ .:p.T.A: field int -> field []int"}},
		{"an added and a removed field", `type T struct{ A, B int }`, `type T struct{ A, C int }`,
			[]string{"+ .:p.T.C", "- .:p.T.B"}},
		{"fields grouped, reordered and commented", `type T struct{ A, B int }`, "type T struct {\n\tB int // b\n\n\tA int\n}", nil},
		{"an embedded type that became a field", "type E struct{}\ntype T struct{ E }", "type E struct{}\ntype T struct{ E E }",
			[]string{"~ .:p.T.E: embedded field E -> field E"}},
		{"a field of an anonymous struct type", `type T struct{ A struct{ X, Y int } }`, `type T struct{ A struct{ X int; Y string } }`,
			[]string{"~ .:p.T.A: field struct{X int; Y int} -> field struct{X int; Y string}"}},

		// Interfaces.
		{"a changed interface method", `type I interface{ M(a int) error }`, `type I interface{ M(a int) }`,
			[]string{
				"~ .:p.I.M: interface method func(int) error -> interface method func(int)",
				"~ .:p.I: type interface{M(int) error} -> type interface{M(int)}",
			}},
		{"an added interface method", `type I interface{ A() }`, `type I interface{ A(); B() }`,
			[]string{"+ .:p.I.B", "~ .:p.I: type interface{A()} -> type interface{A(); B()}"}},
		{"an unexported method that seals an interface", `type I interface{ A() }`, `type I interface{ A(); seal() }`,
			[]string{"~ .:p.I: type interface{A()} -> type interface{A(); seal()}"}},
		{"a changed type set", `type I interface{ ~int | ~string }`, `type I interface{ ~int }`,
			[]string{"~ .:p.I: type interface{~int | ~string} -> type interface{~int}"}},
		{"reordered interface elements", "type E interface{}\ntype I interface{ A(x int); E; B() }", "type E any\ntype I interface{ B(); A(int); E }", nil},
		{"a reordered union", `type I interface{ ~int | ~string | ~bool }`, `type I interface{ ~string | ~bool | ~int }`, nil},

		// Variables.
		{"a changed variable type", `var V int`, `var V string`, []string{"~ .:p.V: var int -> var string"}},
		{"a changed variable value", `var V int = 1`, `var V int = 2`, nil},
		{"a variable type the initializer states", "type T struct{}\nvar A, B, C, D = T{}, &T{}, 1, func(a int) {}",
			"type T struct{}\nvar A, B, C, D = &T{}, T{}, \"\", func(a string) {}",
			[]string{
				"~ .:p.A: var T -> var *T",
				"~ .:p.B: var *T -> var T",
				"~ .:p.C: var int -> var string",
				"~ .:p.D: var func(int) -> var func(string)",
			}},
		{"a variable whose type only its initializer's callee states", "func f() int { return 0 }\nvar V = f()",
			"func g() string { return \"\" }\nvar V = g()", nil},
		{"a variable whose stated type went away", "func f() int { return 0 }\nvar V int = f()", "func f() int { return 0 }\nvar V = f()",
			[]string{"~ .:p.V: var int -> var (inferred type)"}},

		// Constants.
		{"a changed constant value", `const C = 1`, `const C = 2`,
			[]string{"~ .:p.C: const untyped int = 1 -> const untyped int = 2"}},
		{"a changed constant type", `const C int32 = 1`, `const C int64 = 1`,
			[]string{"~ .:p.C: const int32 = 1 -> const int64 = 1"}},
		{"a constant that lost its type", "type K string\nconst C K = \"a\"", "type K string\nconst C = \"a\"",
			[]string{`~ .:p.C: const K = "a" -> const untyped string = "a"`}},
		{"a changed untyped kind", `const C = 1`, `const C = 1.0`,
			[]string{"~ .:p.C: const untyped int = 1 -> const untyped float = 1"}},
		{"two spellings of one constant", "type K int\nconst (\n\tA K = 4096\n\tB = \"ab\"\n\tC = -1\n)",
			"type K int\nconst A = K(4 << 10)\nconst b = `b`\nconst B = \"a\" + b\nconst C = (1 - 2)", nil},
		{"an iota constant that moved", "type K int\nconst (\n\tA K = iota\n\tB\n)", "type K int\nconst (\n\tA K = iota\n\tX\n\tB\n)",
			[]string{"+ .:p.X", "~ .:p.B: const K = 1 -> const K = 2"}},
		{"a shifted iota", "const (\n\tA = 1 << iota\n\tB\n)", "const (\n\tA = 2 << iota\n\tB\n)",
			[]string{"~ .:p.A: const untyped int = 1 -> const untyped int = 2", "~ .:p.B: const untyped int = 2 -> const untyped int = 4"}},
		{"a constant behind an unexported one", "const c = 1\nconst C = c", "const c = 2\nconst C = c",
			[]string{"~ .:p.C: const untyped int = 1 -> const untyped int = 2"}},
		{"a constant expression the reader does not evaluate", `const C = len("ab") / 2`, `const C = len("abcd") / 2`,
			[]string{`~ .:p.C: const = len("ab") / 2 -> const = len("abcd") / 2`}},
		{"constants that refer to each other", "const A = B\nconst B = A", "const A = B\nconst B = A", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			requireReport(t,
				map[string]string{"p/p.go": "package p\n\n" + c.old + "\n"},
				map[string]string{"p/p.go": "package p\n\n" + c.new + "\n"},
				c.want...)
		})
	}
}

func TestReport_MovedWithinThePackage(t *testing.T) {
	requireReport(t,
		map[string]string{"p/a.go": "package p\n\nimport \"io\"\n\ntype T struct{ R io.Reader }\n\nfunc F(r io.Reader) {}\n\nconst C = 1\n"},
		map[string]string{
			"p/a.go": "package p\n\nconst C = 1\n",
			"p/b.go": "package p\n\nimport \"io\"\n\nfunc F(r io.Reader) {}\n\ntype T struct{ R io.Reader }\n",
		})
}

// TestReport_Imports: a type of another package is named by its import path,
// so the name a file imports the package under does not count and the
// package behind an unchanged name does.
func TestReport_Imports(t *testing.T) {
	file := func(imp, ref string) map[string]string {
		return map[string]string{"p/p.go": "package p\n\nimport " + imp + "\n\nfunc F(a " + ref + ") {}\n"}
	}
	cases := []struct {
		name     string
		old, new map[string]string
		want     []string
	}{
		{"an import renamed", file(`"example.com/a/types"`, "types.T"), file(`t "example.com/a/types"`, "t.T"), nil},
		{"a major version path", file(`"example.com/jwt/v5"`, "jwt.T"), file(`j "example.com/jwt/v5"`, "j.T"), nil},
		{"a version suffix", file(`"example.com/yaml.v3"`, "yaml.T"), file(`y "example.com/yaml.v3"`, "y.T"), nil},
		{"a package named by its version", file(`"example.com/core/v1"`, "v1.T"), file(`c "example.com/core/v1"`, "c.T"), nil},
		{"a go- prefix", file(`"example.com/go-usb"`, "usb.T"), file(`u "example.com/go-usb"`, "u.T"), nil},
		{"another package under the same name", file(`"example.com/a/types"`, "types.T"), file(`"example.com/b/types"`, "types.T"),
			[]string{"~ .:p.F: func(example.com/a/types.T) -> func(example.com/b/types.T)"}},
		{"a package the path does not name", file(`"example.com/x"`, "odd.T"), file(`"example.com/y"`, "odd.T"), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { requireReport(t, c.old, c.new, c.want...) })
	}
}

// TestReport_BuildTags: every non-test file is read, whatever its build
// constraint. A name declared differently by two files has both forms.
func TestReport_BuildTags(t *testing.T) {
	linux := "//go:build linux\n\npackage p\n\n"
	other := "//go:build !linux\n\npackage p\n\n"
	t.Run("a change behind a tag", func(t *testing.T) {
		requireReport(t,
			map[string]string{"p/a.go": linux + "func F(a int) {}\n", "p/b.go": other + "func F(a int) {}\n"},
			map[string]string{"p/a.go": linux + "func F(a int) {}\n", "p/b.go": other + "func F(a string) {}\n"},
			"~ .:p.F: func(int) -> func(int) or func(string)")
	})
	t.Run("a name only one tag declares", func(t *testing.T) {
		requireReport(t,
			map[string]string{"p/a.go": linux + "func F() {}\n", "p/b.go": other + "func G() {}\n"},
			map[string]string{"p/a.go": linux + "func F() {}\n", "p/b.go": other + "func H() {}\n"},
			"+ .:p.H", "- .:p.G")
	})
	t.Run("the files trade their declarations", func(t *testing.T) {
		requireReport(t,
			map[string]string{"p/a.go": linux + "const C = 1\n", "p/b.go": other + "const C = 2\n"},
			map[string]string{"p/a.go": linux + "const C = 2\n", "p/b.go": other + "const C = 1\n"})
	})
	t.Run("test files, main and internal packages", func(t *testing.T) {
		requireReport(t,
			map[string]string{"p/a_test.go": "package p\n\nfunc F() {}\n", "m/m.go": "package main\n\nfunc F() {}\n", "internal/i/i.go": "package i\n\nfunc F() {}\n"},
			map[string]string{"p/a_test.go": "package p\n\nfunc F(a int) {}\n", "m/m.go": "package main\n\nfunc F(a int) {}\n", "internal/i/i.go": "package i\n\nfunc F(a int) {}\n"})
	})
}

// TestReport_OneLinePerName: a literal that spans lines in the source stays
// on the one line of its name.
func TestReport_OneLinePerName(t *testing.T) {
	requireReport(t,
		map[string]string{"p/p.go": "package p\n\nconst C = \"a\" + len(`x\ny`)\n"},
		map[string]string{"p/p.go": "package p\n\nconst C = 1\n"},
		`~ .:p.C: const = "a" + len("x\ny") -> const untyped int = 1`)
}

func TestReport_Errors(t *testing.T) {
	good := writeTree(t, map[string]string{"p/p.go": "package p\n"})
	bad := writeTree(t, map[string]string{"p/p.go": "package p\n\nfunc F( {}\n"})
	for _, c := range []struct{ name, old, new, revision string }{
		{"a parse error in the old tree", bad, good, "old"},
		{"a parse error in the new tree", good, bad, "new"},
	} {
		t.Run(c.name, func(t *testing.T) {
			lines, err := report(c.old, c.new, []string{"."})
			var me *moduleError
			if !errors.As(err, &me) {
				t.Fatalf("report = %q, %v, want a *moduleError", lines, err)
			}
			if me.revision != c.revision {
				t.Errorf("moduleError.revision = %q, want %q", me.revision, c.revision)
			}
		})
	}
}
