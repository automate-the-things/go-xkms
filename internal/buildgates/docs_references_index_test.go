package buildgates

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

const (
	referencesDir  = "docs/references"
	referencesSums = "SHA256SUMS"
	replacedHeader = "## Replaced documents"
)

// referenceOwnPages are the files of docs/references go-xkms wrote itself.
// They have no publisher's bytes to keep, so SHA256SUMS does not list them,
// nor any README.md.
var referenceOwnPages = []string{
	"RFC_8555_COMPLIANCE.md",
	"SHA256SUMS",
	"android-key-attestation.md",
	"pkcs11-v3.0-to-v3.2-changes.md",
}

// referenceFolders are the folders of docs/references with an index of their
// own; "." is the main one.
var referenceFolders = []string{".", "rats", "suit"}

// tls12Citers are the places that may cite RFC 5246: Certificate
// Transparency encodes its signed structures by it (RFC 6962 §3.2).
var tls12Citers = []string{"pkg/acme/ct/", "docs/acme-issuance/"}

var (
	markdownLink = regexp.MustCompile(`\]\(([^)#\s]+)(?:#[^)]*)?\)`)
	indexedFile  = regexp.MustCompile("`([A-Za-z0-9][A-Za-z0-9._/-]*\\.(?:txt|pdf|html|md))`")
	replacedRow  = regexp.MustCompile("^\\| `([^`]+)`")
	// commentBreak is a line break inside a sentence: the comment leader of
	// the next line belongs to the break.
	commentBreak = regexp.MustCompile(`\s*\n\s*(?://|\*|#|>)*\s*`)
)

// referenceFiles returns every file under docs/references, named from there.
func referenceFiles(root string) ([]string, error) {
	dir := filepath.Join(root, filepath.FromSlash(referencesDir))
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		files = append(files, filepath.ToSlash(rel))
		return err
	})
	return files, err
}

// unlistedReferences returns the files no index names. indexes has each
// folder's README.md; a file in a folder without one is unlisted.
func unlistedReferences(files []string, indexes map[string]string) []string {
	var missing []string
	for _, f := range files {
		text, ok := indexes[path.Dir(f)]
		name := path.Base(f)
		if ok && (name == "README.md" || strings.Contains(text, "`"+name+"`") || strings.Contains(text, "]("+name+")")) {
			continue
		}
		missing = append(missing, f)
	}
	return missing
}

// brokenReferenceLinks returns the links of an index, and the copies it
// names, that exist says are not there. Paths are taken from the index's
// own directory; a name in a directory that is not one of referenceFolders
// is a path in the repository or in another project, not a copy.
func brokenReferenceLinks(text string, exists func(string) bool) []string {
	var broken []string
	for _, m := range markdownLink.FindAllStringSubmatch(text, -1) {
		if !strings.Contains(m[1], "://") && !exists(m[1]) {
			broken = append(broken, m[1])
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "- `") && !strings.HasPrefix(line, "| `") {
			continue
		}
		for _, m := range indexedFile.FindAllStringSubmatch(line, -1) {
			if !slices.Contains(referenceFolders, path.Dir(m[1])) {
				continue
			}
			if !exists(m[1]) {
				broken = append(broken, m[1])
			}
		}
	}
	return broken
}

// replacedDocuments reads the first column of the index's table of replaced
// documents.
func replacedDocuments(index string) []string {
	_, section, found := strings.Cut(index, replacedHeader+"\n")
	if !found {
		return nil
	}
	section, _, _ = strings.Cut(section, "\n## ")
	var names []string
	for _, line := range strings.Split(section, "\n") {
		if m := replacedRow.FindStringSubmatch(line); m != nil {
			names = append(names, m[1])
		}
	}
	return names
}

// citation compiles the pattern that finds name in running text. A space in
// the name also matches no space ("RFC8446") or a hyphen.
func citation(name string) *regexp.Regexp {
	words := strings.Fields(name)
	for i, w := range words {
		words[i] = regexp.QuoteMeta(w)
	}
	return regexp.MustCompile(`\b` + strings.Join(words, `[ -]?`) + `\b`)
}

// citations returns the names text cites, a name broken over two lines of a
// comment too.
func citations(text string, patterns map[string]*regexp.Regexp) []string {
	text = commentBreak.ReplaceAllString(text, " ")
	var cited []string
	for name, re := range patterns {
		if re.MatchString(text) {
			cited = append(cited, name)
		}
	}
	sort.Strings(cited)
	return cited
}

// parseSums reads a SHA256SUMS file: digest, two spaces, name.
func parseSums(text string) (map[string]string, error) {
	sums := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		digest, name, ok := strings.Cut(line, "  ")
		if !ok || len(digest) != sha256.Size*2 {
			return nil, fmt.Errorf("line %q is not a digest, two spaces and a name", line)
		}
		if _, twice := sums[name]; twice {
			return nil, fmt.Errorf("%s is listed twice", name)
		}
		sums[name] = digest
	}
	return sums, nil
}

// sumProblems compares the digests with the copies.
func sumProblems(files []string, sums map[string]string, read func(string) ([]byte, error)) []string {
	var problems []string
	seen := map[string]bool{}
	for _, f := range files {
		if path.Base(f) == "README.md" || slices.Contains(referenceOwnPages, f) {
			continue
		}
		seen[f] = true
		want, ok := sums[f]
		if !ok {
			problems = append(problems, f+" has no digest")
			continue
		}
		b, err := read(f)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != want {
			problems = append(problems, f+" is not the copy its digest was taken from")
		}
	}
	for name := range sums {
		if !seen[name] {
			problems = append(problems, name+" has a digest and no copy")
		}
	}
	sort.Strings(problems)
	return problems
}

// readReferences returns the files of docs/references and each folder's index.
func readReferences(t *testing.T) (files []string, indexes map[string]string) {
	t.Helper()
	files, err := referenceFiles(docsPathsRoot)
	if err != nil {
		t.Fatal(err)
	}
	indexes = map[string]string{}
	for _, dir := range referenceFolders {
		indexes[dir] = docsPathsRead(t, path.Join(referencesDir, dir, "README.md"))
	}
	return files, indexes
}

// TestReferenceIndex_ListsEveryCopy asserts the index names every file of
// docs/references.
func TestReferenceIndex_ListsEveryCopy(t *testing.T) {
	files, indexes := readReferences(t)
	for _, f := range unlistedReferences(files, indexes) {
		t.Errorf("docs/references/%s is in no index", f)
	}
}

// TestReferenceIndex_EveryLinkResolves asserts each link of the indexes
// and each copy they name is there.
func TestReferenceIndex_EveryLinkResolves(t *testing.T) {
	_, indexes := readReferences(t)
	for folder, text := range indexes {
		dir := path.Join(referencesDir, folder)
		exists := func(p string) bool {
			_, err := os.Stat(filepath.Join(docsPathsRoot, filepath.FromSlash(dir), filepath.FromSlash(p)))
			return err == nil
		}
		for _, l := range brokenReferenceLinks(text, exists) {
			t.Errorf("%s/README.md names %s, which is not there", dir, l)
		}
	}
}

// TestReferenceIndex_NoTextCitesAReplacedDocument asserts no Go or
// TypeScript source and no page under docs/ cites a document the index calls
// replaced, and that RFC 5246 is cited for Certificate Transparency alone.
// docs/SPEC.md is left out: only its owner changes it, and it cites
// csr-attestation-29 until then.
func TestReferenceIndex_NoTextCitesAReplacedDocument(t *testing.T) {
	_, indexes := readReferences(t)
	names := replacedDocuments(indexes["."])
	if len(names) == 0 {
		t.Fatalf("docs/references/README.md has no table under %q", replacedHeader)
	}
	patterns := map[string]*regexp.Regexp{}
	for _, n := range names {
		patterns[n] = citation(n)
	}
	tls12 := map[string]*regexp.Regexp{"RFC 5246": citation("RFC 5246")}

	err := filepath.WalkDir(docsPathsRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(docsPathsRoot, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			hidden := strings.HasPrefix(d.Name(), ".") && rel != "."
			if hidden || d.Name() == "node_modules" || rel == "docs/plans" || rel == referencesDir {
				return filepath.SkipDir
			}
			return nil
		}
		source := slices.Contains([]string{".go", ".ts", ".tsx"}, path.Ext(rel))
		page := strings.HasPrefix(rel, "docs/") && path.Ext(rel) == ".md"
		if !source && !page || rel == "docs/SPEC.md" || rel == "internal/buildgates/docs_references_index_test.go" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, n := range citations(string(b), patterns) {
			t.Errorf("%s cites %s, which docs/references/README.md calls replaced", rel, n)
		}
		mayCite := slices.ContainsFunc(tls12Citers, func(c string) bool { return strings.HasPrefix(rel, c) })
		if !mayCite && len(citations(string(b), tls12)) > 0 {
			t.Errorf("%s cites RFC 5246; TLS is RFC 9846", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestReferenceIndex_SumsMatchEveryCopy asserts SHA256SUMS has the digest of
// every copy and of nothing else.
func TestReferenceIndex_SumsMatchEveryCopy(t *testing.T) {
	files, _ := readReferences(t)
	sums, err := parseSums(docsPathsRead(t, referencesDir+"/"+referencesSums))
	if err != nil {
		t.Fatalf("docs/references/%s: %v", referencesSums, err)
	}
	read := func(f string) ([]byte, error) {
		return os.ReadFile(filepath.Join(docsPathsRoot, filepath.FromSlash(referencesDir), filepath.FromSlash(f)))
	}
	for _, p := range sumProblems(files, sums, read) {
		t.Errorf("docs/references: %s", p)
	}
}

// TestReferenceIndex_Detects asserts each check finds the fault it is for.
func TestReferenceIndex_Detects(t *testing.T) {
	index := "- `a.txt` — one\n\n" + replacedHeader + "\n\n| Replaced | Current |\n|---|---|\n| `RFC 1` | `a.txt` |\n| `Old Profile v1` | `gone.pdf` |\n| `Old Draft` | `suit/gone.txt`, `other/gone.txt` |\n\n## Documents\n\n[x](missing.md) [y](https://example.org/z)\n| `RFC 2` | no |\n"

	if got := unlistedReferences([]string{"a.txt", "b.txt", "rats/a.txt", "README.md", "new/README.md"}, map[string]string{".": index, "rats": ""}); !slices.Equal(got, []string{"b.txt", "rats/a.txt", "new/README.md"}) {
		t.Errorf("unlisted = %v", got)
	}
	exists := func(p string) bool { return p == "a.txt" }
	if got := brokenReferenceLinks(index, exists); !slices.Equal(got, []string{"missing.md", "gone.pdf", "suit/gone.txt"}) {
		t.Errorf("broken links = %v", got)
	}

	names := replacedDocuments(index)
	if !slices.Equal(names, []string{"RFC 1", "Old Profile v1", "Old Draft"}) {
		t.Fatalf("replaced = %v", names)
	}
	patterns := map[string]*regexp.Regexp{}
	for _, n := range names {
		patterns[n] = citation(n)
	}
	for text, want := range map[string][]string{
		"// see RFC 1 §2":                  {"RFC 1"},
		"// see RFC1":                      {"RFC 1"},
		"// the Old\n\t// Profile v1 §3":   {"Old Profile v1"},
		"the\n> Old Profile\n> v1, RFC\n1": {"Old Profile v1", "RFC 1"},
		"// see RFC 12 and Old Profile v2": nil,
	} {
		if got := citations(text, patterns); !slices.Equal(got, want) {
			t.Errorf("citations(%q) = %v, want %v", text, got, want)
		}
	}

	digest := sha256.Sum256([]byte("a"))
	sums, err := parseSums(hex.EncodeToString(digest[:]) + "  a.txt\n" + strings.Repeat("0", 64) + "  c.txt\n" + strings.Repeat("0", 64) + "  d.txt\n")
	if err != nil {
		t.Fatal(err)
	}
	read := func(string) ([]byte, error) { return []byte("a"), nil }
	want := []string{"b.txt has no digest", "c.txt is not the copy its digest was taken from", "d.txt has a digest and no copy"}
	if got := sumProblems([]string{"README.md", "a.txt", "b.txt", "c.txt"}, sums, read); !slices.Equal(got, want) {
		t.Errorf("sums = %v, want %v", got, want)
	}
	for _, bad := range []string{"abc  a.txt", strings.Repeat("0", 64) + " a.txt", strings.Repeat(strings.Repeat("0", 64)+"  a.txt\n", 2)} {
		if _, err := parseSums(bad); err == nil {
			t.Errorf("parseSums(%q) read a malformed file", bad)
		}
	}
}
