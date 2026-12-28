package buildgates

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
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
	// figuresSuffix ends the name of the folder an HTML copy takes its
	// figures from.
	figuresSuffix = "_files"
)

// referenceOwnPages are the files of docs/references go-xkms wrote itself.
// They have no publisher's bytes to keep, so SHA256SUMS does not list them,
// nor any README.md.
var referenceOwnPages = []string{
	"RFC_8555_COMPLIANCE.md",
	"SHA256SUMS",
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
	// indexedFile is a copy an index names, or the folder with the figures of
	// an HTML copy.
	indexedFile = regexp.MustCompile("`([A-Za-z0-9][A-Za-z0-9._/-]*(?:\\.(?:txt|pdf|html|md)|" + figuresSuffix + "/))`")
	replacedRow = regexp.MustCompile("^\\| `([^`]+)`")
	// commentBreak is a line break inside a sentence: the comment leader of
	// the next line belongs to the break.
	commentBreak = regexp.MustCompile(`\s*\n\s*(?://|\*|#|>)*\s*`)
	// nameBreak separates the words of a document's name, versionWord is a
	// last word that gives its version.
	nameBreak   = regexp.MustCompile(`[ -]+`)
	versionWord = regexp.MustCompile(`^v[0-9]`)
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

// listItems returns the items of a page's lists, each with all its lines. An
// item ends at the next item, nested or not, and at a line that is not
// indented.
func listItems(text string) []string {
	var items []string
	open := false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "- "):
			items = append(items, trimmed)
			open = true
		case open && (trimmed == "" || strings.HasPrefix(line, " ")):
			items[len(items)-1] += "\n" + trimmed
		default:
			open = false
		}
	}
	return items
}

// indexEntries returns the names an index has an entry for: those a list
// item starts with, before its dash.
func indexEntries(text string) map[string]bool {
	entries := map[string]bool{}
	for _, item := range listItems(text) {
		if !strings.HasPrefix(item, "- `") {
			continue
		}
		head, _, _ := strings.Cut(item, " —")
		for _, m := range indexedFile.FindAllStringSubmatch(head, -1) {
			entries[m[1]] = true
		}
	}
	return entries
}

// unlistedReferences returns the files that have no entry in the list of
// their folder's index: a name in the table of replaced documents or in
// another entry's text is not one. indexes has each folder's README.md; a
// file in a folder without one is unlisted. The figures of an HTML copy are
// listed by their folder, and a page go-xkms wrote itself by a link too.
func unlistedReferences(files []string, indexes map[string]string) []string {
	entries := map[string]map[string]bool{}
	for dir, text := range indexes {
		entries[dir] = indexEntries(text)
	}
	var missing []string
	for _, f := range files {
		dir, name := path.Dir(f), path.Base(f)
		if strings.HasSuffix(dir, figuresSuffix) {
			dir, name = path.Dir(dir), path.Base(dir)+"/"
		}
		text, ok := indexes[dir]
		linked := slices.Contains(referenceOwnPages, f) && strings.Contains(text, "]("+name+")")
		if ok && (name == "README.md" || entries[dir][name] || linked) {
			continue
		}
		missing = append(missing, f)
	}
	return missing
}

// brokenReferenceLinks returns the links of an index, and the copies its list
// items and its table name, that exist says are not there. Paths are taken from the index's
// own directory; a name in a directory that is not one of referenceFolders
// is a path in the repository or in another project, not a copy.
func brokenReferenceLinks(text string, exists func(string) bool) []string {
	var broken []string
	for _, m := range markdownLink.FindAllStringSubmatch(text, -1) {
		if !strings.Contains(m[1], "://") && !exists(m[1]) {
			broken = append(broken, m[1])
		}
	}
	named := listItems(text)
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "| `") {
			named = append(named, line)
		}
	}
	for _, part := range named {
		for _, m := range indexedFile.FindAllStringSubmatch(part, -1) {
			if slices.Contains(referenceFolders, path.Dir(strings.TrimSuffix(m[1], "/"))) && !exists(m[1]) {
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

// citation compiles the pattern that finds name in running text and in a
// publisher's URL, in capitals or not. A space or hyphen in the name also
// matches the other, a slash, an underscore, a coded space or nothing:
// "RFC8446", "/rfc/rfc8446.txt", "/draft-ietf-rats-corim/11/". A version may
// be written "Version 2.6" and may follow the title's "for ..." part.
func citation(name string) *regexp.Regexp {
	const sep = `(?:[ _/-]|%20)?`
	words := nameBreak.Split(name, -1)
	last := len(words) - 1
	for i, w := range words {
		words[i] = regexp.QuoteMeta(w)
	}
	if last > 0 && versionWord.MatchString(words[last]) {
		words[last-1] += `(?:[ _-]for[ _-][\w .;-]{1,40}?)?`
		words[last] = `v(?:ersion)?` + sep + words[last][1:]
	}
	return regexp.MustCompile(`(?i)(?:^|[^0-9a-z])` + strings.Join(words, sep) + `(?:[^0-9a-z]|$)`)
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

// TestReferenceIndex_DetectsAChangedAndroidPage asserts the Android page,
// whose sections are copied word for word, is held to its digest.
func TestReferenceIndex_DetectsAChangedAndroidPage(t *testing.T) {
	const page = "android-key-attestation.md"
	all, err := parseSums(docsPathsRead(t, referencesDir+"/"+referencesSums))
	if err != nil {
		t.Fatal(err)
	}
	digest, ok := all[page]
	if !ok {
		t.Fatalf("%s has no digest for %s", referencesSums, page)
	}
	changed := func(string) ([]byte, error) {
		return []byte(docsPathsRead(t, referencesDir+"/"+page) + "x"), nil
	}
	want := []string{page + " is not the copy its digest was taken from"}
	if got := sumProblems([]string{page}, map[string]string{page: digest}, changed); !slices.Equal(got, want) {
		t.Errorf("sums = %v, want %v", got, want)
	}
}

// TestReferenceIndex_DetectsURLCitations asserts a replaced document is found
// in the form its publisher's URL gives it, and its successor is not.
func TestReferenceIndex_DetectsURLCitations(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       bool
	}{
		{"RFC 8446", "https://www.rfc-editor.org/rfc/rfc8446.txt", true},
		{"RFC 8446", "https://datatracker.ietf.org/doc/html/rfc8446#section-4", true},
		{"RFC 8446", "see Rfc 8446, §4", true},
		{"RFC 8446", "https://www.rfc-editor.org/rfc/rfc9846.txt", false},
		{"RFC 8446", "https://www.rfc-editor.org/rfc/rfc84460.txt", false},
		{"draft-ietf-rats-corim-11", "https://www.ietf.org/archive/id/draft-ietf-rats-corim-11.html", true},
		{"draft-ietf-rats-corim-11", "https://datatracker.ietf.org/doc/draft-ietf-rats-corim/11/", true},
		{"draft-ietf-rats-corim-11", "https://datatracker.ietf.org/doc/draft-ietf-rats-corim/12/", false},
		{"EK Credential Profile v2.6", "TCG-EK-Credential-Profile-for-TPM-Family-2.0-Level-0-v2.6.pdf", true},
		{"EK Credential Profile v2.6", "TCG-EK-Credential-Profile-for-TPM-Family-2.0-Level-0-Version-2.6_pub.pdf", true},
		{"EK Credential Profile v2.6", "TCG-EK-Credential-Profile-for-TPM-Family-2.0-Level-0-v2.7.pdf", false},
		{"Platform Attribute Credential Profile", "platform%20attribute%20credential%20profile", true},
		{"CSD01", "https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/csd01/pkcs11-spec-v3.2-csd01.html", true},
	} {
		if got := citation(c.name).MatchString(c.text); got != c.want {
			t.Errorf("citation(%q) finds %q = %v, want %v", c.name, c.text, got, c.want)
		}
	}
}

// TestReferenceIndex_DetectsAMissingFileOnALaterLine asserts the link check
// reads every line of a list item.
func TestReferenceIndex_DetectsAMissingFileOnALaterLine(t *testing.T) {
	index := "- `a.txt`, `a.txt`,\n  `gone.pdf` — two\n  - `a.txt` with\n    `gone_files/`\n\n    and `gone.md`\n\nprose names `not-a-copy.md`\n"
	exists := func(p string) bool { return p == "a.txt" }
	want := []string{"gone.pdf", "gone_files/", "gone.md"}
	if got := brokenReferenceLinks(index, exists); !slices.Equal(got, want) {
		t.Errorf("broken links = %v, want %v", got, want)
	}
}

// TestReferenceIndex_DetectsADeletedEntry asserts a copy whose entry is
// deleted is unlisted, though the table of replaced documents still names it.
func TestReferenceIndex_DetectsADeletedEntry(t *testing.T) {
	const name = "rfc-9846.txt"
	index := docsPathsRead(t, path.Join(referencesDir, "README.md"))
	if got := unlistedReferences([]string{name}, map[string]string{".": index}); len(got) != 0 {
		t.Fatalf("unlisted before the deletion = %v", got)
	}
	deleted := strings.Replace(index, "\n- `"+name+"` —", "\n- a document —", 1)
	if deleted == index || !strings.Contains(deleted, "`"+name+"`") {
		t.Fatalf("the index has no entry for %s, or its table does not name it", name)
	}
	if got := unlistedReferences([]string{name}, map[string]string{".": deleted}); !slices.Equal(got, []string{name}) {
		t.Errorf("unlisted = %v, want %s", got, name)
	}

	figures := []string{"b_files/image001.png"}
	if got := unlistedReferences(figures, map[string]string{".": "- `b.html` with `b_files/` — b\n"}); len(got) != 0 {
		t.Errorf("unlisted figures = %v, want none", got)
	}
	if got := unlistedReferences(figures, map[string]string{".": "- `b.html` — b\n"}); !slices.Equal(got, figures) {
		t.Errorf("unlisted figures = %v, want %v", got, figures)
	}
}

// TestReferenceIndex_CheckoutKeepsTheBytes asserts a checkout that converts
// line endings leaves the copies, SHA256SUMS and the index as committed.
func TestReferenceIndex_CheckoutKeepsTheBytes(t *testing.T) {
	dir := t.TempDir()
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	contents := map[string]string{
		referencesDir + "/rfc-9846.txt":                     "a\nb\n",
		referencesDir + "/rats/rfc9334.txt":                 "a\nb\n",
		referencesDir + "/pkcs11-3.2.html":                  "a\r\nb\r\n",
		referencesDir + "/NIST.SP.800-78-5.pdf":             "%PDF-1.7\nb\n",
		referencesDir + "/" + referencesSums:                "a\nb\n",
		referencesDir + "/README.md":                        "a\nb\n",
		referencesDir + "/rats/README.md":                   "a\nb\n",
		referencesDir + "/pkcs11-v3.0-to-v3.2-changes.md":   "a\nb\n",
		referencesDir + "/android-key-attestation.md":       "a\nb\n",
		referencesDir + "/pkcs11-spec-v3.2-os_files/i1.png": "\x89PNG\r\n\x1a\n",
	}
	attributes := docsPathsRead(t, ".gitattributes")
	if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte(attributes), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, text := range contents {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "--quiet")
	git("config", "core.autocrlf", "true")
	git("add", "--all")
	if err := os.RemoveAll(filepath.Join(dir, "docs")); err != nil {
		t.Fatal(err)
	}
	git("checkout", "--", "docs")
	for name, want := range contents {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s is %q after a checkout, want %q", name, got, want)
		}
	}
}
