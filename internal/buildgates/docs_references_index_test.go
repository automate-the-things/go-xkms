package buildgates

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/net/html"
)

const (
	referencesDir  = "docs/references"
	referencesSums = "SHA256SUMS"
	replacedHeader = "## Replaced documents"
	// figuresSuffix ends the name of the folder an HTML copy takes its
	// figures from.
	figuresSuffix = "_files"
	// maxLinkLabel is the number of characters a link label has at most
	// (CommonMark 0.31.2 §6.3).
	maxLinkLabel = 999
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
	// entryLink is a Markdown link, with its target; an image is not one.
	entryLink = regexp.MustCompile(`(^|[^!])\[[^\]]*\]\(([^)#\s]+)(?:#[^)]*)?\)`)
	// entryDash ends the heading of an entry.
	entryDash = regexp.MustCompile(`\s—`)
	// itemMarker starts a list item. thematicBreak, codeFence and otherBlock
	// (a heading, a table row, a block quote) are the lines beside it that end
	// a paragraph.
	itemMarker    = regexp.MustCompile(`^(?:[-*+]|[0-9]{1,9}[.)])(?:[ \t]+|$)`)
	thematicBreak = regexp.MustCompile(`^(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$`)
	codeFence     = regexp.MustCompile("^(?:(`{3,})[^`]*|(~{3,}).*)$")
	otherBlock    = regexp.MustCompile(`^(?:#{1,6}(?:[ \t]|$)|\||>)`)
	// interruptingItem is an item that may start inside a paragraph: it has
	// text, and a number is 1.
	interruptingItem = regexp.MustCompile(`^(?:[-*+]|0{0,8}1[.)]) `)
	// textUnderline makes the text above it a heading or the header of a
	// table, also where the line is a thematic break elsewhere; otherTag may
	// start an HTML block of kind 7. listItems models neither.
	textUnderline = regexp.MustCompile(`^(?:=+|-+|[-: |]*\|[-: |]*)$`)
	otherTag      = regexp.MustCompile(`^</?[A-Za-z][A-Za-z0-9-]*(?:[ />]|$)`)
	// linkDefinition is a link reference definition on one line (§4.7). One
	// with a footnote's label, a backslash or a parenthesis in its bare target
	// is taken for text. isLinkDefinition has the length of the label.
	linkDefinition = regexp.MustCompile(`^\[ *[^][\\^\s][^][\\]*\]: *(?:<[^<>\\]*>|[^\s<()\\[:cntrl:]][^\s()\\[:cntrl:]]*)` +
		`(?: +(?:"[^"\\]*"|'[^'\\]*'|\([^()\\]*\)))?$`)
	// htmlBlocks are the HTML blocks that end a paragraph, each with the line
	// that starts it and the text that ends it, on that line or a later one
	// (CommonMark 0.31.2 §4.6, kinds 1 to 6). A block tag's ends at a blank
	// line. Any other tag ends no paragraph.
	htmlBlocks = []struct{ start, end *regexp.Regexp }{
		{regexp.MustCompile(`(?i)^<(?:script|pre|style|textarea)(?:[ \t>]|$)`), regexp.MustCompile(`(?i)</(?:script|pre|style|textarea)>`)},
		{regexp.MustCompile(`^<!--`), regexp.MustCompile(`-->`)},
		{regexp.MustCompile(`^<\?`), regexp.MustCompile(`\?>`)},
		{regexp.MustCompile(`^<![A-Za-z]`), regexp.MustCompile(`>`)},
		{regexp.MustCompile(`^<!\[CDATA\[`), regexp.MustCompile(`\]\]>`)},
		{regexp.MustCompile(`(?i)^</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|` +
			`dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h[1-6]|head|header|hr|html|` +
			`iframe|legend|li|link|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|` +
			`table|tbody|td|tfoot|th|thead|title|tr|track|ul)(?:[ \t]|/?>|$)`), regexp.MustCompile(`^$`)},
	}
	// srcsetDescriptors is what follows the URL of a srcset candidate, up to
	// the comma that ends the candidate: one in parentheses does not.
	srcsetDescriptors = regexp.MustCompile(`^(?:[^,(]|\([^)]*\)?)*`)
	// srcsetDescriptor is one of them. positiveInteger and floatingPoint are
	// the numbers one may have before its letter.
	srcsetDescriptor = regexp.MustCompile(`(?:[^\s(]|\([^)]*\)?)+`)
	positiveInteger  = regexp.MustCompile(`^0*[1-9][0-9]*$`)
	floatingPoint    = regexp.MustCompile(`^-?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][-+]?[0-9]+)?$`)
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

// listItems returns the items of a page's lists, each with its own lines: a
// line belongs to the innermost item that holds it. An empty line parts the
// paragraphs of an item, and stands for a link definition. itemReader has the
// rules.
func listItems(text string) []string {
	return readItems(text).items
}

// refusedLines returns the lines of a page that itemReader does not model,
// each with its number and the reason.
func refusedLines(text string) []string {
	return readItems(text).refused
}

func readItems(text string) *itemReader {
	r := &itemReader{}
	for _, line := range strings.Split(text, "\n") {
		r.read(line)
	}
	return r
}

// openItem is a list item that takes lines.
type openItem struct {
	column int // where its text starts
	index  int // its place in itemReader.items
}

// itemReader reads the list items of a page line by line, by the part of
// CommonMark 0.31.2 an index needs.
//
// Modelled: items, nested or not, each with the column its text starts at
// (§5.2). A line indented to that column belongs to the item; one indented
// less does only where it is text that continues a paragraph. A heading with
// number signs, a thematic break, a table row that starts with "|", a block
// quote, a code fence, an HTML block of kinds 1 to 6 and an item each start
// with at most three spaces of indentation inside the item that holds them.
// With four or more the line is an indented code example, or text where it
// continues a paragraph; an item is given only the text. A tab counts as
// spaces to the next multiple of four.
// The lines of a code block or an HTML block start no item, nor do those of a
// block quote. A thematic break of "-" under link definitions alone, each on
// one line, underlines no text.
//
// Refused, with the line in refused: an underlined heading, a table whose
// rows do not start with "|", a table row directly under text, text directly
// under a block quote or a table row, a line that starts with any other HTML
// tag outside a paragraph, and an item whose first line starts another block.
type itemReader struct {
	items   []string
	refused []string
	line    int        // the number of the line
	open    []openItem // the innermost is the last

	paragraph   bool              // the line before was text of a paragraph
	definitions bool              // that paragraph has only link definitions so far, so it is none
	boxed       bool              // the line before was a block quote's or a table's
	bare        bool              // the line before was an item's marker alone
	ends        func(string) bool // finds the last line of the code or HTML block the line is in
}

func (r *itemReader) refuse(reason, body string) {
	r.refused = append(r.refused, fmt.Sprintf("%d: %s: %s", r.line, reason, body))
}

// add gives a line to the innermost open item.
func (r *itemReader) add(body string) {
	if n := len(r.open); n > 0 {
		r.items[r.open[n-1].index] += "\n" + body
	}
}

// addBlock is add for a line that continues no paragraph: an empty line
// parts it from the text before, also where the page has none there.
func (r *itemReader) addBlock(body string) {
	r.add("\n" + body)
}

func (r *itemReader) read(line string) {
	r.line++
	line = strings.TrimRight(expandTabs(line), " \r")
	body := strings.TrimLeft(line, " ")
	boxed, bare := r.boxed, r.bare
	r.boxed, r.bare = false, false
	if body == "" {
		r.add("")
		r.paragraph = false
		if r.ends != nil && r.ends("") {
			r.ends = nil
		}
		if bare { // an item starts with one blank line at most
			r.open = r.open[:len(r.open)-1]
		}
		return
	}
	indent := len(line) - len(body)
	depth, column := 0, 0 // the items the line is indented to
	for depth < len(r.open) && r.open[depth].column <= indent {
		column = r.open[depth].column
		depth++
	}
	if r.ends != nil && depth == len(r.open) {
		r.addBlock(body)
		if r.ends(line[column:]) {
			r.ends = nil
		}
		return
	}
	r.ends = nil // the item ended, and the block in it
	if indent-column > 3 {
		r.text(body, depth, boxed, true)
		return
	}
	r.start(body, indent, depth, boxed)
}

// start reads a line that may start a block inside the first depth items.
func (r *itemReader) start(body string, indent, depth int, boxed bool) {
	continues := r.paragraph && depth == len(r.open)
	marker := itemMarker.FindString(body)
	block, ends := blockStart(body)
	switch {
	case continues && textUnderline.MatchString(body) && (!r.definitions || !thematicBreak.MatchString(body)):
		r.refuse("an underline of text", body)
		r.add(body)
		r.paragraph = false
	case block, thematicBreak.MatchString(body), otherBlock.MatchString(body):
		if r.paragraph && body[0] == '|' {
			r.refuse("a table row under text", body)
		}
		r.open = r.open[:depth]
		r.addBlock(body)
		r.paragraph, r.ends = false, ends
		r.boxed = body[0] == '|' || body[0] == '>'
	case marker != "" && (!continues || interruptingItem.MatchString(body)):
		r.open = r.open[:depth]
		r.item(body, marker, indent)
	default:
		r.text(body, depth, boxed, false)
	}
}

// text reads a line that starts no block but a paragraph or, with code, an
// indented code example. A line of such an example is no text of the item: it
// names no file.
func (r *itemReader) text(body string, depth int, boxed, code bool) {
	if !r.paragraph {
		switch {
		case boxed:
			r.refuse("text under a block quote or a table row", body)
		case !code && otherTag.MatchString(body):
			r.refuse("an HTML tag that may start a block", body)
		}
		r.open = r.open[:depth]
		if !code {
			r.paragraph, r.definitions = true, isLinkDefinition(body)
			r.addBlock(r.shown(body))
		}
		return
	}
	r.definitions = r.definitions && isLinkDefinition(body)
	r.add(r.shown(body))
}

// shown returns what a line of a paragraph gives its item: nothing for a link
// definition, which is no text of the page. A line that looks like one below
// text is text.
func (r *itemReader) shown(body string) string {
	if r.definitions {
		return ""
	}
	return body
}

// item opens the item whose marker, with the spaces after it, starts body.
func (r *itemReader) item(body, marker string, indent int) {
	text := body[len(marker):]
	width := len(marker)
	spaces := width - len(strings.TrimRight(marker, " "))
	block, _ := blockStart(text)
	switch {
	case text == "":
		width++
		r.bare = true
	case spaces > 4: // one belongs to the marker, the others to a code example
		width -= spaces - 1
		r.refuse("an item that starts with a code example", body)
	case block, itemMarker.MatchString(text), thematicBreak.MatchString(text), otherBlock.MatchString(text), otherTag.MatchString(text):
		r.refuse("an item that starts with another block", body)
	}
	r.paragraph, r.definitions = text != "", isLinkDefinition(text)
	r.items = append(r.items, body[:len(marker)]+r.shown(text))
	r.open = append(r.open, openItem{column: indent + width, index: len(r.items) - 1})
}

// isLinkDefinition reports whether line, which starts a paragraph or follows
// other definitions in it, is a link reference definition.
func isLinkDefinition(line string) bool {
	if !linkDefinition.MatchString(line) {
		return false
	}
	label, _, _ := strings.Cut(line[1:], "]")
	return utf8.RuneCountInString(label) <= maxLinkLabel
}

// expandTabs replaces each tab by the spaces to the next multiple of four.
func expandTabs(line string) string {
	var b strings.Builder
	column := 0
	for _, c := range line {
		if c != '\t' {
			b.WriteRune(c)
			column++
			continue
		}
		n := 4 - column%4
		b.WriteString(strings.Repeat(" ", n))
		column += n
	}
	return b.String()
}

// blockStart reports whether line, without its indentation, starts a code
// block or an HTML block, and returns what finds the last line of that block:
// nil where that is line itself, as it may be for an HTML block. The function
// takes a line with its indentation inside the item that holds the block: a
// fence that is indented by four spaces ends no code block.
func blockStart(line string) (bool, func(string) bool) {
	if m := codeFence.FindStringSubmatch(line); m != nil {
		fence := m[1] + m[2]
		return true, func(l string) bool {
			end := strings.TrimLeft(l, " ")
			return len(l)-len(end) < 4 && len(end) >= len(fence) && strings.Trim(end, fence[:1]) == ""
		}
	}
	for _, b := range htmlBlocks {
		if !b.start.MatchString(line) {
			continue
		}
		if b.end.MatchString(line) {
			return true, nil
		}
		return true, b.end.MatchString
	}
	return false, nil
}

// indexEntries returns the names an index has an entry for: those in the
// heading of a list item, before its dash, where the item starts with one. A
// name is a file name in backticks or the target of a local link, which starts
// and ends in one paragraph. A remote link names no copy, whatever its text
// says.
func indexEntries(text string) map[string]bool {
	entries := map[string]bool{}
	for _, item := range listItems(text) {
		head, ok := strings.CutPrefix(item, "- ")
		if !ok {
			continue
		}
		if dash := entryDash.FindStringIndex(head); dash != nil {
			head = head[:dash[0]]
		}
		paragraphs := strings.Split(strings.TrimSpace(head), "\n\n")
		for i, p := range paragraphs {
			paragraphs[i] = entryLink.ReplaceAllStringFunc(p, func(link string) string {
				m := entryLink.FindStringSubmatch(link)
				if name, local := localPath(m[2]); local {
					return m[1] + "`" + name + "`"
				}
				return m[1] + "link"
			})
		}
		head = strings.Join(paragraphs, "\n\n")
		if !strings.HasPrefix(head, "`") {
			continue
		}
		for _, m := range indexedFile.FindAllStringSubmatch(head, -1) {
			entries[m[1]] = true
		}
	}
	return entries
}

// localPath returns the decoded path of a link or an image source, and false
// for one that is not a file beside the page: another host's, or one with its
// data inline.
func localPath(ref string) (string, bool) {
	u, err := url.Parse(ref)
	if err != nil {
		return ref, true
	}
	switch {
	case u.Host != "", u.Scheme == "http", u.Scheme == "https", u.Scheme == "data", u.Scheme == "mailto":
		return "", false
	case u.Scheme != "":
		return ref, true
	}
	return strings.TrimPrefix(u.Path, "./"), true
}

// localImages returns the files an HTML copy shows, named from
// docs/references: those in the src and the srcset of an img, and in the
// srcset of a source in a picture. name is the copy's own name there. A source
// that cannot be a file of docs/references is returned too: it has no file
// there.
func localImages(name, text string) []string {
	images, _ := imageSources(name, text)
	return images
}

// imageSources returns the images of localImages, and the srcset candidates
// that are not valid.
func imageSources(name, text string) (images, invalid []string) {
	add := func(ref string) {
		src, local := localPath(strings.TrimSpace(ref))
		if !local || src == "" {
			return
		}
		if !path.IsAbs(src) {
			src = path.Join(path.Dir(name), src)
		}
		if !slices.Contains(images, src) {
			images = append(images, src)
		}
	}
	picture := false // the token is in a picture
	for z := html.NewTokenizer(strings.NewReader(text)); ; {
		kind := z.Next()
		if kind == html.ErrorToken { // the end: a string has no other error
			return images, invalid
		}
		token := z.Token()
		start := kind == html.StartTagToken || kind == html.SelfClosingTagToken
		if token.Data == "picture" && (start || kind == html.EndTagToken) {
			picture = start
		}
		img := token.Data == "img"
		if !start || !img && (token.Data != "source" || !picture) {
			continue
		}
		for _, a := range token.Attr {
			switch {
			case a.Key == "src" && img:
				add(a.Val)
			case a.Key == "srcset":
				urls, bad := srcsetURLs(a.Val)
				for _, ref := range urls {
					add(ref)
				}
				invalid = append(invalid, bad...)
			}
		}
	}
}

// srcsetURLs returns the URL of each valid candidate of a srcset, split as the
// HTML standard does ("Parsing a srcset attribute"): a URL ends at white space,
// so a comma inside it, as in a data: URL, belongs to it, and one at its end
// ends the candidate. invalid has each candidate a browser drops for its
// descriptors, as written. Parentheses only tell where a candidate ends: a
// comma inside them does not end it, and no valid descriptor has any.
func srcsetURLs(srcset string) (urls, invalid []string) {
	const space = " \t\n\f\r"
	for {
		srcset = strings.TrimLeft(srcset, space+",")
		if srcset == "" {
			return urls, invalid
		}
		end := strings.IndexAny(srcset, space)
		if end < 0 {
			end = len(srcset)
		}
		ref := strings.TrimRight(srcset[:end], ",")
		descriptors := ""
		if len(ref) == end { // no comma ended the candidate
			descriptors = srcsetDescriptors.FindString(srcset[end:])
			end += len(descriptors)
		}
		srcset = srcset[end:]
		if validDescriptors(descriptors) {
			urls = append(urls, ref)
		} else {
			invalid = append(invalid, strings.Join(strings.Fields(ref+descriptors), " "))
		}
	}
}

// validDescriptors reports whether a srcset candidate may have these
// descriptors: none, one density ("2x"), or one width ("100w"), alone or with
// one height ("50h"). A width and a height are above zero, a density is not
// below it.
func validDescriptors(descriptors string) bool {
	var width, density, height bool
	for _, d := range srcsetDescriptor.FindAllString(descriptors, -1) {
		number, kind := d[:len(d)-1], d[len(d)-1]
		switch {
		case kind == 'w' && !width && !density && positiveInteger.MatchString(number):
			width = true
		case kind == 'h' && !height && !density && positiveInteger.MatchString(number):
			height = true
		case kind == 'x' && !width && !density && !height && floatingPoint.MatchString(number):
			value, err := strconv.ParseFloat(number, 64)
			if err != nil || value < 0 {
				return false
			}
			density = true
		default:
			return false
		}
	}
	return width || !height
}

// isHTML reports whether a file is an HTML copy.
func isHTML(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".html" || ext == ".htm"
}

// srcsetProblems returns the srcset candidates of the HTML copies among files
// that a browser drops.
func srcsetProblems(files []string, read func(string) ([]byte, error)) ([]string, error) {
	var problems []string
	for _, f := range files {
		if !isHTML(f) {
			continue
		}
		b, err := read(f)
		if err != nil {
			return nil, err
		}
		_, invalid := imageSources(f, string(b))
		for _, candidate := range invalid {
			problems = append(problems, f+" has the srcset candidate "+strconv.Quote(candidate)+", which is not valid")
		}
	}
	return problems, nil
}

// copyImages returns the images of each HTML copy among files.
func copyImages(files []string, read func(string) ([]byte, error)) (map[string][]string, error) {
	images := map[string][]string{}
	for _, f := range files {
		if !isHTML(f) {
			continue
		}
		b, err := read(f)
		if err != nil {
			return nil, err
		}
		images[f] = localImages(f, string(b))
	}
	return images, nil
}

// imageProblems returns the images of the HTML copies that have no file or no
// digest.
func imageProblems(images map[string][]string, files []string, sums map[string]string) []string {
	var problems []string
	for page, sources := range images {
		for _, src := range sources {
			if !slices.Contains(files, src) {
				problems = append(problems, page+" shows "+src+", which is not there")
			}
			if _, ok := sums[src]; !ok {
				problems = append(problems, page+" shows "+src+", which has no digest")
			}
		}
	}
	sort.Strings(problems)
	return problems
}

// unlistedReferences returns the files that have no entry in the list of
// their folder's index: a name in the table of replaced documents or in
// another entry's text is not one. indexes has each folder's README.md; a
// file in a folder without one is unlisted. A figure is listed when its
// folder has an entry and an HTML copy beside that folder shows the figure;
// images has the figures of each copy. A page go-xkms wrote itself is listed
// by a link anywhere in the index too.
func unlistedReferences(files []string, indexes map[string]string, images map[string][]string) []string {
	entries := map[string]map[string]bool{}
	for dir, text := range indexes {
		entries[dir] = indexEntries(text)
	}
	var missing []string
	for _, f := range files {
		dir, name := path.Dir(f), path.Base(f)
		if strings.HasSuffix(dir, figuresSuffix) {
			folder, parent := path.Base(dir)+"/", path.Dir(dir)
			shown := false
			for page, sources := range images {
				shown = shown || path.Dir(page) == parent && slices.Contains(sources, f)
			}
			if !shown || !entries[parent][folder] {
				missing = append(missing, f)
			}
			continue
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
// items and its table name, that exist says are not there. Paths are taken
// from the index's own directory; a name in a directory that is not one of referenceFolders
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

// readReference reads one file of docs/references.
func readReference(f string) ([]byte, error) {
	return os.ReadFile(filepath.Join(docsPathsRoot, filepath.FromSlash(referencesDir), filepath.FromSlash(f)))
}

// TestReferenceIndex_ListsEveryCopy asserts the index names every file of
// docs/references, and an HTML copy shows every figure.
func TestReferenceIndex_ListsEveryCopy(t *testing.T) {
	files, indexes := readReferences(t)
	images, err := copyImages(files, readReference)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range unlistedReferences(files, indexes, images) {
		t.Errorf("docs/references/%s is in no index, or is a figure no HTML copy shows", f)
	}
}

// TestReferenceIndex_EveryImageIsThere asserts each image an HTML copy shows
// from its own folder is there and has a digest, and each srcset candidate is
// valid.
func TestReferenceIndex_EveryImageIsThere(t *testing.T) {
	files, _ := readReferences(t)
	images, err := copyImages(files, readReference)
	if err != nil {
		t.Fatal(err)
	}
	sums, err := parseSums(docsPathsRead(t, referencesDir+"/"+referencesSums))
	if err != nil {
		t.Fatalf("docs/references/%s: %v", referencesSums, err)
	}
	invalid, err := srcsetProblems(files, readReference)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append(imageProblems(images, files, sums), invalid...) {
		t.Errorf("docs/references: %s", p)
	}
}

// TestReferenceIndex_EveryLineIsModelled asserts the indexes hold no structure
// that itemReader does not read as Markdown does.
func TestReferenceIndex_EveryLineIsModelled(t *testing.T) {
	_, indexes := readReferences(t)
	for folder, text := range indexes {
		for _, l := range refusedLines(text) {
			t.Errorf("%s:%s; the gate does not read it, write it another way", path.Join(referencesDir, folder, "README.md"), l)
		}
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
	for _, p := range sumProblems(files, sums, readReference) {
		t.Errorf("docs/references: %s", p)
	}
}

// TestReferenceIndex_Detects asserts each check finds the fault it is for.
func TestReferenceIndex_Detects(t *testing.T) {
	index := "- `a.txt` — one\n\n" + replacedHeader + "\n\n| Replaced | Current |\n|---|---|\n| `RFC 1` | `a.txt` |\n| `Old Profile v1` | `gone.pdf` |\n| `Old Draft` | `suit/gone.txt`, `other/gone.txt` |\n\n## Documents\n\n[x](missing.md) [y](https://example.org/z)\n| `RFC 2` | no |\n"

	if got := unlistedReferences([]string{"a.txt", "b.txt", "rats/a.txt", "README.md", "new/README.md"}, map[string]string{".": index, "rats": ""}, nil); !slices.Equal(got, []string{"b.txt", "rats/a.txt", "new/README.md"}) {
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
	index := "- `a.txt`, `a.txt`,\n  `gone.pdf` — two\n  - `a.txt` with\n    `gone_files/`\n\n    and `gone.md`\n\nprose names `not-a-copy.md`\n" +
		"- `a.txt`,\n`unindented.pdf` — three\nwith `unindented.md`\n"
	exists := func(p string) bool { return p == "a.txt" }
	want := []string{"gone.pdf", "gone_files/", "gone.md", "unindented.pdf", "unindented.md"}
	if got := brokenReferenceLinks(index, exists); !slices.Equal(got, want) {
		t.Errorf("broken links = %v, want %v", got, want)
	}
}

// TestReferenceIndex_ItemEnds asserts which unindented line after an item
// still belongs to it.
func TestReferenceIndex_ItemEnds(t *testing.T) {
	const item = "- `a.txt` — one\n"
	for name, c := range map[string]struct {
		text string
		want bool // the item names x.txt
	}{
		"text":                       {item + "`x.txt`\n", true},
		"second line of text":        {item + "two\n`x.txt`\n", true},
		"text after an indented one": {item + "  two\n`x.txt`\n", true},
		"number sign in text":        {item + "#1 `x.txt`\n", true},
		"code in text":               {item + "```a``` `x.txt`\n", true},
		"after a blank line":         {item + "\n`x.txt`\n", false},
		"indented after a blank":     {item + "\n  `x.txt`\n", true},
		"indented after the end":     {item + "\ntwo\n  `x.txt`\n", false},
		"another item":               {item + "- two `x.txt`\n", false},
		"item with a star":           {item + "* two `x.txt`\n", false},
		"numbered item":              {item + "1. two `x.txt`\n", false},
		"heading":                    {item + "## `x.txt`\n", false},
		"text after a heading":       {item + "## Two\n`x.txt`\n", false},
		"table row":                  {item + "| `x.txt` |\n", false},
		"block quote":                {item + "> `x.txt`\n", false},
		"code fence":                 {item + "```\n`x.txt`\n```\n", false},
		"code fence of tildes":       {item + "~~~ text\n`x.txt`\n~~~\n", false},
		"after a code fence":         {item + "```\ntwo\n```\n`x.txt`\n", false},
		"after an indented fence":    {item + "  ```\n  two\n  ```\n`x.txt`\n", false},
		"in an indented fence":       {item + "  ```\n`x.txt`\n", false},
		"thematic break":             {item + "---\n`x.txt`\n", false},
		"thematic break in the item": {item + "\n  ---\n  `x.txt`\n", true},
		"thematic break of stars":    {item + "* * *\n`x.txt`\n", false},
		"comment":                    {item + "<!-- `x.txt` -->\n", false},
		"comment of more lines":      {item + "<!-- two\n`x.txt`\n-->\n", false},
		"after a comment":            {item + "<!-- two -->\n`x.txt`\n", false},
		"after an indented comment":  {item + "  <!-- two -->\n`x.txt`\n", false},
		"in an indented comment":     {item + "  <!-- two\n`x.txt` -->\n", false},
		"processing instruction":     {item + "<?two `x.txt` ?>\n", false},
		"declaration":                {item + "<!DOCTYPE `x.txt`>\n", false},
		"character data":             {item + "<![CDATA[ `x.txt` ]]>\n", false},
		"preformatted text":          {item + "<PRE>`x.txt`</PRE>\n", false},
		"block tag":                  {item + "<div>`x.txt`</div>\n", false},
		"closing block tag":          {item + "</details> `x.txt`\n", false},
		"inline tag":                 {item + "<span>`x.txt`</span>\n", true},
		"inline tag like a block":    {item + "<preview>`x.txt`</preview>\n", true},
	} {
		items := listItems(c.text)
		if len(items) == 0 {
			t.Errorf("%s: no item", name)
			continue
		}
		if got := strings.Contains(items[0], "`x.txt`"); got != c.want {
			t.Errorf("%s: the item names x.txt = %v, want %v", name, got, c.want)
		}
	}
	if got := listItems("```\n- `x.txt` — an example\n```\n" + item); !slices.Equal(got, []string{strings.TrimSpace(item) + "\n"}) {
		t.Errorf("items beside a code block = %q", got)
	}

	const listed = "- `x.txt` — an example\n"
	for name, block := range map[string]string{
		"comment":              "<!--\n\n" + listed + "-->\n",
		"preformatted text":    "<pre>\n\n" + listed + "</pre>\n",
		"block tag":            "<div>\n" + listed + "</div>\n\n",
		"unclosed comment":     "<!-- two -->\n<!--\n" + listed,
		"comment, then an end": "<!--\n" + listed + "--> `x.txt`\n",
	} {
		if got := indexEntries(item + block); len(got) != 1 || !got["a.txt"] {
			t.Errorf("%s: entries = %v, want a.txt alone", name, got)
		}
	}
	for name, block := range map[string]string{
		"comment on one line":     "<!-- two -->\n",
		"block tag, a blank line": "<div>\n\n",
	} {
		if got := indexEntries(item + block + listed); !got["x.txt"] {
			t.Errorf("%s: the item after it is no entry", name)
		}
	}
}

// entriesOf returns the sorted names an index has an entry for.
func entriesOf(text string) []string {
	var names []string
	for e := range indexEntries(text) {
		names = append(names, e)
	}
	sort.Strings(names)
	return names
}

// TestReferenceIndex_ItemColumns asserts a line belongs to an item only at the
// column of the item's text, or as text that continues a paragraph.
func TestReferenceIndex_ItemColumns(t *testing.T) {
	a, both := []string{"a.txt"}, []string{"a.txt", "x.txt"}
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"comment at one space":        {"- `a.txt`\n <!-- `x.txt` -->\n", a},
		"paragraph at one space":      {"- `a.txt`\n\n `x.txt`\n", a},
		"fence at one space":          {"- `a.txt`\n ```\n `x.txt`\n ```\n", a},
		"wide marker":                 {"-   `a.txt`\n  <!-- `x.txt` -->\n", a},
		"indented item":               {"  - `a.txt`\n\n  `x.txt`\n", a},
		"tab after the marker":        {"-\t`a.txt`\n\n  `x.txt`\n", a},
		"tab before the line":         {"-\t`a.txt`\n\n\t`x.txt`\n", both},
		"outer item after a nested":   {"- one — two\n  - `a.txt`\n   <!-- `x.txt` -->\n", a},
		"outer item ends the fence":   {"- one — two\n  - `a.txt`\n    ```\n  `x.txt`\n", a},
		"outer item after a blank":    {"- one — two\n  - `a.txt`\n\n  `x.txt`\n", a},
		"text at one space":           {"- `a.txt`,\n `x.txt`\n", both},
		"nested text at one space":    {"- one — two\n  - `a.txt`,\n `x.txt`\n", both},
		"number inside a paragraph":   {"- `a.txt`, RFC\n  5246. `x.txt`\n", both},
		"lone marker in a paragraph":  {"- `a.txt`,\n  *\n`x.txt`\n", both},
		"number beside the paragraph": {"- `a.txt`,\n5246. `x.txt`\n", a},
	} {
		if got := entriesOf(c.text); !slices.Equal(got, c.want) {
			t.Errorf("%s: entries = %q, want %q", name, got, c.want)
		}
		if got := refusedLines(c.text); len(got) != 0 {
			t.Errorf("%s: refused = %q", name, got)
		}
	}
	if got, want := listItems("-\n\n  `x.txt`\n"), []string{"-\n"}; !slices.Equal(got, want) {
		t.Errorf("items after a marker and a blank line = %q, want %q", got, want)
	}
}

// TestReferenceIndex_CodeExamples asserts a line indented by four spaces
// inside the item that holds it starts no block: it is code, or text where it
// continues a paragraph.
func TestReferenceIndex_CodeExamples(t *testing.T) {
	const listed = "- `x.txt` — an example\n"
	a, x, both := []string{"a.txt"}, []string{"x.txt"}, []string{"a.txt", "x.txt"}
	cases := map[string]struct {
		text string
		want []string
	}{
		"comment":                    {"    <!--\n" + listed, x},
		"comment after a tab":        {"\t<!--\n" + listed, x},
		"comment, spaces and a tab":  {"  \t<!--\n" + listed, x},
		"comment at three spaces":    {"   <!--\n" + listed, nil},
		"block tag":                  {"    <div>\n" + listed, x},
		"fence":                      {"    ```\n" + listed, x},
		"fence in an item":           {"- `a.txt` — one\n\n      ```\n  " + listed, both},
		"item":                       {"    " + listed, nil},
		"item in an item":            {"- `a.txt` — one\n\n      " + listed, a},
		"fence that ends no block":   {"```\n    ```\n" + listed + "```\n", nil},
		"tab before that fence":      {"- `a.txt` — one\n  ```\n\t  ```\n  " + listed + "  ```\n", a},
		"text at the item's column":  {"- `a.txt` — one\n\n      two\n`x.txt`\n", a},
		"name":                       {"- `a.txt`\n\n      `x.txt`\n", a},
		"name beside a child":        {"- `a.txt`\n\n  123. child\n\n      `x.txt`\n", a},
		"name and dash":              {"- `a.txt`\n\n  123. child\n\n      `x.txt` — two\n", a},
		"text after a dash":          {"- `a.txt`\n\n      one — two\n\n  `x.txt`\n", both},
		"fence at the item's column": {"- `a.txt` — one\n  - two\n\n    ```\n    " + listed + "    ```\n", a},
	}
	for _, block := range []string{"<!-- two", "<div>", "```", "- two", "1. two", "---", "# two", "| two |", "> two"} {
		cases["in a paragraph: "+block] = struct {
			text string
			want []string
		}{"- `a.txt`,\n      " + block + "\n`x.txt`\n", both}
	}
	for name, c := range cases {
		if got := entriesOf(c.text); !slices.Equal(got, c.want) {
			t.Errorf("%s: entries = %q, want %q", name, got, c.want)
		}
		if got := refusedLines(c.text); len(got) != 0 {
			t.Errorf("%s: refused = %q", name, got)
		}
	}
}

// TestReferenceIndex_RefusesUnmodelledLines asserts a structure itemReader
// does not model is named with its line.
func TestReferenceIndex_RefusesUnmodelledLines(t *testing.T) {
	for text, want := range map[string]string{
		"- `a.txt`\n  ===\n`x.txt`\n":      "2: an underline of text: ===",
		"- `a.txt`\n  -\n`x.txt`\n":        "2: an underline of text: -",
		"- `a.txt`\n  ---\n`x.txt`\n":      "2: an underline of text: ---",
		"one\n-----\n":                     "2: an underline of text: -----",
		"one | two\n--- | ---\n":           "2: an underline of text: --- | ---",
		"- `a.txt`\n| `x.txt` |\n":         "2: a table row under text: | `x.txt` |",
		"| one |\n|---|\ntwo\n":            "3: text under a block quote or a table row: two",
		"- `a.txt`\n  > one\n`x.txt`\n":    "3: text under a block quote or a table row: `x.txt`",
		"> one\n      two\n":               "2: text under a block quote or a table row: two",
		"one\n\n<span>\n- `x.txt`\n":       "3: an HTML tag that may start a block: <span>",
		"</a>\n- `x.txt`\n":                "1: an HTML tag that may start a block: </a>",
		"-      `x.txt`\n":                 "1: an item that starts with a code example: -      `x.txt`",
		"- - `x.txt`\n":                    "1: an item that starts with another block: - - `x.txt`",
		"- <!-- one\n  - `x.txt`\n  -->\n": "1: an item that starts with another block: - <!-- one",
		"- ```\n  - `x.txt`\n  ```\n":      "1: an item that starts with another block: - ```",
		"- `a.txt`\n- > one\n":             "2: an item that starts with another block: - > one",
		"- <span>\n  - `x.txt`\n":          "1: an item that starts with another block: - <span>",
	} {
		if got := refusedLines(text); len(got) == 0 || got[0] != want {
			t.Errorf("refused lines of %q = %q, want %q first", text, got, want)
		}
	}
	const modelled = "> one\n> two\n\n# Three\n\n| a | b |\n|---|---|\n| c | d |\n\n<https://example.org/> <br>\n\n---\n" +
		"- `a.txt` — one <br>\n<br> two\n\n  ---\n\n  > three\n\n  - four\n    1. five\n\n  <!--\n  <span>\n  -->\n\n      <span>\n"
	if got := refusedLines(modelled); len(got) != 0 {
		t.Errorf("refused lines of a modelled page = %q", got)
	}
}

// TestReferenceIndex_BreakUnderDefinitions has a line of "-" under link
// definitions: a thematic break, unless a line of text is there too.
func TestReferenceIndex_BreakUnderDefinitions(t *testing.T) {
	const ref = "[ref]: /target\n"
	for text, want := range map[string]string{
		ref + "---\n": "",
		"[ref]: <a b> \"one\"\n[two]: https://example.org/#c 'd'\n-----\n": "",
		"one\n\n" + ref + "---\n":                      "",
		"- `a.txt`\n\n  " + ref + "  ---\n  `x.txt`\n": "",
		"- " + ref + "  ---\n":                         "",

		"one\n---\n":                        "2: an underline of text: ---",
		ref + "one\n---\n":                  "3: an underline of text: ---",
		"one\n" + ref + "---\n":             "3: an underline of text: ---",
		"- " + ref + "  one\n  ---\n":       "3: an underline of text: ---",
		ref + "\none\n---\n":                "4: an underline of text: ---",
		ref + "===\n":                       "2: an underline of text: ===",
		"[ref]: /target one\n---\n":         "2: an underline of text: ---",
		"[ref]: /target \"one\" two\n---\n": "2: an underline of text: ---",
		"[ref] /target\n---\n":              "2: an underline of text: ---",
		"[ ]: /target\n---\n":               "2: an underline of text: ---",
		"[^1]: one\n---\n":                  "2: an underline of text: ---",
	} {
		if got := strings.Join(refusedLines(text), "\n"); got != want {
			t.Errorf("refused lines of %q = %q, want %q", text, got, want)
		}
	}
	if got, want := entriesOf("- `a.txt`\n\n  "+ref+"  ---\n  `x.txt`\n"), []string{"a.txt", "x.txt"}; !slices.Equal(got, want) {
		t.Errorf("entries beside a definition = %q, want %q", got, want)
	}
}

// TestReferenceIndex_DefinitionIsNoEntry: a link reference definition shows no
// text, so what its label, target or title names is no entry. A line that looks
// like one below text is text.
func TestReferenceIndex_DefinitionIsNoEntry(t *testing.T) {
	const definition = "[ref]: /target \"[extra](x.txt)\"\n"
	a, both := []string{"a.txt"}, []string{"a.txt", "x.txt"}
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"link in the title":           {"- `a.txt`\n\n  " + definition + "  ---\n", a},
		"name in the title":           {"- `a.txt`\n\n  [ref]: /target \"`x.txt`\"\n", a},
		"name in the label":           {"- `a.txt`\n\n  [`x.txt`]: /target\n", a},
		"second definition":           {"- `a.txt`\n\n  [one]: /target\n  " + definition, a},
		"definition on the item":      {"- " + definition + "\n  `a.txt`\n", a},
		"text under the definition":   {"- `a.txt`\n\n  " + definition + "  `y.txt`\n", []string{"a.txt", "y.txt"}},
		"dash in the title":           {"- `a.txt`\n\n  [ref]: /target \"one — two\"\n\n  `x.txt`\n", both},
		"below text":                  {"- `a.txt`\n  " + definition, both},
		"below text of its own":       {"- `a.txt`\n\n  one\n  " + definition, both},
		"below a definition and text": {"- `a.txt`\n\n  [one]: /target\n  two\n  " + definition, both},
	} {
		if got := entriesOf(c.text); !slices.Equal(got, c.want) {
			t.Errorf("%s: entries = %q, want %q", name, got, c.want)
		}
		if got := refusedLines(c.text); len(got) != 0 {
			t.Errorf("%s: refused = %q", name, got)
		}
	}
}

// TestReferenceIndex_DefinitionLabelLength: a label has at most 999
// characters, whatever their bytes. With more the line is text.
func TestReferenceIndex_DefinitionLabelLength(t *testing.T) {
	for _, char := range []string{"a", "é", "語"} {
		for length, want := range map[int]string{
			999:  "",
			1000: "2: an underline of text: ---",
		} {
			text := "[" + strings.Repeat(char, length) + "]: /target\n---\n"
			if got := strings.Join(refusedLines(text), "\n"); got != want {
				t.Errorf("label of %d times %q: refused lines = %q, want %q", length, char, got, want)
			}
		}
	}
}

// TestReferenceIndex_SrcsetDescriptors asserts a srcset candidate with
// descriptors a browser does not take is no image of the page and is named as
// a problem.
func TestReferenceIndex_SrcsetDescriptors(t *testing.T) {
	for descriptors, valid := range map[string]bool{
		"": true, "2x": true, "1.5x": true, ".5x": true, "1e3x": true, "0x": true, "-0x": true,
		"100w": true, "0100w": true, "100w 50h": true, "50h  100w": true,
		"2q": false, "2": false, "x": false, "w": false, "2X": false, "2 x": false,
		"1.x": false, "+1x": false, "-1x": false, "1e999x": false, "NaNx": false, "0x1x": false,
		"0w": false, "1.5w": false, "-1w": false, "+1w": false, "100w 0h": false,
		"50h": false, "2x 2x": false, "100w 100w": false, "100w 50h 50h": false,
		"2x 100w": false, "100w 2x": false, "2x 50h": false, "50h 2x": false, "100w 2q": false,
	} {
		candidate := strings.TrimSpace("large.png " + descriptors)
		pages := map[string]string{"b.html": `<img srcset="` + candidate + `, small.png 1x">`}
		read := func(f string) ([]byte, error) { return []byte(pages[f]), nil }
		images, problems := []string{"large.png", "small.png"}, []string(nil)
		if !valid {
			images = images[1:]
			problems = []string{`b.html has the srcset candidate "` + strings.Join(strings.Fields(candidate), " ") + `", which is not valid`}
		}
		if got := localImages("b.html", pages["b.html"]); !slices.Equal(got, images) {
			t.Errorf("images with descriptors %q = %q, want %q", descriptors, got, images)
		}
		got, err := srcsetProblems([]string{"a.txt", "b.html"}, read)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, problems) {
			t.Errorf("problems with descriptors %q = %q, want %q", descriptors, got, problems)
		}
	}

	// A comma in parentheses ends no candidate.
	if _, invalid := imageSources("b.html", `<img srcset="one.png (a, b.png) 1x, two.png">`); !slices.Equal(invalid, []string{"one.png (a, b.png) 1x"}) {
		t.Errorf("invalid candidates = %q", invalid)
	}
	unread := func(string) ([]byte, error) { return nil, fs.ErrNotExist }
	if _, err := srcsetProblems([]string{"gone.html"}, unread); err == nil {
		t.Error("a copy that cannot be read has no error")
	}
}

// TestReferenceIndex_EntryStartsWithALink asserts a local link in the heading
// of an entry names a copy, and a link elsewhere does not.
func TestReferenceIndex_EntryStartsWithALink(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"local link":             {"- [RFC 1](a.txt) — one\n", []string{"a.txt"}},
		"link to a section":      {"- [RFC 1](./a.txt#section-2) — one\n", []string{"a.txt"}},
		"beside a file name":     {"- `b.txt`, [RFC 1](a.txt),\n[figures](a_files/) — one\n", []string{"a.txt", "a_files/", "b.txt"}},
		"dash on the next line":  {"- `b.txt`\n  — not [RFC 1](a.txt)\n", []string{"b.txt"}},
		"after the dash":         {"- `b.txt` — replaces [RFC 1](a.txt)\n", []string{"b.txt"}},
		"remote link":            {"- [RFC 1](https://example.org/a.txt) — one\n", nil},
		"remote link, file name": {"- [`a.txt`](https://example.org/a.txt) — one\n", nil},
		"remote link, no scheme": {"- `b.txt`, [`a.txt`](//example.org/a.txt) — one\n", []string{"b.txt"}},
		"image":                  {"- ![RFC 1](a.txt) — one\n", nil},
		"replaced documents":     {replacedHeader + "\n\n| Replaced | Current |\n|---|---|\n| [RFC 1](a.txt) | [RFC 2](b.txt) |\n", nil},
	} {
		var got []string
		for e := range indexEntries(c.text) {
			got = append(got, e)
		}
		sort.Strings(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: entries = %v, want %v", name, got, c.want)
		}
	}
}

// TestReferenceIndex_LinkInOneParagraph has the start of a link and its end in
// one item: they are a link only inside one paragraph.
func TestReferenceIndex_LinkInOneParagraph(t *testing.T) {
	const start, end = "- `a.txt` [extra\n", "  ](x.txt)\n"
	a, both := []string{"a.txt"}, []string{"a.txt", "x.txt"}
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"code example between":      {start + "\n      ]\n\n" + end, a},
		"blank line between":        {start + "\n" + end, a},
		"item between":              {start + "  - two\n\n" + end, a},
		"fence between":             {start + "  ```\n  two\n  ```\n" + end, a},
		"heading between":           {start + "  # two\n" + end, a},
		"break in the section":      {"- `a.txt` [extra](x.txt#one\n\n  two)\n", a},
		"next line":                 {start + end, both},
		"text between":              {start + "  two\n" + end, both},
		"link in a later paragraph": {"- `a.txt`\n\n  [extra\n" + end, both},
	} {
		if got := entriesOf(c.text); !slices.Equal(got, c.want) {
			t.Errorf("%s: entries = %q, want %q", name, got, c.want)
		}
		if got := refusedLines(c.text); len(got) != 0 {
			t.Errorf("%s: refused = %q", name, got)
		}
	}
}

// TestReferenceIndex_ComparesFiguresByName asserts a figure is listed by the
// HTML copy that shows it, and each image of a copy has its file and digest.
func TestReferenceIndex_ComparesFiguresByName(t *testing.T) {
	pages := map[string]string{
		"b.html": "<p><img width=1\nsrc=\"b_files/one.png\"><IMG SRC='b_files/two%20a.png'/>" +
			"<img src=b_files/one.png><img alt=none><img src=\"\">" +
			"<img src=\"https://example.org/r.png\"><img src=\"HTTP://example.org/r.png\"><img src=\"//example.org/r.png\">" +
			"<img src=\"data:image/png;base64,AAAA\"><!-- <img src=\"b_files/comment.png\"> -->",
		"rats/c.html": "<img src=\"../b_files/unused.png\"><img src=\"c_files/one.png\">",
	}
	read := func(f string) ([]byte, error) {
		text, ok := pages[f]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return []byte(text), nil
	}
	images, err := copyImages([]string{"a.txt", "b.html", "rats/c.html"}, read)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := images["b.html"], []string{"b_files/one.png", "b_files/two a.png"}; !slices.Equal(got, want) {
		t.Fatalf("images of b.html = %q, want %q", got, want)
	}
	if got, want := images["rats/c.html"], []string{"b_files/unused.png", "rats/c_files/one.png"}; !slices.Equal(got, want) {
		t.Fatalf("images of rats/c.html = %q, want %q", got, want)
	}
	if _, err := copyImages([]string{"gone.html"}, read); err == nil {
		t.Error("a copy that cannot be read has images")
	}

	files := []string{"b.html", "b_files/one.png", "b_files/two a.png", "b_files/unrelated.pdf", "b_files/unused.png", "rats/c.html", "rats/c_files/one.png"}
	indexes := map[string]string{".": "- `b.html` with `b_files/` — b\n", "rats": "- `c.html` with `c_files/` — c\n"}
	// The copy of another folder shows unused.png, not one beside its folder.
	if got, want := unlistedReferences(files, indexes, images), []string{"b_files/unrelated.pdf", "b_files/unused.png"}; !slices.Equal(got, want) {
		t.Errorf("unlisted = %q, want %q", got, want)
	}

	sums := map[string]string{}
	for _, f := range files {
		sums[f] = ""
	}
	if got := imageProblems(images, files, sums); len(got) != 0 {
		t.Errorf("problems of a whole folder = %q", got)
	}
	removed := slices.DeleteFunc(slices.Clone(files), func(f string) bool { return f == "b_files/two a.png" })
	if got, want := imageProblems(images, removed, sums), []string{"b.html shows b_files/two a.png, which is not there"}; !slices.Equal(got, want) {
		t.Errorf("problems of a removed figure = %q, want %q", got, want)
	}
	delete(sums, "b_files/one.png")
	if got, want := imageProblems(images, files, sums), []string{"b.html shows b_files/one.png, which has no digest"}; !slices.Equal(got, want) {
		t.Errorf("problems of a figure without a digest = %q, want %q", got, want)
	}

	const srcset = `<picture><source srcset="b_files/wide.png 2x, https://example.org/r.png 3x"></picture>` +
		`<img src="b_files/one.png" srcset="data:image/png;base64,AAAA 1x,b_files/two%20a.png 100w, //example.org/r.png">`
	shown := map[string][]string{"b.html": localImages("b.html", srcset)}
	whole := []string{"b_files/one.png", "b_files/two a.png", "b_files/wide.png"}
	sums = map[string]string{}
	for _, f := range whole {
		sums[f] = ""
	}
	if got := imageProblems(shown, whole, sums); len(got) != 0 {
		t.Errorf("problems of whole srcsets = %q", got)
	}
	for _, f := range whole[1:] {
		without := slices.DeleteFunc(slices.Clone(whole), func(w string) bool { return w == f })
		if got, want := imageProblems(shown, without, sums), []string{"b.html shows " + f + ", which is not there"}; !slices.Equal(got, want) {
			t.Errorf("problems without %s = %q, want %q", f, got, want)
		}
	}
	delete(sums, "b_files/two a.png")
	if got, want := imageProblems(shown, whole, sums), []string{"b.html shows b_files/two a.png, which has no digest"}; !slices.Equal(got, want) {
		t.Errorf("problems of a candidate without a digest = %q, want %q", got, want)
	}

	for text, want := range map[string][]string{
		`<img srcset="one.png">`:                                                    {"one.png"},
		`<img srcset=" , one.png,, two.png 2x,three.png">`:                          {"one.png", "two.png", "three.png"},
		"<img srcset=\"one.png\n1x,\n\ttwo.png\n2x\">":                              {"one.png", "two.png"},
		`<img srcset="one,a.png 1x, two.png">`:                                      {"one,a.png", "two.png"},
		`<img srcset="one.png (a, b.png) 1x, two.png">`:                             {"two.png"},
		`<img srcset="one.png (a, b.png">`:                                          nil,
		`<img srcset="data:image/png;base64,AAAA, https://example.org/a,b.png 2x">`: nil,
		`<img srcset="">`: nil,
		`<picture><source src="no.png" srcset="one.png"></picture><source srcset="no.png">`:         {"one.png"},
		`<video><source src="no.png" srcset="no.png"></video><a srcset="no.png" src="no.png">x</a>`: nil,
	} {
		if got := localImages("b.html", text); !slices.Equal(got, want) {
			t.Errorf("images of %s = %q, want %q", text, got, want)
		}
	}

	for src, want := range map[string]string{
		"/one.png":        "/one.png",
		"file:///one.png": "file:/one.png",
		"b_files/%zz.png": "b_files/%zz.png",
		"../one.png":      "../one.png",
	} {
		if got := localImages("b.html", `<img src="`+src+`">`); !slices.Equal(got, []string{want}) {
			t.Errorf("images of source %q = %q, want %q", src, got, want)
		}
	}
}

// TestReferenceIndex_DetectsADeletedEntry asserts a copy whose entry is
// deleted is unlisted, though the table of replaced documents still names it.
func TestReferenceIndex_DetectsADeletedEntry(t *testing.T) {
	const name = "a.txt"
	for _, entry := range []string{"`a.txt`", "[RFC 2](a.txt)"} {
		line := "- " + entry + " — two\n"
		index := "## Documents\n\n- `b.txt` — one\n" + line + "- `c.txt` — three\n\n" +
			replacedHeader + "\n\n| Replaced | Current |\n|---|---|\n| `RFC 1` | " + entry + " |\n"
		if got := unlistedReferences([]string{name}, map[string]string{".": index}, nil); len(got) != 0 {
			t.Errorf("%s: unlisted before the deletion = %v", entry, got)
		}
		deleted := strings.Replace(index, line, "", 1)
		if got := unlistedReferences([]string{name}, map[string]string{".": deleted}, nil); !slices.Equal(got, []string{name}) {
			t.Errorf("%s: unlisted = %v, want %s", entry, got, name)
		}
	}

	figures := []string{"b_files/image001.png"}
	images := map[string][]string{"b.html": figures}
	if got := unlistedReferences(figures, map[string]string{".": "- `b.html` with `b_files/` — b\n"}, images); len(got) != 0 {
		t.Errorf("unlisted figures = %v, want none", got)
	}
	if got := unlistedReferences(figures, map[string]string{".": "- `b.html` — b\n"}, images); !slices.Equal(got, figures) {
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
