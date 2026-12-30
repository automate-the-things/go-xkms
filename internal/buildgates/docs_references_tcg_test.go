package buildgates

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tcgLicenceSentence is the sentence of the TCG "Disclaimers, Notices, and
// License Terms" page that allows a TCG PDF to be kept unmodified in
// docs/references (go-xkms#2877). The README quotes it.
const tcgLicenceSentence = "except that you may freely do so for the purposes of (a) examining or implementing TCG specifications"

// tcgProvisioningGuidanceLicence is the licence sentence of the TCG TPM
// v2.0 Provisioning Guidance (2017), which reads "TCG documents" where the
// later documents read "TCG specifications". Its README entry quotes it.
const tcgProvisioningGuidanceLicence = "except that you may freely do so for the purposes of (a) examining or implementing TCG documents"

// tcgReferenceDocs are the TCG PDFs docs/references keeps, each with the
// version and date its README entry must name. licence is the sentence the
// entry quotes when the document's own licence page words it differently
// from tcgLicenceSentence; empty means the entry relies on the README's
// quoted sentence ("added under the licence above").
var tcgReferenceDocs = []struct {
	file    string
	version string
	date    string
	licence string
}{
	{"TCG-TPM-2.0-Keys-for-Device-Identity-and-Attestation-v1.00-r12.pdf", "Version 1.00 Revision 12", "8 October 2021", ""},
	{"TPM-2.0-Keys-for-Device-Identity-and-Attestation-v1.10r9_pub.pdf", "Version 1.1", "23 April 2025", ""},
	{"TCG-EK-Credential-Profile-for-TPM-Family-2.0-Level-0-v2.6.pdf", "Version 2.6", "4 December 2024", ""},
	{"TCG-Virtualized-Trusted-Platform-Architecture-v1.0-r0.26.pdf", "Version 1.0 Revision 0.26", "27 September 2011", ""},
	{"TCG-Platform-Attribute-Credential-Profile-v1.0-r16.pdf", "Version 1.0 Revision 16", "16 January 2018", ""},
	{"TCG-Platform-Attribute-Credential-Profile-v1.0-r16-Errata-v1.0.pdf", "Errata Version 1.0", "5 February 2018", ""},
	{"TCG-TPM-v2.0-Provisioning-Guidance-v1.0-r1.0.pdf", "Version 1.0 Revision 1.0", "15 March 2017", tcgProvisioningGuidanceLicence},
}

// readmeEntry returns the README list entry that names file: the text from
// the line naming it up to the next sibling or parent list item.
func readmeEntry(readme, file string) string {
	lines := strings.Split(readme, "\n")
	for i, l := range lines {
		if !strings.Contains(l, "`"+file+"`") {
			continue
		}
		indent := len(l) - len(strings.TrimLeft(l, " "))
		var b strings.Builder
		b.WriteString(l)
		for _, next := range lines[i+1:] {
			trimmed := strings.TrimLeft(next, " ")
			if strings.HasPrefix(trimmed, "- ") && len(next)-len(trimmed) <= indent {
				break
			}
			b.WriteString(" ")
			b.WriteString(strings.TrimSpace(next))
		}
		return strings.Join(strings.Fields(b.String()), " ")
	}
	return ""
}

// TestTCGReferencesKeptWithLicence asserts each TCG document of
// go-xkms#2877 is kept as a PDF whose own licence page carries the TCG
// redistribution sentence, and that its README entry names its version and
// date and the README quotes that sentence.
func TestTCGReferencesKeptWithLicence(t *testing.T) {
	// Words joined by single spaces, blockquote markers dropped: the
	// sentence is quoted across several "> " lines.
	var words []string
	for _, w := range strings.Fields(docsPathsRead(t, "docs/references/README.md")) {
		if w != ">" {
			words = append(words, w)
		}
	}
	readme := strings.Join(words, " ")
	if !strings.Contains(readme, tcgLicenceSentence) {
		t.Errorf("docs/references/README.md does not quote the TCG licence sentence %q", tcgLicenceSentence)
	}
	raw := docsPathsRead(t, "docs/references/README.md")
	for _, doc := range tcgReferenceDocs {
		b, err := os.ReadFile(filepath.Join(docsPathsRoot, "docs", "references", doc.file))
		if err != nil {
			t.Errorf("docs/references/%s: %v", doc.file, err)
			continue
		}
		if !bytes.HasPrefix(b, []byte("%PDF-")) {
			t.Errorf("docs/references/%s is not a PDF", doc.file)
		}
		entry := readmeEntry(raw, doc.file)
		if entry == "" {
			t.Errorf("docs/references/README.md has no entry naming %s", doc.file)
			continue
		}
		wants := []string{doc.version, doc.date, "PDF", "added under the licence above"}
		if doc.licence != "" {
			wants = []string{doc.version, doc.date, "PDF", "added under its own licence page", doc.licence}
		}
		for _, want := range wants {
			if !strings.Contains(entry, want) {
				t.Errorf("README entry for %s lacks %q", doc.file, want)
			}
		}
	}
}

// TestTCGDevIDv110r9IsPublished asserts the README calls the v1.10 r9 DevID
// specification PUBLISHED, as its footer does, not a review draft.
func TestTCGDevIDv110r9IsPublished(t *testing.T) {
	raw := docsPathsRead(t, "docs/references/README.md")
	entry := readmeEntry(raw, "TPM-2.0-Keys-for-Device-Identity-and-Attestation-v1.10r9_pub.pdf")
	if !strings.Contains(entry, "PUBLISHED") {
		t.Errorf("README entry for v1.10 r9 does not say PUBLISHED: %q", entry)
	}
	if strings.Contains(strings.ToLower(entry), "draft") {
		t.Errorf("README entry for v1.10 r9 still calls it a draft: %q", entry)
	}
}

// TestTCGEKProfileGovernsProfiles asserts the EK Credential Profile entry
// names the go-xkms code it governs with its sections.
func TestTCGEKProfileGovernsProfiles(t *testing.T) {
	raw := docsPathsRead(t, "docs/references/README.md")
	entry := readmeEntry(raw, "TCG-EK-Credential-Profile-for-TPM-Family-2.0-Level-0-v2.6.pdf")
	for _, want := range []string{"`pkg/ca/profiles.go`", "§3.2.9", "§3.2.15", "§3.2.16", "`pkg/tpm2`", "§2.2.2"} {
		if !strings.Contains(entry, want) {
			t.Errorf("EK Credential Profile entry lacks %q", want)
		}
	}
}

// TestTCGProvisioningGuidanceGovernsTPM2 asserts the Provisioning Guidance
// entry, the TCG document on the TPM provisioning roles (EK Creator,
// Platform Manufacturer, Platform Owner), names the pkg/tpm2 code that cites
// it with its sections.
func TestTCGProvisioningGuidanceGovernsTPM2(t *testing.T) {
	raw := docsPathsRead(t, "docs/references/README.md")
	entry := readmeEntry(raw, "TCG-TPM-v2.0-Provisioning-Guidance-v1.0-r1.0.pdf")
	for _, want := range []string{"Published", "EK Creator", "`pkg/tpm2/types.go`", "`pkg/tpm2/provision.go`", "`pkg/tpm2/storagekey.go`", "§7.4.1", "§7.5.1", "§7.6", "§7.8", "Table 2"} {
		if !strings.Contains(entry, want) {
			t.Errorf("Provisioning Guidance entry lacks %q", want)
		}
	}
}
