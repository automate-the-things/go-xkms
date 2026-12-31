package buildgates

import (
	"regexp"
	"strings"
	"testing"
)

// linkedReferenceDocs are the documents docs/references/README.md cites by
// link and digest because their terms do not allow passing a copy on: those
// of the TCG and the CCID specification of the USB Implementers Forum. The
// entry of each names its title, version and date and gives the digest of
// the publisher's file.
var linkedReferenceDocs = []struct {
	title   string
	version string
	date    string
	digest  string
}{
	{"TPM 2.0 Keys for Device Identity and Attestation", "Version 1.00 Revision 12", "8 October 2021", "133abc87c88001a119d4763f498ea1c78699b35de457b0004bbe37fa1ea4249d"},
	{"TPM 2.0 Keys for Device Identity and Attestation", "Version 1.1", "23 April 2025", tcgDevID110Digest},
	{"EK Credential Profile For TPM Family 2.0; Level 0", "Version 2.7", "16 March 2026", tcgEKProfileDigest},
	{"Virtualized Trusted Platform Architecture Specification", "Version 1.0 Revision 0.26", "27 September 2011", "31700165a2949f76637e1a3edfe3e70420e1767a1401e9dd39b6701248dab105"},
	{"Platform Certificate Profile", "Version 2.1", "12 January 2026", "077676d51348c973bf94ac0c8842c975be36f096b4b4854e8cf3efa4b81adaa7"},
	{"TCG TPM v2.0 Provisioning Guidance", "Version 1.0 Revision 1.0", "15 March 2017", tcgProvisioningGuidanceDigest},
	{"Universal Serial Bus Device Class: Smart Card CCID", "revision 1.1", "22 April 2005", "bdea660bd0fa36c0ea407eab3436796af09387c257d15b24204d0497a9bf9013"},
}

// The digests the tests below find an entry by.
const (
	tcgDevID110Digest             = "220a732230c7ce5edd08d7f72d997af0aebc791036c8d237d66bfc32aa519950"
	tcgEKProfileDigest            = "b021106be50d5f391064ef702ca5f98249b614a90f2672931f45b79b2f441c2f"
	tcgProvisioningGuidanceDigest = "62b773af0c30fe76aef23f07d4ba8e14b573d39b8177713afc1f88742f3b8453"
)

// sha256Digest is a digest in an index entry.
var sha256Digest = regexp.MustCompile("`([0-9a-f]{64})`")

// readmeEntry returns the README list entry that gives digest, its lines
// joined by single spaces: the innermost list item around the digest, with the
// items nested in it. It is empty where no item gives the digest.
func readmeEntry(readme, digest string) string {
	lines := strings.Split(readme, "\n")
	at := -1
	for i, l := range lines {
		if strings.Contains(l, "`"+digest+"`") {
			at = i
			break
		}
	}
	start, indent := -1, 0
	for i := at; i >= 0; i-- {
		trimmed := strings.TrimLeft(lines[i], " ")
		if strings.HasPrefix(trimmed, "- ") {
			start, indent = i, len(lines[i])-len(trimmed)
			break
		}
	}
	if start < 0 {
		return ""
	}
	end := start + 1
	for ; end < len(lines); end++ {
		trimmed := strings.TrimLeft(lines[end], " ")
		if trimmed != "" && len(lines[end])-len(trimmed) <= indent {
			break
		}
	}
	return strings.Join(strings.Fields(strings.Join(lines[start:end], " ")), " ")
}

// TestTCGReferencesCitedWithoutACopy asserts the README cites each document
// whose terms do not allow passing a copy on by title, version, date, link and
// digest, and that docs/references keeps no copy of a document whose digest
// the README gives. TestReferenceIndex_SumsMatchEveryCopy holds SHA256SUMS to
// the files there are.
func TestTCGReferencesCitedWithoutACopy(t *testing.T) {
	readme := docsPathsRead(t, "docs/references/README.md")
	for _, doc := range linkedReferenceDocs {
		entry := readmeEntry(readme, doc.digest)
		if entry == "" {
			t.Errorf("docs/references/README.md has no entry with the digest of %s, %s", doc.title, doc.version)
			continue
		}
		for _, want := range []string{doc.title, doc.version, doc.date, "https://"} {
			if !strings.Contains(entry, want) {
				t.Errorf("README entry for %s, %s lacks %q", doc.title, doc.version, want)
			}
		}
	}
	sums, err := parseSums(docsPathsRead(t, referencesDir+"/"+referencesSums))
	if err != nil {
		t.Fatal(err)
	}
	linked := map[string]bool{}
	for _, m := range sha256Digest.FindAllStringSubmatch(readme, -1) {
		linked[m[1]] = true
	}
	for name, digest := range sums {
		if linked[digest] {
			t.Errorf("docs/references/%s is a copy of a document the README gives by link and digest", name)
		}
	}
}

// TestTCGDevIDv110r9IsPublished asserts the README calls the v1.10 r9 DevID
// specification PUBLISHED, as its footer does, not a review draft.
func TestTCGDevIDv110r9IsPublished(t *testing.T) {
	raw := docsPathsRead(t, "docs/references/README.md")
	entry := readmeEntry(raw, tcgDevID110Digest)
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
	entry := readmeEntry(raw, tcgEKProfileDigest)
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
	entry := readmeEntry(raw, tcgProvisioningGuidanceDigest)
	for _, want := range []string{"Published", "EK Creator", "`pkg/tpm2/types.go`", "`pkg/tpm2/provision.go`", "`pkg/tpm2/storagekey.go`", "§7.4.1", "§7.5.1", "§7.6", "§7.8", "Table 2"} {
		if !strings.Contains(entry, want) {
			t.Errorf("Provisioning Guidance entry lacks %q", want)
		}
	}
}
