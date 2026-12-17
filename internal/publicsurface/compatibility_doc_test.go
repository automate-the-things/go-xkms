// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package publicsurface

import (
	"bufio"
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The public-surface inventory, docs/release/compatibility.md (SPEC row
// public-surface-stability), states versions and guards that the code
// defines elsewhere. These tests hold the inventory to those sources, so an
// entry cannot drift from the code it describes.

const compatibilityDoc = "../../docs/release/compatibility.md"

func readCompatibilityDoc(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(compatibilityDoc)
	if err != nil {
		t.Fatalf("read %s: %v", compatibilityDoc, err)
	}
	return string(b)
}

// requireDocSays fails for each phrase the inventory does not contain.
func requireDocSays(t *testing.T, doc string, phrases ...string) {
	t.Helper()
	for _, p := range phrases {
		if !strings.Contains(doc, p) {
			t.Errorf("%s does not say %q", compatibilityDoc, p)
		}
	}
}

// restRoutePrefix is a route's version prefix: its first two path segments
// when the second is a version ("/api/v1"), its first three when the first
// is ("/v1/ca"), else the whole unversioned path ("/health/live").
func restRoutePrefix(path string) (prefix string, versioned bool) {
	seg := strings.Split(strings.TrimPrefix(path, "/"), "/")
	isVersion := func(s string) bool {
		return len(s) > 1 && s[0] == 'v' && strings.Trim(s[1:], "0123456789") == ""
	}
	switch {
	case len(seg) >= 2 && isVersion(seg[1]):
		return "/" + seg[0] + "/" + seg[1], true
	case len(seg) >= 2 && isVersion(seg[0]):
		return "/" + seg[0] + "/" + seg[1], true
	default:
		return path, false
	}
}

// TestCompatibilityDoc_RESTRoutePrefixes holds the REST entry to the route
// golden: every version prefix the routes use, and every unversioned route,
// is named in the inventory.
func TestCompatibilityDoc_RESTRoutePrefixes(t *testing.T) {
	doc := readCompatibilityDoc(t)
	golden, err := os.ReadFile("../../pkg/api/rest/testdata/rest-routes.golden")
	if err != nil {
		t.Fatal(err)
	}
	prefixes := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(golden))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") || !strings.HasPrefix(fields[1], "/") {
			continue
		}
		prefix, _ := restRoutePrefix(fields[1])
		prefixes[prefix] = true
	}
	if len(prefixes) == 0 {
		t.Fatal("the route golden holds no routes")
	}
	spans := restRowCodeSpans(t, doc)
	names := make([]string, 0, len(prefixes))
	for p := range prefixes {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		if !spanNamesPrefix(spans, p) {
			t.Errorf("the REST routes row of %s names no code span %q or %q", compatibilityDoc, p, p+"/...")
		}
	}
}

// codeSpan matches one inline code span of a Markdown line.
var codeSpan = regexp.MustCompile("`([^`]+)`")

// restRowCodeSpans returns the code spans of the inventory's REST routes row.
func restRowCodeSpans(t *testing.T, doc string) []string {
	t.Helper()
	for _, line := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(line, "| REST routes |") {
			continue
		}
		var spans []string
		for _, m := range codeSpan.FindAllStringSubmatch(line, -1) {
			spans = append(spans, m[1])
		}
		return spans
	}
	t.Fatalf("%s has no REST routes row", compatibilityDoc)
	return nil
}

// spanNamesPrefix reports whether a code span is the route prefix itself or
// a path under it: the prefix followed by a "/" segment boundary, so
// "/api/v10/..." does not name "/api/v1".
func spanNamesPrefix(spans []string, prefix string) bool {
	for _, s := range spans {
		if s == prefix || strings.HasPrefix(s, prefix+"/") {
			return true
		}
	}
	return false
}

// TestCompatibilityDoc_SpanNamesPrefixAtSegmentBoundary holds the REST check
// to whole path segments.
func TestCompatibilityDoc_SpanNamesPrefixAtSegmentBoundary(t *testing.T) {
	cases := []struct {
		spans  []string
		prefix string
		want   bool
	}{
		{[]string{"/api/v1/..."}, "/api/v1", true},
		{[]string{"/health/live"}, "/health/live", true},
		{[]string{"/api/v10/..."}, "/api/v1", false},
		{[]string{"/api/v1x"}, "/api/v1", false},
		{[]string{"x/api/v1/..."}, "/api/v1", false},
	}
	for _, c := range cases {
		if got := spanNamesPrefix(c.spans, c.prefix); got != c.want {
			t.Errorf("spanNamesPrefix(%q, %q) = %v, want %v", c.spans, c.prefix, got, c.want)
		}
	}
}

// TestCompatibilityDoc_GoAPIGuard holds the Go API entry to what
// scripts/release-alpha.sh enforces: a patch-only refusal of added exported
// names. While the script checks neither removals nor other bump levels, the
// inventory states the check and the breaking-change gap; when the script
// gains that guard this test fails, so the entry is rewritten with it.
func TestCompatibilityDoc_GoAPIGuard(t *testing.T) {
	doc := readCompatibilityDoc(t)
	b, err := os.ReadFile("../../scripts/release-alpha.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(b)
	for _, want := range []string{`[ "$LEVEL" = patch ]`, `scripts/exportsurface`, `grep '^+ '`} {
		if !strings.Contains(script, want) {
			t.Errorf("release-alpha.sh no longer has %q: rewrite the Go API guard section of %s", want, compatibilityDoc)
		}
	}
	if strings.Contains(script, `'^- '`) {
		t.Errorf("release-alpha.sh now checks removed exported names: rewrite the Go API guard section of %s", compatibilityDoc)
	}
	requireDocSays(t, doc,
		"patch-growth check",
		"a **removed** exported name (`-` lines) passes the gate",
		"`exportsurface` records names only",
		"struct fields and interface methods among them",
		"a changed type, function signature or field type passes",
		"**Gap:** there is no Go API breaking-change guard yet")
	if strings.Contains(doc, "signatures, so a changed function signature, struct field or method set\n  passes") {
		t.Error("the doc says a changed struct field or method set passes, though exportsurface records field and method names")
	}
}

// constInSource returns the literal value of the package-level constant name
// declared in the Go file at path.
func constInSource(t *testing.T, path, name string) string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if n.Name != name || i >= len(vs.Values) {
					continue
				}
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok {
					return strings.Trim(lit.Value, `"`)
				}
			}
		}
	}
	t.Fatalf("%s declares no literal constant %s", path, name)
	return ""
}

// TestCompatibilityDoc_VersionedEnvelopes holds the stored-format entries of
// the versioned envelopes to the constants that version them: the enclave
// provider's XKEP envelope and the seal strategies' SealedRootKey.
func TestCompatibilityDoc_VersionedEnvelopes(t *testing.T) {
	doc := readCompatibilityDoc(t)
	magic := constInSource(t, "../../pkg/enclaveprovider/envelope.go", "envelopeMagic")
	xkep := constInSource(t, "../../pkg/enclaveprovider/envelope.go", "envelopeVersion")
	root := constInSource(t, "../../pkg/seal/strategy.go", "sealedRootKeyVersion")
	requireDocSays(t, doc,
		"Enclave provider envelope `"+magic+"`",
		"| version `"+xkep+"` (`envelopeVersion`) |",
		"`enclaveprovider.KeyProtector.Protect` and `ProvisionRoot`",
		"`pkg/enclaveprovider/testdata/envelope-golden/protected-key.hex` and `sealed-root.hex`",
		"Sealed root key: `seal.SealedRootKey`",
		"| version `"+root+"` (`sealedRootKeyVersion`)",
		"`pkg/seal/testdata/stored-format/sealed-root-key-{tpm2,pkcs11,awskms}-v1.json`")
}

// TestCompatibilityDoc_VMEvidenceVersions holds the evidence entries to the
// report and quote versions the vmevidence readers accept, so that the
// platform version is not claimed for formats that carry their own.
func TestCompatibilityDoc_VMEvidenceVersions(t *testing.T) {
	doc := readCompatibilityDoc(t)
	snp, err := os.ReadFile("../../pkg/attestation/vmevidence/snp.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(snp), "ver != 2 && ver != 3") {
		t.Fatal("snp.go no longer accepts exactly SNP report versions 2 and 3: update the evidence rows of docs/release/compatibility.md and this test")
	}
	tdx := constInSource(t, "../../pkg/attestation/vmevidence/tdx.go", "tdxVersion")
	requireDocSays(t, doc,
		"| AMD SEV-SNP attestation report | report versions `2` and `3`",
		"`TestVerifySNP_AcceptsTheReportVersionsItReads`",
		"| Intel TDX quote | quote version `"+tdx+"` (`tdxVersion`",
		"`TestVerifyTDX_RefusesMalformedQuotes`",
		"| Arm CCA attestation token |",
		"| NVIDIA GPU attestation report |",
		"platform version (no format version of their own)")
}

// TestCompatibilityDoc_EvidenceReaderVersions holds the DICE, CCA and GPU
// evidence entries to the versions their readers enforce: the DICE claims
// set versions, the CCA token profiles and the SPDM version of the GPU
// report. None of them is versioned by the platform.
func TestCompatibilityDoc_EvidenceReaderVersions(t *testing.T) {
	doc := readCompatibilityDoc(t)
	v1 := constInSource(t, "../../pkg/attestation/dice/eat_profile.go", "ProfileVersion1")
	v2 := constInSource(t, "../../pkg/attestation/dice/eat_profile.go", "ProfileVersion2")
	platform := constInSource(t, "../../pkg/attestation/cca/cca.go", "ProfilePlatform")
	realm := constInSource(t, "../../pkg/attestation/cca/cca.go", "ProfileRealm")
	legacy := constInSource(t, "../../pkg/attestation/cca/cca.go", "profilePlatformLegacy")
	spdm := constInSource(t, "../../pkg/attestation/gpu/verify.go", "spdmVersion11")
	if spdm != "0x11" {
		t.Fatalf("the GPU reader enforces SPDM version %s, not 1.1: update the NVIDIA row of %s and this test", spdm, compatibilityDoc)
	}
	requireDocSays(t, doc,
		"| DICE alias claims set | claims set versions `"+v1+"` and `"+v2+"`",
		"| Arm CCA attestation token | platform profile `"+platform+"` with realm profile `"+realm+"`",
		"`"+legacy+"`",
		"`AllowLegacyProfile`",
		"| NVIDIA GPU attestation report | SPDM version `1.1`",
		"`TestVerifyRefusesMalformedReport`")
	for _, stale := range []string{
		"| Arm CCA attestation token | platform version",
		"| NVIDIA GPU attestation report | platform version",
		"(TPM quote and event log, DICE,",
	} {
		if strings.Contains(doc, stale) {
			t.Errorf("%s still says %q: the reader enforces a version of its own", compatibilityDoc, stale)
		}
	}
}

// TestCompatibilityDoc_CommittedEvidence holds the inventory's list of
// committed evidence payloads to the files the tests read.
func TestCompatibilityDoc_CommittedEvidence(t *testing.T) {
	doc := readCompatibilityDoc(t)
	for _, f := range []string{
		"pkg/attestation/cca/testdata/tf-rmm-cca-token.cbor",
		"pkg/attestation/gpu/testdata/nvidia-h100-report.hex",
		"test/integration/tpm2/testdata/real_eventlog.bin",
		"test/integration/virtual-tpm-appraisal/testdata/recorded.json",
	} {
		if _, err := os.Stat("../../" + f); err != nil {
			t.Fatalf("committed evidence is missing: %v", err)
		}
		requireDocSays(t, doc, "`"+f+"`")
	}
	requireDocSays(t, doc, "`TestIntegration_RealEventLog`")
	if strings.Contains(doc, "are the only committed\n  evidence payloads") {
		t.Error("the doc calls the CCA token and GPU report the only committed evidence payloads")
	}
}

// TestCompatibilityDoc_ProtobufGuardScope holds the attestation entries to
// what the protobuf check can see: the signed result tokens and the signed
// CoRIM travel as opaque string and bytes fields, so their payloads are
// guarded by the payload goldens, not by the protobuf check.
func TestCompatibilityDoc_ProtobufGuardScope(t *testing.T) {
	doc := readCompatibilityDoc(t)
	proto, err := os.ReadFile("../../pkg/api/grpc/proto/xkmsv1/xkms.proto")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"repeated string results = ", "bytes signed_corim = "} {
		if !strings.Contains(string(proto), field) {
			t.Fatalf("xkms.proto no longer declares %q: update the protobuf check scope in docs/release/compatibility.md and this test", field)
		}
	}
	for _, golden := range []string{
		"../../pkg/attestation/results/testdata/wire-format/attestation-result-v1.json",
		"../../pkg/attestation/refvalue/testdata/wire-format/reference-values-v1.cbor",
	} {
		if _, err := os.Stat(golden); err != nil {
			t.Fatalf("payload golden named by the doc is missing: %v", err)
		}
	}
	requireDocSays(t, doc,
		"protobuf check for the carrying field only (see below)",
		"never the signed payload inside them",
		"`TestResultGolden_VerifiesTheGoldenTokens`",
		"`TestRefValueGolden_VerifiesTheGoldenCoRIM`")
	if strings.Contains(doc, "also covered by\nthe protobuf breaking-change check") {
		t.Fatal("the doc credits the protobuf check with the signed payloads again")
	}
}

// TestCompatibilityDoc_AlgorithmIdentifiers holds the algorithm entry to the
// canonical table it cites and to the tests that guard the names and the
// registry code points.
func TestCompatibilityDoc_AlgorithmIdentifiers(t *testing.T) {
	doc := readCompatibilityDoc(t)
	contract, err := os.ReadFile("../../docs/crypto-agility/engineering.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contract), "\n## 1. Identifiers\n") {
		t.Fatal("docs/crypto-agility/engineering.md has no \"## 1. Identifiers\" section: fix the link in docs/release/compatibility.md")
	}
	requireDocSays(t, doc,
		"(../crypto-agility/engineering.md#1-identifiers)",
		"`TestNames_MatchTheCanonicalTable`",
		"`TestNames_ExactMatch`",
		"`TestRegistryMap_RoundTrip`",
		"`TestRegistryMap_UnknownRefused`")
	for _, test := range []struct{ file, name string }{
		{"../../pkg/cryptoagility/names_doc_test.go", "TestNames_MatchTheCanonicalTable"},
		{"../../pkg/cryptoagility/names_test.go", "TestNames_ExactMatch"},
		{"../../pkg/cryptoagility/registry_test.go", "TestRegistryMap_RoundTrip"},
		{"../../pkg/cryptoagility/registry_test.go", "TestRegistryMap_UnknownRefused"},
	} {
		b, err := os.ReadFile(test.file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "func "+test.name+"(") {
			t.Errorf("%s has no %s, which the algorithm entry cites", test.file, test.name)
		}
	}
}

// TestCompatibilityDoc_ACMEAdminAPIVersion holds the ACME admin entry to the
// API version admin-api.yaml declares.
func TestCompatibilityDoc_ACMEAdminAPIVersion(t *testing.T) {
	doc := readCompatibilityDoc(t)
	b, err := os.ReadFile("../../pkg/acme/api/swagger/openapi/admin-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		OpenAPI string `yaml:"openapi"`
		Info    struct {
			Version string `yaml:"version"`
		} `yaml:"info"`
	}
	if err := yaml.Unmarshal(b, &spec); err != nil {
		t.Fatalf("decode admin-api.yaml: %v", err)
	}
	if spec.Info.Version == "" {
		t.Fatal("admin-api.yaml declares no info.version")
	}
	requireDocSays(t, doc,
		"API version `"+spec.Info.Version+"` (`info.version` of `admin-api.yaml`)",
		"OpenAPI "+spec.OpenAPI)
}
