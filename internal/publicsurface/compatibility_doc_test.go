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
	"slices"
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
	paths := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(golden))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") || !strings.HasPrefix(fields[1], "/") {
			continue
		}
		paths[fields[1]] = true
	}
	if len(paths) == 0 {
		t.Fatal("the route golden holds no routes")
	}
	spans := restRowCodeSpans(t, doc)
	names := make([]string, 0, len(paths))
	for p := range paths {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		if !restRouteListed(spans, p) {
			prefix, _ := restRoutePrefix(p)
			t.Errorf("the REST routes row of %s does not list %s (code span %q)", compatibilityDoc, p, prefix)
		}
	}
}

// restRouteListed reports whether the REST row's code spans list the route
// at path: a versioned route by its version prefix or a path under it, an
// unversioned route by its own path.
func restRouteListed(spans []string, path string) bool {
	prefix, versioned := restRoutePrefix(path)
	if !versioned {
		return slices.Contains(spans, path)
	}
	return spanNamesPrefix(spans, prefix)
}

// TestCompatibilityDoc_UnversionedRouteNeedsItsOwnSpan holds the REST check
// to naming each unversioned route itself: a child path such as
// "/health/live" does not list "/health".
func TestCompatibilityDoc_UnversionedRouteNeedsItsOwnSpan(t *testing.T) {
	cases := []struct {
		spans []string
		path  string
		want  bool
	}{
		{[]string{"/api/v1/..."}, "/api/v1/keys/{id}", true},
		{[]string{"/v1/ca/bootstrap"}, "/v1/ca/bootstrap", true},
		{[]string{"/health"}, "/health", true},
		{[]string{"/health/live"}, "/health", false},
		{[]string{"/health/live/x"}, "/health/live", false},
		{[]string{"/api/v10/..."}, "/api/v1/keys", false},
	}
	for _, c := range cases {
		if got := restRouteListed(c.spans, c.path); got != c.want {
			t.Errorf("restRouteListed(%q, %q) = %v, want %v", c.spans, c.path, got, c.want)
		}
	}
}

// TestCompatibilityDoc_RESTRoutesOutsideTheGolden holds the REST entry to the
// unversioned routes the server mounts outside Routes(), which the route
// golden does not hold: the embedded web UI under its path prefix and the
// optional GET / redirect to it.
func TestCompatibilityDoc_RESTRoutesOutsideTheGolden(t *testing.T) {
	doc := readCompatibilityDoc(t)
	server, err := os.ReadFile("../../pkg/api/rest/server.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"webui.MountChi(", `r.Get("/", `, "RedirectRoot"} {
		if !strings.Contains(string(server), want) {
			t.Errorf("server.go no longer has %q: update the REST routes row of %s and this test", want, compatibilityDoc)
		}
	}
	ui := constInSource(t, "../../pkg/webui/spa.go", "DefaultPathPrefix")
	row := strings.Join(restRowCodeSpans(t, doc), "\n")
	for _, span := range []string{ui, "GET /", "UIOptions.PathPrefix", "UIOptions.RedirectRoot"} {
		if !strings.Contains("\n"+row+"\n", "\n"+span+"\n") {
			t.Errorf("the REST routes row of %s has no code span %q", compatibilityDoc, span)
		}
	}
	if strings.Contains(doc, "unversioned only the health probes") {
		t.Errorf("%s calls the health probes the only unversioned routes", compatibilityDoc)
	}
	webui, err := os.ReadFile("../../pkg/api/rest/testdata/webui-routes.golden")
	if err != nil {
		t.Fatal(err)
	}
	for _, fam := range webUIFamiliesMissing(restRowCodeSpans(t, doc), webui, ui) {
		t.Errorf("the REST routes row of %s has no code span %q for a route of the web UI route golden", compatibilityDoc, fam)
	}
}

// webUIRouteFamily maps a "METHOD PATH" line of the web UI route golden to
// the REST row's code span for it: the UI path prefix (ui, with or without
// its trailing slash) or, for any other route, "METHOD PATH" itself (the
// root redirect is "GET /").
func webUIRouteFamily(method, p, ui string) string {
	if p == strings.TrimSuffix(ui, "/") || strings.HasPrefix(p, ui) {
		return ui
	}
	return method + " " + p
}

// webUIFamiliesMissing returns, sorted, the families of the web UI route
// golden's routes that spans (the REST row's code spans) lack.
func webUIFamiliesMissing(spans []string, golden []byte, ui string) []string {
	have := map[string]bool{}
	for _, s := range spans {
		have[s] = true
	}
	seen := map[string]bool{}
	var missing []string
	sc := bufio.NewScanner(bytes.NewReader(golden))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") || !strings.HasPrefix(fields[1], "/") {
			continue
		}
		fam := webUIRouteFamily(fields[0], fields[1], ui)
		if seen[fam] {
			continue
		}
		seen[fam] = true
		if !have[fam] {
			missing = append(missing, fam)
		}
	}
	sort.Strings(missing)
	return missing
}

// TestCompatibilityDoc_WebUIRouteFamilyGuard proves the web UI family check
// refuses a REST row that lost the UI prefix or the root redirect, and a
// golden route outside both.
func TestCompatibilityDoc_WebUIRouteFamilyGuard(t *testing.T) {
	doc := readCompatibilityDoc(t)
	ui := constInSource(t, "../../pkg/webui/spa.go", "DefaultPathPrefix")
	golden, err := os.ReadFile("../../pkg/api/rest/testdata/webui-routes.golden")
	if err != nil {
		t.Fatal(err)
	}
	spans := restRowCodeSpans(t, doc)
	if got := webUIFamiliesMissing(spans, golden, ui); len(got) != 0 {
		t.Fatalf("the REST row lacks %q", got)
	}
	for _, fam := range []string{ui, "GET /"} {
		cut := slices.DeleteFunc(slices.Clone(spans), func(s string) bool { return s == fam })
		if got := webUIFamiliesMissing(cut, golden, ui); !slices.Equal(got, []string{fam}) {
			t.Errorf("a row without %q reports missing %q, want [%s]", fam, got, fam)
		}
	}
	extra := append(slices.Clone(golden), []byte("GET /setup\n")...)
	if got := webUIFamiliesMissing(spans, extra, ui); !slices.Equal(got, []string{"GET /setup"}) {
		t.Errorf("a golden with GET /setup reports missing %q, want [GET /setup]", got)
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
// scripts/release-alpha.sh enforces: a patch-only refusal of added, removed and
// changed exported names. The inventory states the check, what it does not see
// and the gap a minor release leaves; when the script's gate changes this test
// fails, so the entry is rewritten with it.
func TestCompatibilityDoc_GoAPIGuard(t *testing.T) {
	doc := readCompatibilityDoc(t)
	b, err := os.ReadFile("../../scripts/release-alpha.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(b)
	for _, want := range []string{`[ "$LEVEL" = patch ]`, `scripts/exportsurface`, `grep '^+ '`, `grep '^- '`, `grep '^~ '`} {
		if !strings.Contains(script, want) {
			t.Errorf("release-alpha.sh no longer has %q: rewrite the Go API guard section of %s", want, compatibilityDoc)
		}
	}
	if want := `[ -n "$ADDED$REMOVED$CHANGED" ]`; !strings.Contains(script, want) {
		t.Errorf("release-alpha.sh no longer refuses on %q: rewrite the Go API guard section of %s", want, compatibilityDoc)
	}
	requireDocSays(t, doc,
		"**patch check**",
		"- **added** (`+` lines)",
		"- **removed** (`-` lines)",
		"- **changed** (`~` lines, with the old and the new form)",
		"`exportsurface` records each exported name with its declaration, struct fields\nand interface methods among them",
		"A changed function signature, field type,\ninterface method, type parameter, variable type or constant value is a change",
		"a minor or major bump, or a release with no baseline tag, skips the\n  comparison entirely",
		"`exportsurface` reads source and resolves no types",
		"**Gap:** no Go API guard covers a minor release yet")
	for _, stale := range []string{
		"signatures, so a changed function signature, struct field or method set\n  passes",
		"passes the gate",
		"records names only",
	} {
		if strings.Contains(doc, stale) {
			t.Errorf("%s says %q, though the gate refuses a removed or changed name", compatibilityDoc, stale)
		}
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
		"pkg/attestation/android/testdata/android_emulator_chain.txt",
		"pkg/attestation/android/testdata/android_sm_s918u_chain.txt",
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

// TestCompatibilityDoc_AttestationResultVersion holds the attestation-result
// entry to the format version the appraisal writes into every result, so
// the platform version is not claimed for a result versioned on its own.
func TestCompatibilityDoc_AttestationResultVersion(t *testing.T) {
	doc := readCompatibilityDoc(t)
	v := constInSource(t, "../../pkg/attestation/appraisal/verifier.go", "ResultFormatVersion")
	media := constInSource(t, "../../pkg/attestation/results/issuer.go", "MediaType")
	requireDocSays(t, doc,
		"| Attestation result | result format version `"+v+"` (`ResultFormatVersion`",
		"`format_version`",
		"`"+media+"`",
		"`pkg/attestation/appraisal/testdata/stored-format/appraisal-result-v1.json`",
		"`appraisal-result-record-v1.json`",
		"(payload and signed `ar+jwt` token per layer, no stored appraisal)")
	if strings.Contains(doc, "| Attestation result | platform version") {
		t.Errorf("%s gives the attestation result the platform version, though it carries format_version", compatibilityDoc)
	}
}

// TestCompatibilityDoc_AndroidKeyAttestation holds the evidence entries to
// the Android key attestation reader and its captured certificate chains.
func TestCompatibilityDoc_AndroidKeyAttestation(t *testing.T) {
	doc := readCompatibilityDoc(t)
	requireDocSays(t, doc,
		"| Android key attestation (certificate chain with the KeyDescription extension) |",
		"`AttestationVersion`",
		"`pkg/attestation/android/extension.go` (`ParseKeyAttestation`, `VerifyKeyAttestation`)",
		"`TestParseKeyAttestation_RealEmulatorChain`",
		"`TestVerifyAndroidDeviceKey_RealHandsetSatisfiesTheHardwarePolicy`")
}

// TestCompatibilityDoc_EnclaveKeyBlobs holds the stored-format inventory to
// the versioned key blobs the enclave providers write: the TPM provider's
// blob and the confidential-VM provider's blob.
func TestCompatibilityDoc_EnclaveKeyBlobs(t *testing.T) {
	doc := readCompatibilityDoc(t)
	tpm := constInSource(t, "../../pkg/enclaveprovider/tpm/blob.go", "tpmBlobVersion")
	cvm := constInSource(t, "../../pkg/enclaveprovider/confidentialvm/keyprotector.go", "blobVersion")
	requireDocSays(t, doc,
		"| TPM enclave key blob:",
		"| version `"+tpm+"` (`tpmBlobVersion`) |",
		"`pkg/enclaveprovider/tpm/blob.go` (`encodeBlob`, reader `parseBlob`)",
		"| Confidential-VM enclave key blob:",
		"| version `"+cvm+"` (`blobVersion`) |",
		"`pkg/enclaveprovider/confidentialvm/keyprotector.go` (`sealBlob`, reader `blobRequest`)")
}

// TestCompatibilityDoc_KubernetesKMSPlugin holds the Kubernetes KMS plugin's
// entries to the upstream API version it reports, its key_id separator and
// the format number and additional-data label of its ciphertext.
func TestCompatibilityDoc_KubernetesKMSPlugin(t *testing.T) {
	doc := readCompatibilityDoc(t)
	const plugin = "../../pkg/kubernetes/kmsplugin/"
	api := constInSource(t, plugin+"service.go", "APIVersion")
	sep := constInSource(t, plugin+"keyid.go", "keyIDSeparator")
	format := constInSource(t, plugin+"sealed.go", "formatV1")
	label := constInSource(t, plugin+"sealed.go", "additionalDataLabel")
	limit := constInSource(t, plugin+"sealed.go", "MaxCiphertextSize")
	requireDocSays(t, doc,
		"| Kubernetes KMS plugin `xkms-kubernetes-kms`:",
		"(`k8s.io/kms/apis/"+api+"`)",
		"| upstream KMS API `"+api+"` (`APIVersion`",
		"| KMS plugin `key_id`: `<key>"+sep+"<version>`",
		"| KMS plugin ciphertext:",
		"under "+limit+" bytes",
		"| format `"+format+"` (`formatV1`)",
		"additional data `"+label+"`")
	for _, f := range []string{
		"cmd/xkms-kubernetes-kms",
		"pkg/kubernetes/kmsplugin/sealed_golden_test.go",
		"pkg/kubernetes/kmsplugin/testdata/stored-format/kms-ciphertext-v" + format + ".hex",
	} {
		if _, err := os.Stat("../../" + f); err != nil {
			t.Errorf("the KMS plugin entry names a missing path: %v", err)
		}
		requireDocSays(t, doc, "`"+f+"`")
	}
	if strings.Contains(doc, "no plugin is on `main` yet") {
		t.Errorf("%s says no Kubernetes plugin is on main, though the KMS plugin is", compatibilityDoc)
	}
}

// TestCompatibilityDoc_XkmsdMountedRoutes holds the inventory to the routes
// xkmsd mounts outside the REST API's Routes(): the ACME directory, the
// unversioned ACME admin plane and admin web UI, and the cluster CA secret
// delivery path. A mount that moves, or a row that drops one, fails.
func TestCompatibilityDoc_XkmsdMountedRoutes(t *testing.T) {
	doc := readCompatibilityDoc(t)
	acme, err := os.ReadFile("../../cmd/xkmsd/acme.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`directoryPath = "/acme"`, "clustercasdk.SecretDeliveryPath"} {
		if !strings.Contains(string(acme), want) {
			t.Errorf("cmd/xkmsd/acme.go no longer has %q: update the xkmsd routes row of %s and this test", want, compatibilityDoc)
		}
	}
	ui := constInSource(t, "../../cmd/xkmsd/admin.go", "adminUIPrefix")
	delivery := constInSource(t, "../../pkg/trust/clusterca/secret_delivery.go", "SecretDeliveryPath")
	requireDocSays(t, doc,
		"| Routes `xkmsd` mounts beside the REST API (`cmd/xkmsd`):",
		"default `/acme`",
		"the ACME admin plane `/admin/...`",
		"the admin web UI under `"+ui+"`",
		"`"+delivery+"`",
		"`cmd/xkmsd/testdata/xkmsd-routes.golden`",
		"`TestCompatibilityDoc_XkmsdMountedRoutes`")
	golden, err := os.ReadFile(xkmsdRoutesGolden)
	if err != nil {
		t.Fatalf("the xkmsd route golden the routes row names is missing: %v", err)
	}
	paths := xkmsdGoldenPaths(golden)
	if len(paths) == 0 {
		t.Fatal("the xkmsd route golden holds no routes")
	}
	row := xkmsdRoutesRow(t, doc)
	for _, fam := range xkmsdFamiliesMissing(row, paths, ui) {
		t.Errorf("the xkmsd routes row of %s does not list the route family %s the xkmsd route golden mounts", compatibilityDoc, fam)
	}
}

const xkmsdRoutesGolden = "../../cmd/xkmsd/testdata/xkmsd-routes.golden"

// xkmsdGoldenPaths returns the route paths of the xkmsd route golden
// ("<mount> METHOD PATH [auth]" lines; comments skipped).
func xkmsdGoldenPaths(golden []byte) []string {
	var paths []string
	sc := bufio.NewScanner(bytes.NewReader(golden))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || strings.HasPrefix(fields[0], "#") || !strings.HasPrefix(fields[2], "/") {
			continue
		}
		paths = append(paths, fields[2])
	}
	return paths
}

// xkmsdRoutesRow returns the line of the compatibility inventory that is the
// xkmsd routes row.
func xkmsdRoutesRow(t *testing.T, doc string) string {
	t.Helper()
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, "| Routes `xkmsd` mounts beside the REST API") {
			return line
		}
	}
	t.Fatalf("%s has no xkmsd routes row", compatibilityDoc)
	return ""
}

// xkmsdRouteFamily maps a path of the xkmsd route golden to the code span the
// inventory row lists it under: the ACME directory path (/acme), the admin
// web UI prefix (ui), a path-versioned resource family
// (/api/v1/<resource>/{id}/...), an unversioned family (/<segment>/...), or
// the path itself.
func xkmsdRouteFamily(p, ui string) string {
	switch {
	case p == ui || strings.HasPrefix(p, ui+"/"):
		return ui
	case strings.HasPrefix(p, "/acme/"):
		return "/acme"
	}
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(segs) >= 4 && segs[0] == "api" && strings.HasPrefix(segs[1], "v") && strings.HasPrefix(segs[3], "{") {
		return "/" + strings.Join(segs[:4], "/") + "/..."
	}
	if segs[0] != "api" && len(segs) >= 2 {
		return "/" + segs[0] + "/..."
	}
	return p
}

// xkmsdFamiliesMissing returns, sorted, the route families of paths the
// inventory row does not list as a code span.
func xkmsdFamiliesMissing(row string, paths []string, ui string) []string {
	seen := map[string]bool{}
	var missing []string
	for _, p := range paths {
		fam := xkmsdRouteFamily(p, ui)
		if seen[fam] {
			continue
		}
		seen[fam] = true
		if !strings.Contains(row, "`"+fam+"`") {
			missing = append(missing, fam)
		}
	}
	sort.Strings(missing)
	return missing
}

// TestCompatibilityDoc_XkmsdRouteFamilyGuard proves the family check refuses
// an inventory row that lost a family the golden mounts, the admin module's
// tenant routes among them, and maps each kind of path to its family.
func TestCompatibilityDoc_XkmsdRouteFamilyGuard(t *testing.T) {
	doc := readCompatibilityDoc(t)
	ui := constInSource(t, "../../cmd/xkmsd/admin.go", "adminUIPrefix")
	golden, err := os.ReadFile(xkmsdRoutesGolden)
	if err != nil {
		t.Fatal(err)
	}
	paths := xkmsdGoldenPaths(golden)
	row := xkmsdRoutesRow(t, doc)
	for _, fam := range []string{"/api/v1/tenants/{id}/...", "/admin/...", "/api/v1/cluster/secret", ui, "/acme"} {
		cut := strings.ReplaceAll(row, "`"+fam+"`", "")
		if got := xkmsdFamiliesMissing(cut, paths, ui); !slices.Equal(got, []string{fam}) {
			t.Errorf("a row without `%s` reports missing %q, want [%s]", fam, got, fam)
		}
	}
	for p, want := range map[string]string{
		"/acme/new-order":                     "/acme",
		ui:                                    ui,
		ui + "/*":                             ui,
		"/admin/status":                       "/admin/...",
		"/api/v1/tenants/{id}":                "/api/v1/tenants/{id}/...",
		"/api/v1/tenants/{id}/users/{userID}": "/api/v1/tenants/{id}/...",
		"/api/v1/cluster/secret":              "/api/v1/cluster/secret",
	} {
		if got := xkmsdRouteFamily(p, ui); got != want {
			t.Errorf("xkmsdRouteFamily(%q) = %q, want %q", p, got, want)
		}
	}
}

// TestCompatibilityDoc_TPMEventLogFormat holds the event log entry to the
// header the reader requires: the TCG crypto-agile Spec ID event. The log is
// not listed as having no format of its own.
func TestCompatibilityDoc_TPMEventLogFormat(t *testing.T) {
	doc := readCompatibilityDoc(t)
	src, err := os.ReadFile("../../pkg/attestation/evidence/eventlog.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `specIDSignature = []byte("Spec ID Event03\x00")`) {
		t.Errorf("the event log reader no longer requires the Spec ID Event03 header: update the TPM event log row of %s and this test", compatibilityDoc)
	}
	requireDocSays(t, doc,
		"| TPM event log | the TCG PC Client Platform Firmware Profile crypto-agile format",
		"`Spec ID Event03`",
		"`pkg/attestation/evidence/eventlog.go` (`ParseEventLog`, `SpecID`, `specIDSignature`)")
	if strings.Contains(doc, "(TPM quote and event log,") {
		t.Errorf("%s still lists the TPM event log among the evidence with no format version", compatibilityDoc)
	}
}
