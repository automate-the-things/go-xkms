package tlog

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	testDigest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	testCaller = "spiffe://tenant-a/service/quicbaas"
)

// TestEntry_GoldenEncoding pins the exact bytes of one entry of every kind
// the transparency-log row names.
func TestEntry_GoldenEncoding(t *testing.T) {
	cases := []struct {
		entry Entry
		log   string
		want  string
	}{
		{CertIssued{SHA256: "ab01", Serial: "1f", Profile: "server", Tenant: "t1"}, LogIssuance,
			`{"kind":"cert-issued","sha256":"ab01","serial":"1f","profile":"server","tenant":"t1"}`},
		{ImageSigned{ImageDigest: "sha256:aa", EnvelopeSHA256: "bb", Signer: "cc"}, LogImageSigning,
			`{"kind":"image-signed","image_digest":"sha256:aa","envelope_sha256":"bb","signer":"cc"}`},
		{Revoked{Serial: "2a", Reason: "keyCompromise"}, LogRevocation,
			`{"kind":"revoked","serial":"2a","reason":"keyCompromise"}`},
		{External{Event: "admission", SHA256: testDigest, SPIFFEID: testCaller}, LogExternal,
			`{"kind":"external","event":"admission","sha256":"` + testDigest + `","spiffe_id":"` + testCaller + `"}`},
		{ManifestHead{SHA256: testDigest, SPIFFEID: testCaller}, LogManifest,
			`{"kind":"manifest-head","sha256":"` + testDigest + `","spiffe_id":"` + testCaller + `"}`},
		{ManifestHeadRevoked{SHA256: testDigest, Reason: "superseded", SPIFFEID: testCaller}, LogManifest,
			`{"kind":"manifest-head-revoked","sha256":"` + testDigest + `","reason":"superseded","spiffe_id":"` + testCaller + `"}`},
		{ManifestDeclaration{SHA256: testDigest, SPIFFEID: testCaller}, LogManifest,
			`{"kind":"manifest-declaration","sha256":"` + testDigest + `","spiffe_id":"` + testCaller + `"}`},
		{ManifestDeclarationRevoked{SHA256: testDigest, Reason: "withdrawn", SPIFFEID: testCaller}, LogManifest,
			`{"kind":"manifest-declaration-revoked","sha256":"` + testDigest + `","reason":"withdrawn","spiffe_id":"` + testCaller + `"}`},
		{RegistryRevision{SHA256: testDigest, SPIFFEID: testCaller}, LogValidationRegistry,
			`{"kind":"validation-registry-revision","sha256":"` + testDigest + `","spiffe_id":"` + testCaller + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.entry.Kind(), func(t *testing.T) {
			require.Equal(t, tc.log, tc.entry.Log())
			got, err := Encode(tc.entry)
			require.NoError(t, err)
			require.Equal(t, tc.want, string(got))

			rec := &recordingAppender{}
			require.NoError(t, AppendEntry(context.Background(), rec, tc.entry))
			require.Equal(t, []string{tc.log}, rec.logs)
			require.Equal(t, tc.want, string(rec.entries[0]))
		})
	}
}

// TestEntry_EveryKindTheRowNames checks that each kind docs/SPEC.md's
// transparency-log row names has its own entry type, and no two share one.
func TestEntry_EveryKindTheRowNames(t *testing.T) {
	rowKinds := []string{
		"cert-issued", "image-signed", "revoked", "external",
		"manifest-head", "manifest-head-revoked",
		"manifest-declaration", "manifest-declaration-revoked",
		"validation-registry-revision",
	}
	entries := []Entry{
		CertIssued{}, ImageSigned{}, Revoked{}, External{},
		ManifestHead{}, ManifestHeadRevoked{},
		ManifestDeclaration{}, ManifestDeclarationRevoked{},
		RegistryRevision{},
	}
	got := map[string]bool{}
	for _, e := range entries {
		require.False(t, got[e.Kind()], "kind %q has two entry types", e.Kind())
		require.NotEmpty(t, e.Log(), "kind %q has no log", e.Kind())
		got[e.Kind()] = true
	}
	for _, k := range rowKinds {
		require.True(t, got[k], "the row's kind %q has no entry type", k)
	}
	require.Len(t, got, len(rowKinds))
}

// TestEntry_CallerKindsRefuseInvalidFields drives each field check: the entry
// is refused with an *InvalidEntryError naming the field, and nothing reaches
// the appender.
func TestEntry_CallerKindsRefuseInvalidFields(t *testing.T) {
	cases := []struct {
		name  string
		entry Entry
		field string
		cause error
	}{
		{"external empty event", External{SHA256: testDigest, SPIFFEID: testCaller}, "event", ErrEventInvalid},
		{"external upper-case event", External{Event: "Admission", SHA256: testDigest, SPIFFEID: testCaller}, "event", ErrEventInvalid},
		{"external long event", External{Event: strings.Repeat("a", 65), SHA256: testDigest, SPIFFEID: testCaller}, "event", ErrEventInvalid},
		{"external empty digest", External{Event: "deployment", SPIFFEID: testCaller}, "sha256", ErrDigestInvalid},
		{"external empty SPIFFE ID", External{Event: "deployment", SHA256: testDigest}, "spiffe_id", ErrSPIFFEIDInvalid},
		{"manifest head short digest", ManifestHead{SHA256: testDigest[:62], SPIFFEID: testCaller}, "sha256", ErrDigestInvalid},
		{"manifest head upper-case digest", ManifestHead{SHA256: strings.ToUpper(testDigest), SPIFFEID: testCaller}, "sha256", ErrDigestInvalid},
		{"manifest head non-hex digest", ManifestHead{SHA256: "zz" + testDigest[2:], SPIFFEID: testCaller}, "sha256", ErrDigestInvalid},
		{"manifest head https caller", ManifestHead{SHA256: testDigest, SPIFFEID: "https://tenant-a/service/x"}, "spiffe_id", ErrSPIFFEIDInvalid},
		{"manifest head non-canonical caller", ManifestHead{SHA256: testDigest, SPIFFEID: "spiffe://tenant-a/service/x/"}, "spiffe_id", ErrSPIFFEIDInvalid},
		{"manifest head revoked no reason", ManifestHeadRevoked{SHA256: testDigest, SPIFFEID: testCaller}, "reason", ErrReasonEmpty},
		{"manifest head revoked blank reason", ManifestHeadRevoked{SHA256: testDigest, Reason: " ", SPIFFEID: testCaller}, "reason", ErrReasonEmpty},
		{"manifest declaration no caller", ManifestDeclaration{SHA256: testDigest}, "spiffe_id", ErrSPIFFEIDInvalid},
		{"manifest declaration revoked no reason", ManifestDeclarationRevoked{SHA256: testDigest, SPIFFEID: testCaller}, "reason", ErrReasonEmpty},
		{"manifest declaration revoked no digest", ManifestDeclarationRevoked{Reason: "withdrawn", SPIFFEID: testCaller}, "sha256", ErrDigestInvalid},
		{"registry revision no digest", RegistryRevision{SPIFFEID: testCaller}, "sha256", ErrDigestInvalid},
		{"registry revision query in caller", RegistryRevision{SHA256: testDigest, SPIFFEID: testCaller + "?x=1"}, "spiffe_id", ErrSPIFFEIDInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Encode(tc.entry)
			var ie *InvalidEntryError
			require.ErrorAs(t, err, &ie)
			require.Equal(t, tc.entry.Kind(), ie.Kind)
			require.Equal(t, tc.field, ie.Field)
			require.ErrorIs(t, err, tc.cause)

			_, err = json.Marshal(tc.entry)
			require.ErrorIs(t, err, tc.cause, "json.Marshal refuses the entry too")

			rec := &recordingAppender{}
			err = AppendEntry(context.Background(), rec, tc.entry)
			var ae *AppendError
			require.ErrorAs(t, err, &ae)
			require.Equal(t, tc.entry.Log(), ae.Log)
			require.ErrorIs(t, err, tc.cause)
			require.Empty(t, rec.logs, "a refused entry is never appended")
		})
	}
}
