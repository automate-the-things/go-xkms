package tlog

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestEntry_CeremonyGoldenEncoding pins the exact bytes of a Ceremony entry
// with every field and with only the required ones.
func TestEntry_CeremonyGoldenEncoding(t *testing.T) {
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		entry Ceremony
		want  string
	}{
		"issue": {
			Ceremony{
				Ceremony: "issue", KeyID: "k1", Suite: "FROST-Ed25519-SHA512", Epoch: 2, Threshold: 2,
				Holders: 3, Participants: 2, SHA256: testDigest, Serial: "1f", Time: at,
			},
			`{"kind":"ca-ceremony","ceremony":"issue","key_id":"k1","suite":"FROST-Ed25519-SHA512","epoch":2,` +
				`"threshold":2,"holders":3,"participants":2,"removed":0,"sha256":"` + testDigest + `","serial":"1f",` +
				`"time":"2026-12-25T10:00:00Z"}`,
		},
		"whole key reshare": {
			Ceremony{
				Ceremony: "reshare", KeyID: "k1", Algorithm: "RSA", Epoch: 1, Threshold: 2,
				Holders: 2, Participants: 2, Removed: 1, Time: at,
			},
			`{"kind":"ca-ceremony","ceremony":"reshare","key_id":"k1","algorithm":"RSA","epoch":1,` +
				`"threshold":2,"holders":2,"participants":2,"removed":1,"time":"2026-12-25T10:00:00Z"}`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := &recordingAppender{}
			require.NoError(t, AppendEntry(context.Background(), rec, tc.entry))
			require.Equal(t, []string{"ceremony"}, rec.logs)
			require.Equal(t, tc.want, string(rec.entries[0]))
			require.Equal(t, "ca-ceremony", tc.entry.Kind())
		})
	}
}

// TestEntry_CeremonyRefusesInvalidFields checks that a malformed entry is
// refused by field name and never appended.
func TestEntry_CeremonyRefusesInvalidFields(t *testing.T) {
	cases := map[string]struct {
		entry Ceremony
		field string
		cause error
	}{
		"no ceremony":        {Ceremony{KeyID: "k1"}, "ceremony", ErrEventInvalid},
		"malformed ceremony": {Ceremony{Ceremony: "Issue it", KeyID: "k1"}, "ceremony", ErrEventInvalid},
		"no key id":          {Ceremony{Ceremony: "keygen"}, "key_id", ErrKeyIDEmpty},
		"short digest":       {Ceremony{Ceremony: "sign", KeyID: "k1", SHA256: "ab"}, "sha256", ErrDigestInvalid},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := &recordingAppender{}
			err := AppendEntry(context.Background(), rec, tc.entry)
			var invalid *InvalidEntryError
			require.ErrorAs(t, err, &invalid)
			require.Equal(t, KindCeremony, invalid.Kind)
			require.Equal(t, tc.field, invalid.Field)
			require.ErrorIs(t, err, tc.cause)
			require.Empty(t, rec.logs)
		})
	}
}
