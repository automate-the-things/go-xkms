package appraisal

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// Ported from go-quicbaas pkg/orchestration/measurement_log_test.go; the
// container-runtime tests stay with the runtime in go-quicbaas.

// measuredEntry is a launch entry under a measured policy on PCR 16 in
// sha256, granted by allowUnsigned when it is not empty.
func measuredEntry(label, allowUnsigned string) MeasurementLogEntry {
	e := workloadLaunch("01", label)
	policy := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: 16, MeasurementBank: "sha256", AllowUnsigned: allowUnsigned}
	e.AllowUnsigned = allowUnsigned
	e.PolicyDigest = policy.Digest()
	e.Measurement = LaunchMeasurementRecord(e.ImageDigest, e.ConfigDigest, e.PolicyDigest, label)
	return e
}

// expectedExtend is a sha256 PCR extend of measurement onto register.
func expectedExtend(register, measurement []byte) []byte {
	h := sha256.Sum256(measurement)
	next := sha256.Sum256(append(append([]byte(nil), register...), h[:]...))
	return next[:]
}

// A launch entry replays only when its fields are the one encoding of its
// measured bytes: digests that are not canonical, or a label with a
// control character, are refused even when the measurement matches them.
func TestCheckLaunchEntry_RefusesAmbiguousFields(t *testing.T) {
	base := measuredEntry("web", "")
	if err := checkLaunchEntry(&base); err != nil {
		t.Fatalf("canonical entry: %v", err)
	}
	other := "sha256:" + strings.Repeat("0d", sha256.Size)
	cases := map[string]func(e *MeasurementLogEntry){
		"image holds the config": func(e *MeasurementLogEntry) {
			e.ImageDigest = e.ImageDigest + "\x00" + other
		},
		"config holds the image": func(e *MeasurementLogEntry) { e.ConfigDigest = other + "\x00" + e.ConfigDigest },
		"uppercase hex":          func(e *MeasurementLogEntry) { e.ImageDigest = strings.ToUpper(e.ImageDigest) },
		"short digest":           func(e *MeasurementLogEntry) { e.ConfigDigest = "sha256:abcd" },
		"unknown algorithm":      func(e *MeasurementLogEntry) { e.ImageDigest = "md5:" + strings.Repeat("0", 32) },
		"no algorithm":           func(e *MeasurementLogEntry) { e.ImageDigest = strings.Repeat("0", 64) },
		"NUL in label":           func(e *MeasurementLogEntry) { e.TrustLabel = "web\x00prod" },
	}
	for name, mutate := range cases {
		e := base
		mutate(&e)
		e.Measurement = LaunchMeasurementRecord(e.ImageDigest, e.ConfigDigest, e.PolicyDigest, e.TrustLabel)
		if err := checkLaunchEntry(&e); err == nil {
			t.Fatalf("%s: an ambiguous launch entry was accepted", name)
		}
	}
	// The two spellings the refusal exists for encode the same bytes.
	a := LaunchMeasurementRecord(base.ImageDigest+"\x00"+other, base.ConfigDigest, base.PolicyDigest, "web")
	b := LaunchMeasurementRecord(base.ImageDigest, other+"\x00"+base.ConfigDigest, base.PolicyDigest, "web")
	if !bytes.Equal(a, b) {
		t.Fatal("the delimiter-shifted fields no longer collide; the test no longer covers the finding")
	}
	for _, alg := range []string{"sha384:" + strings.Repeat("ab", 48), "sha512:" + strings.Repeat("ab", 64)} {
		if !canonicalDigest(alg) {
			t.Fatalf("%s is canonical", alg)
		}
	}
}

func TestLaunchMeasurementRecord_Bytes(t *testing.T) {
	got := LaunchMeasurementRecord("sha256:aa", "sha256:bb", "sha256:cc", "prod")
	want := []byte("quicbaas-container-launch/v2\x00sha256:aa\x00sha256:bb\x00sha256:cc\x00prod")
	if !bytes.Equal(got, want) {
		t.Fatalf("record = %q, want %q", got, want)
	}
}

func TestLaunchPolicyDigest(t *testing.T) {
	base := LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: 16, MeasurementBank: "sha256"}
	// The digest go-quicbaas computes: the domain, a NUL, then the JSON
	// encoding with the trust level as an integer.
	sum := sha256.Sum256([]byte("quicbaas-launch-policy/v1\x00" + `{"trust_level":4,"measurement_pcr":16,"measurement_bank":"sha256"}`))
	if got, want := base.Digest(), "sha256:"+hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("Digest() = %q, want %q", got, want)
	}
	granted := base
	granted.AllowUnsigned = "dev-grant"
	sum = sha256.Sum256([]byte("quicbaas-launch-policy/v1\x00" + `{"trust_level":4,"measurement_pcr":16,"measurement_bank":"sha256","allow_unsigned":"dev-grant"}`))
	if got, want := granted.Digest(), "sha256:"+hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("Digest() with a grant = %q, want %q", got, want)
	}
	if first, second := base.Digest(), base.Digest(); first != second {
		t.Fatal("policy digest is not deterministic")
	}

	for name, variant := range map[string]LaunchPolicy{
		"DifferentLevel": {TrustLevel: TrustLevelAttested, MeasurementPCR: 16, MeasurementBank: "sha256"},
		"DifferentPCR":   {TrustLevel: TrustLevelMeasured, MeasurementPCR: 12, MeasurementBank: "sha256"},
		"DifferentBank":  {TrustLevel: TrustLevelMeasured, MeasurementPCR: 16, MeasurementBank: "sha384"},
	} {
		t.Run(name, func(t *testing.T) {
			if variant.Digest() == base.Digest() {
				t.Fatalf("%s must change the policy digest", name)
			}
			if bytes.Equal(LaunchMeasurementRecord("i", "c", variant.Digest(), "l"), LaunchMeasurementRecord("i", "c", base.Digest(), "l")) {
				t.Fatalf("%s must change the launch measurement", name)
			}
		})
	}

	t.Run("MeasurementCarriesPolicyDigest", func(t *testing.T) {
		if !bytes.Contains(LaunchMeasurementRecord("i", "c", base.Digest(), "l"), []byte(base.Digest())) {
			t.Fatal("the launch measurement must bind the policy digest")
		}
	})
}

func TestTrustLevel(t *testing.T) {
	for _, tc := range []struct {
		level                     TrustLevel
		name                      string
		valid, pin, tpm, measured bool
	}{
		{TrustLevelDefault, "default", true, false, false, false},
		{TrustLevelNone, "none", true, false, false, false},
		{TrustLevelPinned, "pinned", true, true, false, false},
		{TrustLevelAttested, "attested", true, true, true, false},
		{TrustLevelMeasured, "measured", true, true, true, true},
		{TrustLevel(9), "unknown", false, true, true, true},
	} {
		if tc.level.String() != tc.name || tc.level.IsValid() != tc.valid || tc.level.RequiresDigestPin() != tc.pin ||
			tc.level.RequiresHostTPM() != tc.tpm || tc.level.RequiresMeasuredLaunch() != tc.measured {
			t.Errorf("level %d: got %s valid=%v pin=%v tpm=%v measured=%v", tc.level, tc.level, tc.level.IsValid(),
				tc.level.RequiresDigestPin(), tc.level.RequiresHostTPM(), tc.level.RequiresMeasuredLaunch())
		}
	}
}

func TestMeasurementLog_Record(t *testing.T) {
	zero := func() ([]byte, error) { return make([]byte, sha256.Size), nil }
	extended := func() error { return nil }

	t.Run("FirstUseAnchorsTheRegister", func(t *testing.T) {
		log := NewMeasurementLog()
		entry, err := log.Record(measuredEntry("a", ""), zero, extended)
		if err != nil {
			t.Fatalf("Record: %v", err)
		}
		entries := log.Entries()
		if len(entries) != 2 || entries[0].Kind != MeasurementLogAnchor || entries[1].Kind != MeasurementLogLaunch || entry.Sequence != 1 {
			t.Fatalf("entries = %+v, want an anchor then the launch", entries)
		}
		if _, err := log.Record(measuredEntry("b", ""), func() ([]byte, error) { t.Fatal("register read twice"); return nil, nil }, extended); err != nil {
			t.Fatalf("Record: %v", err)
		}
		got, err := ReplayMeasurementLog(log.Entries(), 16, "sha256")
		if err != nil {
			t.Fatalf("ReplayMeasurementLog: %v", err)
		}
		want := expectedExtend(expectedExtend(make([]byte, sha256.Size), measuredEntry("a", "").Measurement), measuredEntry("b", "").Measurement)
		if !bytes.Equal(got, want) {
			t.Fatalf("replay = %x, want %x", got, want)
		}
	})

	t.Run("RegisterNotAtResetIsRefused", func(t *testing.T) {
		log := NewMeasurementLog()
		_, err := log.Record(measuredEntry("a", ""), func() ([]byte, error) { return bytes.Repeat([]byte{1}, sha256.Size), nil },
			func() error { t.Fatal("extended a register not at reset"); return nil })
		if !errors.Is(err, ErrMeasurementRegisterNotReset) || len(log.Entries()) != 0 {
			t.Fatalf("Record = %v with %d entries, want ErrMeasurementRegisterNotReset and none", err, len(log.Entries()))
		}
	})

	// The writer refuses what its own replay would refuse, before the
	// irreversible extend: the register is never read nor extended.
	t.Run("EntryTheReplayRefusesIsNeverExtended", func(t *testing.T) {
		// remeasure gives an entry the measurement of its changed fields,
		// so only the changed field is what Record refuses.
		remeasure := func(e *MeasurementLogEntry) {
			e.Measurement = LaunchMeasurementRecord(e.ImageDigest, e.ConfigDigest, e.PolicyDigest, e.TrustLabel)
		}
		alter := map[string]func(*MeasurementLogEntry){
			"NoImageDigest":     func(e *MeasurementLogEntry) { e.ImageDigest = ""; remeasure(e) },
			"NoConfigDigest":    func(e *MeasurementLogEntry) { e.ConfigDigest = ""; remeasure(e) },
			"OtherPolicyDigest": func(e *MeasurementLogEntry) { e.PolicyDigest = e.ConfigDigest; remeasure(e) },
			"NulInTrustLabel":   func(e *MeasurementLogEntry) { e.TrustLabel = "a\x00b"; remeasure(e) },
			"TabInTrustLabel":   func(e *MeasurementLogEntry) { e.TrustLabel = "web\tapp"; remeasure(e) },
			"NonCanonicalDigest": func(e *MeasurementLogEntry) {
				e.ImageDigest = strings.ToUpper(e.ImageDigest)
				remeasure(e)
			},
			"OtherMeasurement":  func(e *MeasurementLogEntry) { e.Measurement = []byte("other") },
			"GrantNotInPolicy":  func(e *MeasurementLogEntry) { e.AllowUnsigned = "grant" },
			"OtherRegister":     func(e *MeasurementLogEntry) { e.PCR = 17 },
			"BankWithoutReplay": func(e *MeasurementLogEntry) { e.Bank = "sha1" },
			"UnknownBank":       func(e *MeasurementLogEntry) { e.Bank = "md5" },
		}
		for name, change := range alter {
			t.Run(name, func(t *testing.T) {
				entry := measuredEntry("a", "")
				change(&entry)
				log := NewMeasurementLog()
				_, err := log.Record(entry,
					func() ([]byte, error) { t.Fatal("register read for a refused entry"); return nil, nil },
					func() error { t.Fatal("register extended with a refused entry"); return nil })
				if err == nil || len(log.Entries()) != 0 {
					t.Fatalf("Record = %v with %d entries, want a refusal and none", err, len(log.Entries()))
				}
			})
		}
	})

	t.Run("BaseOfAnotherBankIsNotExtended", func(t *testing.T) {
		log := NewMeasurementLog()
		var refused *MeasurementLogError
		_, err := log.Record(measuredEntry("a", ""), func() ([]byte, error) { return make([]byte, 48), nil },
			func() error { t.Fatal("extended on a base the replay refuses"); return nil })
		if !errors.As(err, &refused) || len(log.Entries()) != 0 {
			t.Fatalf("Record = %v with %d entries, want a *MeasurementLogError and none", err, len(log.Entries()))
		}
	})

	t.Run("FailedExtendLeavesNoEntry", func(t *testing.T) {
		log := NewMeasurementLog()
		failed := errors.New("extend failed")
		if _, err := log.Record(measuredEntry("a", ""), zero, func() error { return failed }); !errors.Is(err, failed) {
			t.Fatalf("Record = %v, want the extend error", err)
		}
		readFailed := errors.New("read failed")
		if _, err := log.Record(measuredEntry("a", ""), func() ([]byte, error) { return nil, readFailed }, extended); !errors.Is(err, readFailed) {
			t.Fatalf("Record = %v, want the read error", err)
		}
		if len(log.Entries()) != 0 {
			t.Fatalf("entries = %+v, want none", log.Entries())
		}
	})

	t.Run("SnapshotSeesTheEntries", func(t *testing.T) {
		log := NewMeasurementLog()
		if _, err := log.Record(measuredEntry("a", ""), zero, extended); err != nil {
			t.Fatal(err)
		}
		if err := log.Snapshot(func(entries []MeasurementLogEntry) error {
			if len(entries) != 2 {
				t.Fatalf("snapshot holds %d entries, want 2", len(entries))
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestVerifyMeasurementLog(t *testing.T) {
	log := NewMeasurementLog()
	for _, label := range []string{"a", "b", "c"} {
		if _, err := log.Record(measuredEntry(label, ""), func() ([]byte, error) { return make([]byte, sha256.Size), nil }, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	entries := log.Entries()
	if err := VerifyMeasurementLog(entries); err != nil {
		t.Fatalf("VerifyMeasurementLog: %v", err)
	}

	tamper := map[string]func([]MeasurementLogEntry) []MeasurementLogEntry{
		"AlteredMeasurement": func(e []MeasurementLogEntry) []MeasurementLogEntry { e[1].Measurement[0] ^= 0xFF; return e },
		"AlteredPolicy":      func(e []MeasurementLogEntry) []MeasurementLogEntry { e[1].PolicyDigest = "sha256:00"; return e },
		"DroppedEntry":       func(e []MeasurementLogEntry) []MeasurementLogEntry { return append(e[:1], e[2:]...) },
		"Reordered":          func(e []MeasurementLogEntry) []MeasurementLogEntry { e[0], e[1] = e[1], e[0]; return e },
	}
	for name, mutate := range tamper {
		t.Run(name, func(t *testing.T) {
			forged := mutate(log.Entries())
			var logErr *MeasurementLogError
			if err := VerifyMeasurementLog(forged); !errors.As(err, &logErr) {
				t.Fatalf("expected *MeasurementLogError, got %v", err)
			}
			if _, err := ReplayMeasurementLog(forged, 16, "sha256"); err == nil {
				t.Fatal("replay must refuse a forged log")
			}
		})
	}

	t.Run("EntriesAreCopies", func(t *testing.T) {
		copied := log.Entries()
		copied[1].Measurement[0] ^= 0xFF
		if err := VerifyMeasurementLog(log.Entries()); err != nil {
			t.Fatalf("mutating a returned entry changed the log: %v", err)
		}
	})

	t.Run("ReplaySkipsOtherRegistersAndRejectsUnknownBank", func(t *testing.T) {
		got, err := ReplayMeasurementLog(entries, 12, "sha256")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, make([]byte, sha256.Size)) {
			t.Fatal("a register no entry names replays to zero")
		}
		var bankErr *PCRBankUnavailableError
		if _, err := ReplayMeasurementLog(entries, 16, "sha1"); !errors.As(err, &bankErr) {
			t.Fatalf("ReplayMeasurementLog(sha1) = %v, want a *PCRBankUnavailableError", err)
		}
	})

	t.Run("AnchorAfterFirstUseIsRefused", func(t *testing.T) {
		// A second anchor would reset the replay and hide every launch
		// before it, so it is refused even when correctly chained.
		late := chainMeasurementLog(append(append([]MeasurementLogEntry(nil), entries...), MeasurementLogEntry{
			Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size), PCR: 16, Bank: "sha256",
		}))
		var logErr *MeasurementLogError
		if _, err := ReplayMeasurementLog(late, 16, "sha256"); !errors.As(err, &logErr) {
			t.Fatalf("expected *MeasurementLogError, got %v", err)
		}
	})

	t.Run("UnknownKindIsRefused", func(t *testing.T) {
		odd := chainMeasurementLog([]MeasurementLogEntry{{Kind: "reset", PCR: 16, Bank: "sha256"}})
		var logErr *MeasurementLogError
		if _, err := ReplayMeasurementLog(odd, 16, "sha256"); !errors.As(err, &logErr) || !strings.Contains(logErr.Error(), "unknown entry kind") {
			t.Fatalf("expected an unknown-kind *MeasurementLogError, got %v", err)
		}
	})
}

func TestReplayMeasurementLog_RefusesAlteredLaunchFields(t *testing.T) {
	entry := measuredEntry("granted", "dev-grant")
	if _, err := ReplayMeasurementLog(chainMeasurementLog([]MeasurementLogEntry{entry}), 16, "sha256"); err != nil {
		t.Fatalf("an unaltered launch entry must replay: %v", err)
	}

	otherDigest := "sha256:" + strings.Repeat("ab", sha256.Size)
	alter := map[string]func(e *MeasurementLogEntry){
		"ClearedAllowUnsigned": func(e *MeasurementLogEntry) { e.AllowUnsigned = "" },
		"ChangedImageDigest":   func(e *MeasurementLogEntry) { e.ImageDigest = otherDigest },
		"ChangedConfigDigest":  func(e *MeasurementLogEntry) { e.ConfigDigest = otherDigest },
		"ChangedTrustLabel":    func(e *MeasurementLogEntry) { e.TrustLabel = "other" },
		"ChangedPolicyDigest":  func(e *MeasurementLogEntry) { e.PolicyDigest = otherDigest },
		"MeasurementMismatch":  func(e *MeasurementLogEntry) { e.Measurement = []byte("m1") },
		"EmptyImageDigest":     func(e *MeasurementLogEntry) { e.ImageDigest = "" },
		"EmptyConfigDigest":    func(e *MeasurementLogEntry) { e.ConfigDigest = "" },
	}
	for name, mutate := range alter {
		t.Run(name, func(t *testing.T) {
			forged := entry
			forged.Measurement = bytes.Clone(entry.Measurement)
			mutate(&forged)
			var logErr *MeasurementLogError
			_, err := ReplayMeasurementLog(chainMeasurementLog([]MeasurementLogEntry{forged}), 16, "sha256")
			if !errors.As(err, &logErr) {
				t.Fatalf("expected *MeasurementLogError, got %v", err)
			}
			if logErr.Sequence != 0 {
				t.Fatalf("error names sequence %d, want 0", logErr.Sequence)
			}
		})
	}

	t.Run("AnchorCarryingImageDigestIsRefused", func(t *testing.T) {
		anchor := MeasurementLogEntry{
			Kind: MeasurementLogAnchor, Base: make([]byte, sha256.Size),
			ImageDigest: entry.ImageDigest, PCR: 16, Bank: "sha256",
		}
		var logErr *MeasurementLogError
		_, err := ReplayMeasurementLog(chainMeasurementLog([]MeasurementLogEntry{anchor, entry}), 16, "sha256")
		if !errors.As(err, &logErr) {
			t.Fatalf("expected *MeasurementLogError, got %v", err)
		}
	})
}

func TestReplayMeasurementLog_RefusesANonZeroAnchor(t *testing.T) {
	entryA := measuredEntry("a", "")
	entryB := measuredEntry("b", "")
	zero := make([]byte, sha256.Size)

	full := chainMeasurementLog([]MeasurementLogEntry{
		{Kind: MeasurementLogAnchor, Base: zero, PCR: 16, Bank: "sha256"},
		entryA, entryB,
	})
	if _, err := ReplayMeasurementLog(full, 16, "sha256"); err != nil {
		t.Fatalf("a zero-anchored log must replay: %v", err)
	}

	truncated := chainMeasurementLog([]MeasurementLogEntry{
		{Kind: MeasurementLogAnchor, Base: expectedExtend(zero, entryA.Measurement), PCR: 16, Bank: "sha256"},
		entryB,
	})
	var logErr *MeasurementLogError
	_, err := ReplayMeasurementLog(truncated, 16, "sha256")
	if !errors.As(err, &logErr) {
		t.Fatalf("expected *MeasurementLogError for a non-zero anchor, got %v", err)
	}
	if logErr.Sequence != 0 {
		t.Fatalf("error names sequence %d, want 0", logErr.Sequence)
	}
}

// TestReplayMeasurementLog_SHA384AndSHA512: a log on a SHA-384 or SHA-512
// register replays in that hash, and a start value of another size than the
// register's is refused.
func TestReplayMeasurementLog_SHA384AndSHA512(t *testing.T) {
	sum384 := func(b []byte) []byte { d := sha512.Sum384(b); return d[:] }
	sum512 := func(b []byte) []byte { d := sha512.Sum512(b); return d[:] }
	for _, tc := range []struct {
		bank string
		size int
		sum  func([]byte) []byte
	}{
		{"sha384", 48, sum384},
		{"sha512", 64, sum512},
	} {
		t.Run(tc.bank, func(t *testing.T) {
			launch := func(label string) MeasurementLogEntry {
				e := measuredEntry(label, "")
				e.Bank = tc.bank
				e.PolicyDigest = LaunchPolicy{TrustLevel: TrustLevelMeasured, MeasurementPCR: e.PCR, MeasurementBank: tc.bank}.Digest()
				e.Measurement = LaunchMeasurementRecord(e.ImageDigest, e.ConfigDigest, e.PolicyDigest, label)
				return e
			}
			first, second := launch("a"), launch("b")
			anchored := func(base []byte) []MeasurementLogEntry {
				return chainMeasurementLog([]MeasurementLogEntry{
					{Kind: MeasurementLogAnchor, Base: base, PCR: first.PCR, Bank: tc.bank}, first, second,
				})
			}

			// PCR = H(PCR || H(measurement)), from zero, for each launch.
			want := make([]byte, tc.size)
			for _, e := range []MeasurementLogEntry{first, second} {
				want = tc.sum(append(want, tc.sum(e.Measurement)...))
			}
			got, err := ReplayMeasurementLog(anchored(make([]byte, tc.size)), first.PCR, tc.bank)
			if err != nil {
				t.Fatalf("ReplayMeasurementLog: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("replay = %x, want %x", got, want)
			}

			value, err := ReplayMeasurementLog(anchored(make([]byte, 32)), first.PCR, tc.bank)
			var logErr *MeasurementLogError
			if !errors.As(err, &logErr) || value != nil {
				t.Fatalf("32-byte start value = %x, %v; want *MeasurementLogError", value, err)
			}
			if logErr.Sequence != 0 {
				t.Fatalf("error names sequence %d, want the anchor's 0", logErr.Sequence)
			}
		})
	}
}
