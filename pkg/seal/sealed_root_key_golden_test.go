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

package seal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// The hardware and cloud seal strategies persist a SealedRootKey (version
// sealedRootKeyVersion) whose HardwarePayload is the backend sealer's
// types.SealedData as JSON. The stored-format goldens of that blob are
// written by the production sealer of each backend -- pkg/backend/tpm2 on the
// fixed-seed TPM simulator, pkg/backend/pkcs11 on a SoftHSM token holding a
// fixed AES key, pkg/backend/awskms over a stubbed KMS client -- and read
// back through the strategy's UnsealRootKey and that same sealer (SPEC row
// public-surface-stability). They are regenerated with -update
// (updateSealedBlobGolden), each under its backend's build tag.

var sealedRootKeyGoldenTime = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

var sealedRootKeyGoldenRootKey = bytes.Repeat([]byte{0x3c}, 32)

// rootKeyStrategy is the part of a seal strategy these goldens drive.
type rootKeyStrategy interface {
	SealRootKey(ctx context.Context, rootKey []byte, creds Credentials) (*SealedRootKey, error)
	UnsealRootKey(ctx context.Context, sealed *SealedRootKey, creds Credentials) ([]byte, error)
}

// writeSealedRootKeyGolden seals the golden root key through strategy and
// writes the result to path.
func writeSealedRootKeyGolden(t *testing.T, path string, strategy rootKeyStrategy) {
	t.Helper()
	sealed, err := strategy.SealRootKey(context.Background(), sealedRootKeyGoldenRootKey, Credentials{})
	if err != nil {
		t.Fatalf("SealRootKey: %v", err)
	}
	sealed.CreatedAt = sealedRootKeyGoldenTime
	b, err := json.Marshal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// readSealedRootKeyGolden decodes the committed blob at path, checks its
// envelope, and requires its hardware payload to carry exactly the JSON
// fields named in fields and the metadata keys named in metadata.
func readSealedRootKeyGolden(t *testing.T, path string, id StrategyID, fields, metadata []string) *SealedRootKey {
	t.Helper()
	golden, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", path, err)
	}
	sealed, faults, err := sealedRootKeyFieldFaults(golden, id, fields, metadata)
	if err != nil {
		t.Fatalf("golden %s: %v", path, err)
	}
	for _, f := range faults {
		t.Errorf("golden %s: %s", path, f)
	}
	return sealed
}

// sealedRootKeyFieldFaults decodes a stored sealed root key and reports each
// way it differs from the envelope version, the strategy id, and exactly the
// hardware payload fields and metadata keys given.
// sealedRootKeyEnvelopeFields are the JSON fields a seal strategy writes in
// the stored sealed root key: a field lost from the envelope (the creation
// timestamp among them) changes the stored format.
var sealedRootKeyEnvelopeFields = []string{"strategy", "version", "hardware_payload", "created_at"}

func sealedRootKeyFieldFaults(raw []byte, id StrategyID, fields, metadata []string) (*SealedRootKey, []string, error) {
	var sealed SealedRootKey
	if err := json.Unmarshal(raw, &sealed); err != nil {
		return nil, nil, fmt.Errorf("decode sealed root key: %w", err)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, nil, fmt.Errorf("decode sealed root key envelope: %w", err)
	}
	var faults []string
	if got, want := sortedKeys(envelope), sortedCopy(sealedRootKeyEnvelopeFields); !equalStrings(got, want) {
		faults = append(faults, fmt.Sprintf("envelope fields = %v, want %v", got, want))
	}
	if sealed.CreatedAt.IsZero() {
		faults = append(faults, "created_at is missing or zero")
	}
	if sealed.Version != sealedRootKeyVersion {
		faults = append(faults, fmt.Sprintf("version = %d, want %d", sealed.Version, sealedRootKeyVersion))
	}
	if sealed.Strategy != id {
		faults = append(faults, fmt.Sprintf("strategy = %q, want %q", sealed.Strategy, id))
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(sealed.HardwarePayload, &payload); err != nil {
		return nil, nil, fmt.Errorf("decode hardware payload: %w", err)
	}
	if got, want := sortedKeys(payload), sortedCopy(fields); !equalStrings(got, want) {
		faults = append(faults, fmt.Sprintf("hardware payload fields = %v, want %v", got, want))
	}
	var meta map[string]json.RawMessage
	if rawMeta, ok := payload["metadata"]; ok {
		if err := json.Unmarshal(rawMeta, &meta); err != nil {
			return nil, nil, fmt.Errorf("decode payload metadata: %w", err)
		}
	}
	if got, want := sortedKeys(meta), sortedCopy(metadata); !equalStrings(got, want) {
		faults = append(faults, fmt.Sprintf("payload metadata keys = %v, want %v", got, want))
	}
	return &sealed, faults, nil
}

// sealerFieldFaults seals the golden root key through strategy now and
// reports each way the stored form of that fresh blob differs from the
// golden's fields, so a sealer that stops writing them is caught without
// regenerating the golden.
func sealerFieldFaults(ctx context.Context, strategy rootKeyStrategy, id StrategyID, fields, metadata []string) ([]string, error) {
	sealed, err := strategy.SealRootKey(ctx, sealedRootKeyGoldenRootKey, Credentials{})
	if err != nil {
		return nil, fmt.Errorf("SealRootKey: %w", err)
	}
	raw, err := json.Marshal(sealed)
	if err != nil {
		return nil, err
	}
	_, faults, err := sealedRootKeyFieldFaults(raw, id, fields, metadata)
	return faults, err
}

// requireSealerWritesFields fails for each way a blob strategy seals now
// differs from the golden's payload fields and metadata keys.
func requireSealerWritesFields(t *testing.T, strategy rootKeyStrategy, id StrategyID, fields, metadata []string) {
	t.Helper()
	faults, err := sealerFieldFaults(t.Context(), strategy, id, fields, metadata)
	if err != nil {
		t.Fatalf("fresh %s blob: %v", id, err)
	}
	for _, f := range faults {
		t.Errorf("fresh %s blob: %s", id, f)
	}
}

// renamePayloadField returns a copy of sealed whose hardware payload carries
// field under the name to instead.
func renamePayloadField(t *testing.T, sealed *SealedRootKey, field, to string) *SealedRootKey {
	t.Helper()
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(sealed.HardwarePayload, &payload); err != nil {
		t.Fatal(err)
	}
	v, ok := payload[field]
	if !ok {
		t.Fatalf("hardware payload has no %q field", field)
	}
	delete(payload, field)
	payload[to] = v
	out := *sealed
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	out.HardwarePayload = b
	return &out
}

// requireGoldenRootKey unseals sealed through strategy and requires the
// golden root key back.
func requireGoldenRootKey(t *testing.T, strategy rootKeyStrategy, sealed *SealedRootKey) {
	t.Helper()
	rootKey, err := strategy.UnsealRootKey(context.Background(), sealed, Credentials{})
	if err != nil {
		t.Fatalf("UnsealRootKey of the golden blob: %v", err)
	}
	if !bytes.Equal(rootKey, sealedRootKeyGoldenRootKey) {
		t.Fatalf("root key = %x, want %x", rootKey, sealedRootKeyGoldenRootKey)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// fixedPayloadStrategy is a rootKeyStrategy whose sealer writes payload as
// the hardware payload, so the fresh-blob field check can be shown a sealer
// that no longer writes the golden's fields.
type fixedPayloadStrategy struct {
	id      StrategyID
	payload string
}

func (f fixedPayloadStrategy) SealRootKey(context.Context, []byte, Credentials) (*SealedRootKey, error) {
	return &SealedRootKey{Strategy: f.id, Version: sealedRootKeyVersion, HardwarePayload: []byte(f.payload), CreatedAt: time.Now().UTC()}, nil
}

func (fixedPayloadStrategy) UnsealRootKey(context.Context, *SealedRootKey, Credentials) ([]byte, error) {
	return nil, errors.New("fixedPayloadStrategy does not unseal")
}

// TestSealerFieldFaults_ChecksTheFreshBlob holds the field check to what the
// sealer writes now, not only to the committed golden: a sealer that adds a
// payload field, drops one, or writes another metadata key is reported.
func TestSealerFieldFaults_ChecksTheFreshBlob(t *testing.T) {
	fields := []string{"backend", "ciphertext", "key_id", "metadata"}
	metadata := []string{"awskms:algorithm"}
	cases := []struct {
		name    string
		payload string
		faults  bool
	}{
		{"same fields", `{"backend":"x","ciphertext":"AA==","key_id":"k","metadata":{"awskms:algorithm":"YQ=="}}`, false},
		{"added field", `{"backend":"x","ciphertext":"AA==","key_id":"k","nonce":"AA==","metadata":{"awskms:algorithm":"YQ=="}}`, true},
		{"dropped field", `{"backend":"x","ciphertext":"AA==","metadata":{"awskms:algorithm":"YQ=="}}`, true},
		{"other metadata key", `{"backend":"x","ciphertext":"AA==","key_id":"k","metadata":{"awskms:alg":"YQ=="}}`, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			strategy := fixedPayloadStrategy{id: StrategyAWSKMS, payload: c.payload}
			faults, err := sealerFieldFaults(context.Background(), strategy, StrategyAWSKMS, fields, metadata)
			if err != nil {
				t.Fatalf("sealerFieldFaults: %v", err)
			}
			if got := len(faults) > 0; got != c.faults {
				t.Fatalf("faults = %v, want faults: %v", faults, c.faults)
			}
		})
	}
}

// TestSealedRootKeyFieldFaults_LostCreationTimestamp holds each committed
// sealed root key golden to its envelope fields: the same blob with
// created_at removed, zeroed or renamed is reported, and the unaltered blob
// is not.
func TestSealedRootKeyFieldFaults_LostCreationTimestamp(t *testing.T) {
	goldens := []struct {
		file string
		id   StrategyID
	}{
		{"sealed-root-key-tpm2-v1.json", StrategyTPM2},
		{"sealed-root-key-pkcs11-v1.json", StrategyPKCS11},
		{"sealed-root-key-awskms-v1.json", StrategyAWSKMS},
	}
	for _, g := range goldens {
		t.Run(g.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", "stored-format", g.file))
			if err != nil {
				t.Fatal(err)
			}
			if _, faults := envelopeFaults(t, raw, g.id); len(faults) != 0 {
				t.Fatalf("unaltered golden: %v", faults)
			}
			alter := map[string]func(map[string]json.RawMessage){
				"removed": func(m map[string]json.RawMessage) { delete(m, "created_at") },
				"zeroed":  func(m map[string]json.RawMessage) { m["created_at"] = json.RawMessage(`"0001-01-01T00:00:00Z"`) },
				"renamed": func(m map[string]json.RawMessage) { m["sealed_at"] = m["created_at"]; delete(m, "created_at") },
			}
			for name, f := range alter {
				var m map[string]json.RawMessage
				if err := json.Unmarshal(raw, &m); err != nil {
					t.Fatal(err)
				}
				f(m)
				altered, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				if _, faults := envelopeFaults(t, altered, g.id); len(faults) == 0 {
					t.Errorf("created_at %s: no fault reported", name)
				}
			}
		})
	}
}

// envelopeFaults runs the field check on raw with the hardware payload's own
// fields and metadata keys as the expected ones, so only the envelope is
// under test.
func envelopeFaults(t *testing.T, raw []byte, id StrategyID) (*SealedRootKey, []string) {
	t.Helper()
	var sealed SealedRootKey
	if err := json.Unmarshal(raw, &sealed); err != nil {
		t.Fatal(err)
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(sealed.HardwarePayload, &payload); err != nil {
		t.Fatal(err)
	}
	var meta map[string]json.RawMessage
	if rawMeta, ok := payload["metadata"]; ok {
		if err := json.Unmarshal(rawMeta, &meta); err != nil {
			t.Fatal(err)
		}
	}
	out, faults, err := sealedRootKeyFieldFaults(raw, id, sortedKeys(payload), sortedKeys(meta))
	if err != nil {
		t.Fatal(err)
	}
	return out, faults
}
