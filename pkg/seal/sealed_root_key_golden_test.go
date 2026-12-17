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
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The hardware and cloud seal strategies persist a SealedRootKey (version
// sealedRootKeyVersion) whose HardwarePayload is the backend's
// types.SealedData as JSON, carrying fields only that backend writes: the
// TPM2 sealer's tpm_public and tpm_private, a cloud sealer's wrapped_dek and
// key_id. These goldens are historical blobs in that form (SPEC row
// public-surface-stability): each is decoded by the strategy's own
// UnsealRootKey, and the sealer it reaches refuses the payload unless every
// backend field arrived. A renamed JSON field leaves the field empty and
// fails here. They are regenerated with -update (updateSealedBlobGolden).

var sealedRootKeyGoldenTime = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

var sealedRootKeyGoldenRootKey = bytes.Repeat([]byte{0x3c}, 32)

// sealedRootKeyGoldenCase is one strategy's historical sealed root key.
type sealedRootKeyGoldenCase struct {
	path     string
	strategy func(types.Sealer) goldenRootKeyStrategy
	id       StrategyID
	payload  types.SealedData
	// fields are the JSON names the payload must carry.
	fields []string
}

// goldenRootKeyStrategy is the part of a seal strategy these goldens drive.
type goldenRootKeyStrategy interface {
	SealRootKey(ctx context.Context, rootKey []byte, creds Credentials) (*SealedRootKey, error)
	UnsealRootKey(ctx context.Context, sealed *SealedRootKey, creds Credentials) ([]byte, error)
}

var goldenSealingKeyAttrs = &types.KeyAttributes{CN: "golden-root-seal", KeyType: types.KeyTypeSecret}

func sealedRootKeyGoldenCases() []sealedRootKeyGoldenCase {
	return []sealedRootKeyGoldenCase{
		{
			path:     "testdata/stored-format/sealed-root-key-tpm2-v1.json",
			strategy: func(s types.Sealer) goldenRootKeyStrategy { return NewTPM2Strategy(s, nil) },
			id:       StrategyTPM2,
			payload: types.SealedData{
				Backend:    types.BackendTypeTPM2,
				TPMPublic:  bytes.Repeat([]byte{0x01}, 48),
				TPMPrivate: bytes.Repeat([]byte{0x02}, 64),
				Metadata:   map[string][]byte{"tpm:pcr_selection": {0x00, 0x0b}},
			},
			fields: []string{"backend", "tpm_public", "tpm_private", "metadata"},
		},
		{
			path: "testdata/stored-format/sealed-root-key-pkcs11-v1.json",
			strategy: func(s types.Sealer) goldenRootKeyStrategy {
				return NewPKCS11Strategy(s, goldenSealingKeyAttrs, nil)
			},
			id: StrategyPKCS11,
			payload: types.SealedData{
				Backend:    types.BackendTypePKCS11,
				Ciphertext: bytes.Repeat([]byte{0x03}, 48),
				Nonce:      bytes.Repeat([]byte{0x04}, 12),
				Tag:        bytes.Repeat([]byte{0x05}, 16),
				KeyID:      "golden-root-seal",
				KeyVersion: 2,
			},
			fields: []string{"backend", "ciphertext", "nonce", "tag", "key_id", "key_version"},
		},
		{
			path: "testdata/stored-format/sealed-root-key-awskms-v1.json",
			strategy: func(s types.Sealer) goldenRootKeyStrategy {
				return NewCloudKMSStrategy(StrategyAWSKMS, s, goldenSealingKeyAttrs, nil)
			},
			id: StrategyAWSKMS,
			payload: types.SealedData{
				Backend:    types.BackendTypeAWSKMS,
				Ciphertext: bytes.Repeat([]byte{0x06}, 48),
				Nonce:      bytes.Repeat([]byte{0x07}, 12),
				WrappedDEK: bytes.Repeat([]byte{0x08}, 184),
				KeyID:      "arn:aws:kms:us-east-1:000000000000:key/golden",
			},
			fields: []string{"backend", "ciphertext", "nonce", "wrapped_dek", "key_id"},
		},
	}
}

// goldenPayloadSealer seals to a fixed payload and unseals only that exact
// payload, so a backend field lost in decoding refuses the unseal.
type goldenPayloadSealer struct {
	payload types.SealedData
}

var errGoldenPayloadMismatch = errors.New("golden sealer: the decoded payload lost backend fields")

func (g *goldenPayloadSealer) Seal(context.Context, []byte, *types.SealOptions) (*types.SealedData, error) {
	p := g.payload
	return &p, nil
}

func (g *goldenPayloadSealer) Unseal(_ context.Context, sealed *types.SealedData, _ *types.UnsealOptions) ([]byte, error) {
	if sealed == nil || !reflect.DeepEqual(*sealed, g.payload) {
		return nil, errGoldenPayloadMismatch
	}
	return bytes.Clone(sealedRootKeyGoldenRootKey), nil
}

func (g *goldenPayloadSealer) CanSeal() bool { return true }

// TestSealedRootKeyGolden_StrategiesDecodeTheGoldenBlobs decodes each
// committed sealed root key through its strategy's UnsealRootKey.
func TestSealedRootKeyGolden_StrategiesDecodeTheGoldenBlobs(t *testing.T) {
	for _, tc := range sealedRootKeyGoldenCases() {
		t.Run(string(tc.id), func(t *testing.T) {
			ctx := context.Background()
			sealer := &goldenPayloadSealer{payload: tc.payload}
			strategy := tc.strategy(sealer)

			if *updateSealedBlobGolden {
				sealed, err := strategy.SealRootKey(ctx, sealedRootKeyGoldenRootKey, Credentials{})
				if err != nil {
					t.Fatalf("SealRootKey: %v", err)
				}
				sealed.CreatedAt = sealedRootKeyGoldenTime
				b, err := json.Marshal(sealed)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(tc.path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tc.path, append(b, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			golden, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatalf("read golden %s (generate with -update): %v", tc.path, err)
			}
			var sealed SealedRootKey
			if err := json.Unmarshal(golden, &sealed); err != nil {
				t.Fatalf("decode sealed root key: %v", err)
			}
			if sealed.Version != sealedRootKeyVersion {
				t.Errorf("version = %d, want %d", sealed.Version, sealedRootKeyVersion)
			}
			if sealed.Strategy != tc.id {
				t.Errorf("strategy = %q, want %q", sealed.Strategy, tc.id)
			}

			var fields map[string]json.RawMessage
			if err := json.Unmarshal(sealed.HardwarePayload, &fields); err != nil {
				t.Fatalf("decode hardware payload: %v", err)
			}
			for _, name := range tc.fields {
				if _, ok := fields[name]; !ok {
					t.Errorf("hardware payload has no %q field", name)
				}
			}

			rootKey, err := strategy.UnsealRootKey(ctx, &sealed, Credentials{})
			if err != nil {
				t.Fatalf("UnsealRootKey of the golden blob: %v", err)
			}
			if !bytes.Equal(rootKey, sealedRootKeyGoldenRootKey) {
				t.Fatalf("root key = %x, want %x", rootKey, sealedRootKeyGoldenRootKey)
			}
		})
	}
}

// TestSealedRootKeyGolden_LostFieldRefuses shows the guard bites: a payload
// whose TPM fields are under other names decodes without them and the
// unseal is refused.
func TestSealedRootKeyGolden_LostFieldRefuses(t *testing.T) {
	tc := sealedRootKeyGoldenCases()[0]
	golden, err := os.ReadFile(tc.path)
	if err != nil {
		t.Fatal(err)
	}
	var sealed SealedRootKey
	if err := json.Unmarshal(golden, &sealed); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(sealed.HardwarePayload, &fields); err != nil {
		t.Fatal(err)
	}
	fields["tpm_public_area"] = fields["tpm_public"]
	delete(fields, "tpm_public")
	if sealed.HardwarePayload, err = json.Marshal(fields); err != nil {
		t.Fatal(err)
	}

	_, err = tc.strategy(&goldenPayloadSealer{payload: tc.payload}).UnsealRootKey(context.Background(), &sealed, Credentials{})
	if !errors.Is(err, errGoldenPayloadMismatch) {
		t.Fatalf("UnsealRootKey with tpm_public renamed: err = %v, want the payload mismatch", err)
	}
}
