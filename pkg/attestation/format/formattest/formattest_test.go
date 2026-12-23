// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package formattest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The toy format: evidence is device || HMAC(root, device || nonce), and its
// anchors are the root key. The flags break one check each.
type toy struct {
	ignoreNonce   bool
	ignoreAnchors bool
	sameDevice    bool
	swapDevices   bool
	// emptyOther accepts another device's evidence with no result.
	emptyOther bool
	// nonceDevice names the device by the nonce, a new name per challenge.
	nonceDevice bool
	// refuseOther refuses the other device, though the same anchors anchor it.
	refuseOther bool
	// seen refuses evidence, and used refuses a nonce, already accepted once.
	seen, used map[string]bool
}

func (v toy) Verify(_ context.Context, ev format.Evidence) (*format.Result, error) {
	root, _ := ev.Anchors.([]byte)
	if len(ev.Payload) < 1+sha256.Size {
		return nil, errors.New("short evidence")
	}
	device, tag := ev.Payload[:1], ev.Payload[1:]
	if v.ignoreAnchors {
		root = []byte("root-a")
	}
	nonce := ev.Nonce
	if v.ignoreNonce {
		nonce = nil
	}
	want := toyTag(root, device, nonce)
	if v.ignoreNonce {
		// Accept any tag made under the root, for any nonce.
		want = tag
	}
	if !hmac.Equal(tag, want) {
		return nil, errors.New("evidence does not verify")
	}
	name := string(device)
	if v.seen != nil {
		if v.seen[string(ev.Payload)] {
			return nil, errors.New("evidence already presented")
		}
		v.seen[string(ev.Payload)] = true
	}
	if v.used != nil {
		if v.used[string(ev.Nonce)] {
			return nil, errors.New("nonce already used")
		}
		v.used[string(ev.Nonce)] = true
	}
	if v.refuseOther && name == "B" {
		return nil, errors.New("unknown device")
	}
	if v.emptyOther && name == "B" {
		return nil, nil
	}
	if v.nonceDevice {
		name += string(ev.Nonce)
	}
	if v.sameDevice {
		name = "device"
	}
	if v.swapDevices {
		name = map[string]string{"A": "B", "B": "A"}[name]
	}
	return &format.Result{Format: "toy", Device: name}, nil
}

func toyTag(root, device, nonce []byte) []byte {
	mac := hmac.New(sha256.New, root)
	mac.Write(device)
	mac.Write(nonce)
	return mac.Sum(nil)
}

func toyFixture() Fixture {
	mint := func(device byte) func([]byte) ([]byte, error) {
		return func(nonce []byte) ([]byte, error) {
			return append([]byte{device}, toyTag([]byte("root-a"), []byte{device}, nonce)...), nil
		}
	}
	return Fixture{
		Evidence:        mint('A'),
		OtherDevice:     mint('B'),
		Device:          "A",
		OtherDeviceName: "B",
		Anchors:         []byte("root-a"),
		Untrusted:       []byte("root-b"),
	}
}

func toyEntry(v toy) format.Entry {
	return format.Entry{Name: "toy", Class: "test", Verifier: v}
}

func TestCheck_ASoundFormatPasses(t *testing.T) {
	assert.Empty(t, Check(toyEntry(toy{}), toyFixture()))
	Run(t, toyEntry(toy{}), toyFixture())
}

func TestCheck_FindsEachBrokenCheck(t *testing.T) {
	cases := map[string]struct {
		v    toy
		want string
	}{
		"wrong nonce":    {toy{ignoreNonce: true}, "wrong nonce"},
		"replay":         {toy{ignoreNonce: true}, "replay"},
		"untrusted root": {toy{ignoreAnchors: true}, "untrusted root"},
		"another device": {toy{sameDevice: true}, "another device"},
		"empty result":   {toy{emptyOther: true}, "another device"},
		"fresh identity": {toy{nonceDevice: true}, "same device"},
		// A replay cache or a one-time nonce must not hide a missing check.
		"untrusted root behind a replay cache": {toy{ignoreAnchors: true, seen: map[string]bool{}}, "untrusted root"},
		"another device behind a used nonce":   {toy{sameDevice: true, used: map[string]bool{}}, "another device"},
		"another device refused":               {toy{refuseOther: true}, "another device"},
		// Each device's identity comes from the fixture, so a verifier that
		// consistently names A's evidence B and B's A is caught (#3425).
		"swapped devices": {toy{swapDevices: true}, "wrong device"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			problems := Check(toyEntry(tc.v), toyFixture())
			require.NotEmpty(t, problems)
			var text bytes.Buffer
			for _, p := range problems {
				text.WriteString(p.Error() + "\n")
			}
			assert.Contains(t, text.String(), tc.want)
		})
	}
}

// A sound format that refuses evidence and nonces it has seen before passes:
// each check presents evidence and a nonce of its own.
func TestCheck_ASoundFormatWithAReplayCachePasses(t *testing.T) {
	assert.Empty(t, Check(toyEntry(toy{seen: map[string]bool{}, used: map[string]bool{}}), toyFixture()))
}

func TestCheck_RefusesAnIncompleteEntryOrFixture(t *testing.T) {
	assert.NotEmpty(t, Check(format.Entry{Name: "toy", Class: "test"}, toyFixture()), "no verifier")
	assert.NotEmpty(t, Check(format.Entry{Name: "toy", Verifier: toy{}}, toyFixture()), "no class")
	assert.NotEmpty(t, Check(toyEntry(toy{}), Fixture{}), "no fixture")
	unnamed := toyFixture()
	unnamed.OtherDeviceName = ""
	assert.NotEmpty(t, Check(toyEntry(toy{}), unnamed), "no independent identity for the other device")
}

// A registry whose format never ran the conformance test is reported by the
// format's name.
func TestRegistry_EveryFormatRunsConformance(t *testing.T) {
	Run(t, toyEntry(toy{}), toyFixture())
	reg, err := format.NewRegistry(toyEntry(toy{}), format.Entry{Name: "never-run", Class: "test", Verifier: toy{}})
	require.NoError(t, err)
	assert.Equal(t, []format.Name{"never-run"}, Missing(reg))

	rec := &recorder{}
	RequireEvery(rec, reg)
	assert.True(t, rec.failed)
	assert.Contains(t, rec.msg, `"never-run"`)
}

// A format with no verifier is appraised elsewhere and has nothing for the
// conformance test to run, so it is not reported as missing it.
func TestRegistry_AFormatWithNoVerifierIsNotMissing(t *testing.T) {
	reg, err := format.NewRegistry(format.Entry{Name: "appraised-elsewhere", Class: "test"})
	require.NoError(t, err)
	assert.Empty(t, Missing(reg))
}

// recorder is a testing.TB that records a failure instead of failing.
type recorder struct {
	testing.TB
	failed bool
	msg    string
}

func (r *recorder) Helper() {}

func (r *recorder) Errorf(format string, args ...any) {
	r.failed = true
	r.msg += fmt.Sprintf(format, args...)
}
