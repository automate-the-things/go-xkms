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

// Package formattest is the conformance test every attestation evidence
// format runs. A format's verifier must accept its own device's evidence made
// for the server's nonce and refuse: evidence made for another nonce, evidence
// under a root the server does not trust, the same evidence replayed for a
// new challenge, and another device's evidence passing for the first device;
// another device anchored by the same anchors must be accepted as itself.
//
// A format's tests call Run with its registry entry and a Fixture; RequireEvery
// fails a test for a registered format that never ran it.
package formattest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// Fixture makes a format's evidence for the conformance test.
type Fixture struct {
	// Evidence returns evidence the fixture's device made for nonce.
	Evidence func(nonce []byte) ([]byte, error)

	// OtherDevice returns evidence another device, anchored by the same
	// Anchors, made for nonce.
	OtherDevice func(nonce []byte) ([]byte, error)

	// Device and OtherDeviceName are the identities Evidence's and
	// OtherDevice's devices have, as the fixture provisioned them and not as
	// the verifier reports them: each accepted result must name its own
	// device, so a verifier that swaps the two fails.
	Device          string
	OtherDeviceName string

	// Anchors are the trust inputs that anchor the fixture's devices.
	Anchors any

	// Untrusted are trust inputs that do not anchor them: another root.
	Untrusted any

	// Nonce returns a fresh nonce of the length the format needs. Nil uses
	// 16 random bytes, hex-encoded.
	Nonce func() ([]byte, error)
}

var (
	ranMu sync.Mutex
	ran   = map[format.Name]bool{}
)

// Run runs the conformance test for entry over fixture and records that
// entry's format ran it.
func Run(t *testing.T, entry format.Entry, fixture Fixture) {
	t.Helper()
	ranMu.Lock()
	ran[entry.Name] = true
	ranMu.Unlock()
	for _, problem := range Check(entry, fixture) {
		t.Errorf("format %q: %v", string(entry.Name), problem)
	}
}

// Missing returns the formats in reg with a verifier that never ran the
// conformance test in this test binary.
func Missing(reg *format.Registry) []format.Name {
	ranMu.Lock()
	defer ranMu.Unlock()
	var missing []format.Name
	for _, entry := range reg.Entries() {
		// A format with no verifier is appraised elsewhere: there is
		// nothing here for the conformance test to run.
		if entry.Verifier != nil && !ran[entry.Name] {
			missing = append(missing, entry.Name)
		}
	}
	return missing
}

// RequireEvery fails tb for each format in reg that never ran the
// conformance test.
func RequireEvery(tb testing.TB, reg *format.Registry) {
	tb.Helper()
	for _, name := range Missing(reg) {
		tb.Errorf("format %q runs no conformance test", string(name))
	}
}

// Check runs the conformance checks and returns what failed.
func Check(entry format.Entry, fixture Fixture) []error {
	if entry.Name == "" || entry.Class == "" || entry.Verifier == nil {
		return []error{errors.New("the entry must name its format and class and carry a verifier")}
	}
	if fixture.Evidence == nil || fixture.OtherDevice == nil || fixture.Anchors == nil || fixture.Untrusted == nil {
		return []error{errors.New("the fixture must make evidence for two devices and carry trusted and untrusted anchors")}
	}
	if fixture.Device == "" || fixture.OtherDeviceName == "" || fixture.Device == fixture.OtherDeviceName {
		return []error{errors.New("the fixture must name its two devices' identities, and they must differ")}
	}
	c := &checker{entry: entry, fixture: fixture}
	c.run()
	return c.problems
}

type checker struct {
	entry    format.Entry
	fixture  Fixture
	problems []error
}

func (c *checker) failf(f string, args ...any) {
	c.problems = append(c.problems, fmt.Errorf(f, args...))
}

func (c *checker) nonce() ([]byte, error) {
	if c.fixture.Nonce != nil {
		return c.fixture.Nonce()
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	return []byte(hex.EncodeToString(raw)), nil
}

func (c *checker) verify(payload, nonce []byte, anchors any) (*format.Result, error) {
	return c.entry.Verifier.Verify(context.Background(), format.Evidence{Payload: payload, Nonce: nonce, Anchors: anchors})
}

// freshNonce returns a new nonce, or records why there is none.
func (c *checker) freshNonce() ([]byte, bool) {
	nonce, err := c.nonce()
	if err != nil {
		c.failf("nonce: %v", err)
		return nil, false
	}
	return nonce, true
}

// evidence returns what mint makes for nonce, or records why there is none.
func (c *checker) evidence(mint func([]byte) ([]byte, error), nonce []byte) ([]byte, bool) {
	payload, err := mint(nonce)
	if err != nil {
		c.failf("evidence: %v", err)
		return nil, false
	}
	return payload, true
}

func (c *checker) run() {
	// Each check presents evidence of its own for a nonce of its own, so a
	// verifier that refuses evidence or a nonce it has seen before cannot
	// pass a check by that refusal alone.
	issued, ok := c.freshNonce()
	if !ok {
		return
	}
	payload, ok := c.evidence(c.fixture.Evidence, issued)
	if !ok {
		return
	}

	// The device's own evidence, made for the server's nonce, verifies.
	accepted, err := c.verify(payload, issued, c.fixture.Anchors)
	if err != nil {
		c.failf("its own evidence for the server's nonce is refused: %v", err)
		return
	}
	if accepted == nil || accepted.Device == "" {
		c.failf("accepted evidence names no device")
		return
	}
	if accepted.Device != c.fixture.Device {
		c.failf("wrong device: the device's evidence names device %q, not its own %q", accepted.Device, c.fixture.Device)
	}

	// Wrong nonce: evidence made for a nonce the server never issued.
	challenge, ok := c.freshNonce()
	if !ok {
		return
	}
	stray, ok := c.freshNonce()
	if !ok {
		return
	}
	forged, ok := c.evidence(c.fixture.Evidence, stray)
	if !ok {
		return
	}
	if _, err := c.verify(forged, challenge, c.fixture.Anchors); err == nil {
		c.failf("wrong nonce: evidence made for another nonce is accepted")
	}

	// Untrusted root: evidence never presented before, for its own nonce,
	// under anchors that do not anchor it.
	untrustedNonce, ok := c.freshNonce()
	if !ok {
		return
	}
	untrusted, ok := c.evidence(c.fixture.Evidence, untrustedNonce)
	if !ok {
		return
	}
	if _, err := c.verify(untrusted, untrustedNonce, c.fixture.Untrusted); err == nil {
		c.failf("untrusted root: evidence is accepted under a root the server does not trust")
	}

	// Replay: evidence accepted once is presented again for a new challenge.
	replayNonce, ok := c.freshNonce()
	if !ok {
		return
	}
	if _, err := c.verify(payload, replayNonce, c.fixture.Anchors); err == nil {
		c.failf("replay: evidence accepted for one challenge is accepted for the next")
	}

	// Another device, anchored by the same anchors, is accepted for a
	// challenge of its own and names its own device.
	otherNonce, ok := c.freshNonce()
	if !ok {
		return
	}
	otherPayload, ok := c.evidence(c.fixture.OtherDevice, otherNonce)
	if !ok {
		return
	}
	other, err := c.verify(otherPayload, otherNonce, c.fixture.Anchors)
	switch {
	case err != nil:
		c.failf("another device: its evidence under the same anchors is refused: %v", err)
	case other == nil || other.Device == "":
		c.failf("another device: its evidence is accepted and names no device")
	case other.Device == accepted.Device:
		c.failf("another device: its evidence passes as device %q", accepted.Device)
	case other.Device != c.fixture.OtherDeviceName:
		c.failf("another device: its evidence names device %q, not its own %q", other.Device, c.fixture.OtherDeviceName)
	}

	// Same device: its evidence for a new challenge names the device it
	// named before, so one device is one identity across challenges.
	againNonce, ok := c.freshNonce()
	if !ok {
		return
	}
	again, ok := c.evidence(c.fixture.Evidence, againNonce)
	if !ok {
		return
	}
	repeat, err := c.verify(again, againNonce, c.fixture.Anchors)
	switch {
	case err != nil:
		c.failf("same device: its evidence for a new challenge is refused: %v", err)
	case repeat == nil || repeat.Device != accepted.Device:
		c.failf("same device: its evidence for a new challenge does not name device %q", accepted.Device)
	}
}
