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

package module

import (
	"bytes"
	"crypto/fips140"
	"crypto/pbkdf2"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
)

// cheapPINHasher writes the shipped hasher's records and derives their keys with
// one hash.
//
// The suite performs roughly 1400 derivations and asserts nothing about their
// COST -- only that verifiers round-trip, that two derivations of the same PIN
// differ, and that the admission gate bounds concurrency. Paying the production
// 64 MiB per derivation buys the suite nothing and costs the Race Detector job
// most of its runtime. The tests that do depend on the derivation restore it
// with withProductionPINHashCost.
type cheapPINHasher struct {
	*kdf.PasswordHasher
}

// DeriveKeyFromParams refuses an empty PIN, as the shipped hasher does.
func (cheapPINHasher) DeriveKeyFromParams(password []byte, params *kdf.PasswordKeyParams) ([]byte, error) {
	if len(password) == 0 {
		return nil, kdf.ErrHasherInvalidPassword
	}
	key := sha256.Sum256(append(bytes.Clone(params.Salt), password...))
	return key[:], nil
}

// shippedPINHasher is the hasher a shipped binary uses: the value pinHasher has
// before TestMain replaces it.
var shippedPINHasher = pinHasher

// TestMain lowers the cost once for the whole binary rather than per test.
// Per-test opt-in would leave the default in place wherever someone forgot,
// which is most of the ~1400 derivations.
//
// It checks the SHIPPED default first, because it is the only code here that
// can: it runs before any test and is the thing that destroys the evidence.
func TestMain(m *testing.M) {
	if _, ok := shippedPINHasher.(*kdf.PasswordHasher); !ok {
		fmt.Fprintf(os.Stderr,
			"pinHasher defaults to %T, want *kdf.PasswordHasher: a shipped binary "+
				"would derive PIN verifiers with it\n", shippedPINHasher)
		os.Exit(1)
	}

	pinHasher = cheapPINHasher{kdf.NewFIPSAwareHasher()}
	os.Exit(m.Run())
}

// withProductionPINHashCost restores the shipped hasher for one test.
//
// The binary runs at the cheap cost throughout (see TestMain). But "most tests"
// is not "all tests": without this, nothing would execute the derivation a
// shipped binary uses, so a break in the production wiring would be invisible.
func withProductionPINHashCost(t *testing.T) {
	t.Helper()

	original := pinHasher
	t.Cleanup(func() { pinHasher = original })
	pinHasher = shippedPINHasher
}

// The shipped derivation path, executed at the shipped settings, compared with
// a derivation whose parameters are written out as LITERALS -- not read back
// from the record, which would make the test agree with whatever the code does.
func TestPINDerivationUsesProductionParameters(t *testing.T) {
	withProductionPINHashCost(t)

	const pin = "1234"
	params, err := pinHasher.NewKeyParams()
	if err != nil {
		t.Fatalf("NewKeyParams: %v", err)
	}

	// The specification, stated independently of the hasher under test.
	var want []byte
	if fips140.Enabled() {
		want, err = pbkdf2.Key(sha256.New, pin, params.Salt, 600000, 32)
	} else {
		want, err = kdf.NewArgon2idAdapter().DeriveKey([]byte(pin), &kdf.KDFParams{
			Algorithm: kdf.AlgorithmArgon2id,
			Salt:      params.Salt,
			Time:      3,
			Memory:    64 * 1024,
			Threads:   4,
			KeyLength: 32,
		})
	}
	if err != nil {
		t.Fatalf("reference derivation: %v", err)
	}

	got, err := derivePinKey(pin, params)
	if err != nil {
		t.Fatalf("derivePinKey: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("derivePinKey does not produce the production derivation:\n got %x\nwant %x", got, want)
	}
}

// And the round trip at the production cost: a verifier produced by the
// shipped configuration must validate under it. hashPin and verifyPin use the
// same variable, so a cheap-cost round trip proves they agree with each OTHER,
// not that either matches what ships.
func TestPINHashVerifyRoundTripAtProductionCost(t *testing.T) {
	withProductionPINHashCost(t)

	stored, err := hashPin("user-pin-1234")
	if err != nil {
		t.Fatalf("hashPin: %v", err)
	}
	if !verifyPin(stored, "user-pin-1234") {
		t.Fatal("a production-cost verifier did not validate its own PIN")
	}
	if verifyPin(stored, "wrong-pin-9999") {
		t.Fatal("a production-cost verifier accepted the wrong PIN")
	}
}

// The PRODUCTION cost must not drift: it is what makes a stolen PIN verifier
// expensive to attack. TestMain replaces the hasher only after it kept the
// shipped one, so this fails if a shipped binary derives at any lower cost. The
// lane count also sizes the admission gate, so the gate's constant must agree
// with the record.
func TestPINHashCostIsProductionByDefault(t *testing.T) {
	if _, ok := pinHasher.(cheapPINHasher); !ok {
		t.Fatalf("the suite derives with %T, not the cheap hasher: the override buys nothing", pinHasher)
	}
	withProductionPINHashCost(t)

	params, err := pinHasher.NewKeyParams()
	if err != nil {
		t.Fatalf("NewKeyParams: %v", err)
	}
	if fips140.Enabled() {
		if params.Iterations != 600000 {
			t.Fatalf("production PBKDF2 iterations = %d, want 600000", params.Iterations)
		}
		return
	}
	if params.MemoryKiB != 64*1024 {
		t.Fatalf("production Argon2id memory cost = %d KiB, want 65536 (64 MiB)", params.MemoryKiB)
	}
	if params.Time != 3 {
		t.Fatalf("production Argon2id time cost = %d, want 3", params.Time)
	}
	if params.Threads != 4 || pinArgonLanes != 4 {
		t.Fatalf("production Argon2id lanes = %d, gate sized for %d, want 4", params.Threads, pinArgonLanes)
	}
}
