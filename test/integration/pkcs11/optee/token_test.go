//go:build integration && pkcs11 && optee

// Package optee drives the pkcs11 backend against the PKCS#11 trusted
// application of OP-TEE. Its test program is built for arm64 and runs inside
// an emulated machine (make integration-test-pkcs11-optee) or on a board; it
// needs libckteec, a running tee-supplicant and an empty secure storage.
package optee

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	p11 "github.com/miekg/pkcs11"

	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
)

const (
	soPIN   = "87654321"
	userPIN = "12345678"

	// tokenLabel names the token of slot 0, which the tests share.
	tokenLabel = "go-xkms-optee"

	// initLabel names the token of slot 1. Only
	// TestInitializeAndLogin_OnOPTEE uses it, so it finds that token as the
	// machine made it.
	initLabel = "go-xkms-optee-init"
	initSlot  = 1

	// tokenModel is what the application writes in CK_TOKEN_INFO.
	tokenModel = "OP-TEE TA"
)

//go:embed testdata/mechanisms.golden
var goldenMechanisms []byte

// library is the PKCS#11 library under test: OP-TEE's client library, or the
// one XKMS_OPTEE_LIBRARY names.
func library() string {
	if l := os.Getenv("XKMS_OPTEE_LIBRARY"); l != "" {
		return l
	}
	return "/usr/lib/libckteec.so.0"
}

// newBackend makes a backend for the token with this label, and closes it
// with the test. A nil slot leaves the choice to the label; an empty pin
// leaves it to Initialize.
func newBackend(t *testing.T, label string, slot *int, pin string) *pkcs11.Backend {
	t.Helper()
	cfg := &pkcs11.Config{
		Library:     library(),
		TokenLabel:  label,
		Slot:        slot,
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}
	if pin != "" {
		cfg.PIN = secrettest.Literal(t, []byte(pin))
	}
	b, err := pkcs11.NewBackend(cfg)
	if err != nil {
		t.Fatalf("NewBackend(%s): %v", cfg.Library, err)
	}
	t.Cleanup(func() {
		if err := b.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return b
}

// sharedToken returns a backend logged in to the token of slot 0, which the
// first test to ask for it initializes.
func sharedToken(t *testing.T) *pkcs11.Backend {
	t.Helper()
	b := newBackend(t, tokenLabel, nil, "")
	if err := b.Initialize(soPIN, userPIN); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	return b
}

// mechanismFlags names the bits of CK_MECHANISM_INFO.flags the application
// sets, in the order they are printed.
var mechanismFlags = []struct {
	bit  uint
	name string
}{
	{p11.CKF_HW, "HW"},
	{p11.CKF_ENCRYPT, "ENCRYPT"},
	{p11.CKF_DECRYPT, "DECRYPT"},
	{p11.CKF_DIGEST, "DIGEST"},
	{p11.CKF_SIGN, "SIGN"},
	{p11.CKF_SIGN_RECOVER, "SIGN_RECOVER"},
	{p11.CKF_VERIFY, "VERIFY"},
	{p11.CKF_VERIFY_RECOVER, "VERIFY_RECOVER"},
	{p11.CKF_GENERATE, "GENERATE"},
	{p11.CKF_GENERATE_KEY_PAIR, "GENERATE_KEY_PAIR"},
	{p11.CKF_WRAP, "WRAP"},
	{p11.CKF_UNWRAP, "UNWRAP"},
	{p11.CKF_DERIVE, "DERIVE"},
	{p11.CKF_EC_F_P, "EC_F_P"},
	{p11.CKF_EC_F_2M, "EC_F_2M"},
	{p11.CKF_EC_ECPARAMETERS, "EC_ECPARAMETERS"},
	{p11.CKF_EC_NAMEDCURVE, "EC_NAMEDCURVE"},
	{p11.CKF_EC_UNCOMPRESS, "EC_UNCOMPRESS"},
	{p11.CKF_EC_COMPRESS, "EC_COMPRESS"},
}

// mechanismLine prints one mechanism as the golden file does: its number, its
// key sizes and its flags. A bit without a name is printed as a number.
func mechanismLine(mech uint, info p11.MechanismInfo) string {
	var names []string
	rest := info.Flags
	for _, f := range mechanismFlags {
		if rest&f.bit != 0 {
			names = append(names, f.name)
			rest &^= f.bit
		}
	}
	if rest != 0 {
		names = append(names, fmt.Sprintf("%#x", rest))
	}
	if len(names) == 0 {
		names = []string{"-"}
	}
	return fmt.Sprintf("0x%08x min=%d max=%d %s", mech, info.MinKeySize, info.MaxKeySize, strings.Join(names, "|"))
}

// goldenLines returns the golden file's mechanisms without the comments that
// name them.
func goldenLines() []string {
	var lines []string
	for raw := range bytes.Lines(goldenMechanisms) {
		line, _, _ := strings.Cut(string(raw), "#")
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// TestMechanismList_OnOPTEE compares every mechanism the token lists, with
// its key sizes and flags, with the golden file: what later slices, and the
// run on a board, build on.
func TestMechanismList_OnOPTEE(t *testing.T) {
	pool := sharedToken(t).Pool()
	mechs, err := pool.Ctx().GetMechanismList(pool.SlotID())
	if err != nil {
		t.Fatalf("GetMechanismList: %v", err)
	}
	got := make([]string, 0, len(mechs))
	for _, m := range mechs {
		info, err := pool.Ctx().GetMechanismInfo(pool.SlotID(), []*p11.Mechanism{m})
		if err != nil {
			t.Fatalf("GetMechanismInfo(%#x): %v", m.Mechanism, err)
		}
		got = append(got, mechanismLine(m.Mechanism, info))
	}
	slices.Sort(got)

	want := goldenLines()
	for _, line := range got {
		if !slices.Contains(want, line) {
			t.Errorf("the token has, and the golden file has not: %s", line)
		}
	}
	for _, line := range want {
		if !slices.Contains(got, line) {
			t.Errorf("the golden file has, and the token has not: %s", line)
		}
	}
	if len(got) != len(want) {
		t.Errorf("the token lists %d mechanisms, the golden file %d", len(got), len(want))
	}
}

// TestInitializeAndLogin_OnOPTEE takes a token no one has touched: a login is
// refused, Initialize sets its label and both PINs, a wrong PIN is refused
// afterwards, and a second backend finds the token by its label and logs in.
func TestInitializeAndLogin_OnOPTEE(t *testing.T) {
	slot := initSlot

	fresh := newBackend(t, initLabel, &slot, userPIN)
	if err := fresh.Login(); !errors.Is(err, pkcs11.ErrSessionPoolLogin) {
		t.Fatalf("Login to a token that was never initialized: got %v, want %v", err, pkcs11.ErrSessionPoolLogin)
	}
	if err := fresh.Close(); err != nil {
		t.Fatalf("Close after the refused login: %v", err)
	}

	first := newBackend(t, initLabel, &slot, "")
	if err := first.Initialize(soPIN, userPIN); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	info, err := first.Pool().Ctx().GetTokenInfo(first.Pool().SlotID())
	if err != nil {
		t.Fatalf("GetTokenInfo: %v", err)
	}
	if got := strings.TrimRight(info.Label, " "); got != initLabel {
		t.Errorf("token label is %q, want %q", got, initLabel)
	}
	if got := strings.TrimRight(info.Model, " "); got != tokenModel {
		t.Errorf("token model is %q, want %q", got, tokenModel)
	}
	for _, f := range []struct {
		bit  uint
		name string
	}{
		{p11.CKF_TOKEN_INITIALIZED, "CKF_TOKEN_INITIALIZED"},
		{p11.CKF_USER_PIN_INITIALIZED, "CKF_USER_PIN_INITIALIZED"},
		{p11.CKF_LOGIN_REQUIRED, "CKF_LOGIN_REQUIRED"},
	} {
		if info.Flags&f.bit == 0 {
			t.Errorf("token flags %#x lack %s", info.Flags, f.name)
		}
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// One wrong try of the seven the token allows; the login after it sets
	// the count back.
	wrong := newBackend(t, initLabel, nil, "00000000")
	if err := wrong.Login(); !errors.Is(err, pkcs11.ErrSessionPoolLogin) {
		t.Fatalf("Login with a wrong PIN: got %v, want %v", err, pkcs11.ErrSessionPoolLogin)
	}
	if err := wrong.Close(); err != nil {
		t.Fatalf("Close after the wrong PIN: %v", err)
	}

	second := newBackend(t, initLabel, nil, userPIN)
	if err := second.Login(); err != nil {
		t.Fatalf("Login by the token's label: %v", err)
	}
	if got := second.Pool().SlotID(); got != initSlot {
		t.Errorf("the label resolved to slot %d, want %d", got, initSlot)
	}
}

// TestSessionPool_OpensOnOPTEE holds every session of a default pool at the
// same time: each is a session of its own, and each does work in the token.
func TestSessionPool_OpensOnOPTEE(t *testing.T) {
	pool := sharedToken(t).Pool()

	const size = pkcs11.DefaultSessionPoolSize
	var (
		mu      sync.Mutex
		handles = map[p11.SessionHandle]bool{}
		randoms = map[string]bool{}
		wg      sync.WaitGroup
		held    = make(chan struct{}, size)
		letGo   = make(chan struct{})
		errs    = make(chan error, size)
		failed  atomic.Bool // set before letGo closes
	)
	for range size {
		wg.Go(func() {
			errs <- pool.WithSession(func(session p11.SessionHandle) error {
				held <- struct{}{}
				<-letGo
				if failed.Load() {
					return nil
				}
				random, err := pool.Ctx().GenerateRandom(session, 32)
				if err != nil {
					return fmt.Errorf("GenerateRandom on session %d: %w", session, err)
				}
				mu.Lock()
				defer mu.Unlock()
				handles[session] = true
				randoms[string(random)] = true
				return nil
			})
		})
	}

	deadline := time.After(time.Minute)
	for n := range size {
		select {
		case <-held:
			continue
		case err := <-errs:
			t.Errorf("a session failed while %d were held: %v", n, err)
		case <-deadline:
			t.Errorf("%d of %d sessions could be held at once", n, size)
		}
		failed.Store(true)
		break
	}
	// The workers end before the test does, because its cleanup closes the
	// backend. A failure is reported above, before this wait: a worker that
	// hangs in the token ends the program at its -test.timeout.
	close(letGo)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if failed.Load() {
		return
	}
	if len(handles) != size {
		t.Errorf("the pool gave %d different sessions, want %d", len(handles), size)
	}
	if len(randoms) != size {
		t.Errorf("%d sessions gave %d different random values", size, len(randoms))
	}
}
