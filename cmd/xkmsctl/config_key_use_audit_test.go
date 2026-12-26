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

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/internal/platformcaller"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// signInCommand runs one local xkmsctl command's worth of work: it builds the
// embedded service the way a command does, makes one key use, and ends.
func signInCommand(t *testing.T, keyDir, keyID string) {
	t.Helper()
	cfg := &Config{KeyDir: keyDir, Backend: "software", Protocol: "embedded"}
	svc, err := cfg.createXKMSService()
	if err != nil {
		t.Fatalf("createXKMSService: %v", err)
	}
	ctx := auth.WithIdentity(context.Background(), platformcaller.Identity(embeddedCallerSubject))
	if _, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: "software", KeyID: keyID, Algorithm: "ecdsa"}); err != nil {
		t.Fatalf("GenerateKey %s: %v", keyID, err)
	}
	if _, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: keyID, Data: []byte("data")}); err != nil {
		t.Fatalf("Sign %s: %v", keyID, err)
	}
}

// TestCreateXKMSService_KeyUseAuditSurvivesTheNextCommand proves the local
// CLI's key-use trail is persistent: the event of one command is still in the
// trail in the CLI's data directory after a second command has run.
func TestCreateXKMSService_KeyUseAuditSurvivesTheNextCommand(t *testing.T) {
	dataDir := t.TempDir()
	keyDir := filepath.Join(dataDir, "keys")
	signInCommand(t, keyDir, "first-command-key")
	signInCommand(t, keyDir, "second-command-key")
	closeKeyUseAudit()

	trail, err := qrdbsdk.NewAuditFileLogger(filepath.Join(keyUseAuditDir(keyDir), keyUseAuditFile))
	if err != nil {
		t.Fatalf("open key-use trail: %v", err)
	}
	t.Cleanup(func() { _ = trail.Close() })
	page, err := trail.Query(context.Background(), qrdbsdk.NodeAuditFilter{Action: "key_use", Limit: 1000})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	seen := map[string]int{}
	for _, e := range page.Events {
		if keyID, ok := e.Attributes["key_id"].(string); ok {
			seen[keyID]++
		}
	}
	for _, keyID := range []string{"first-command-key", "second-command-key"} {
		if seen[keyID] == 0 {
			t.Errorf("no key-use event for %s in the trail (events by key %v)", keyID, seen)
		}
	}
}

// Two keystores that share a parent directory keep their own trail and
// lock: each keystore has its own trail directory, never the shared parent.
func TestCreateXKMSService_SiblingKeystoresKeepSeparateTrails(t *testing.T) {
	parent := t.TempDir()
	first, second := filepath.Join(parent, "first"), filepath.Join(parent, "second")
	signInCommand(t, first, "first-keystore-key")
	signInCommand(t, second, "second-keystore-key")
	closeKeyUseAudit()

	for _, name := range []string{keyUseAuditFile, keyUseAuditLockFile} {
		if _, err := os.Stat(filepath.Join(parent, name)); !os.IsNotExist(err) {
			t.Errorf("%s is in the keystores' shared parent (stat: %v)", name, err)
		}
	}
	for keyDir, keyID := range map[string]string{first: "first-keystore-key", second: "second-keystore-key"} {
		dir := keyUseAuditDir(keyDir)
		if dir == parent || dir == keyUseAuditDir(map[string]string{first: second, second: first}[keyDir]) {
			t.Fatalf("trail directory %s of %s is shared", dir, keyDir)
		}
		if _, err := os.Stat(filepath.Join(dir, keyUseAuditLockFile)); err != nil {
			t.Errorf("no lock in %s: %v", dir, err)
		}
		trail, err := qrdbsdk.NewAuditFileLogger(filepath.Join(dir, keyUseAuditFile))
		if err != nil {
			t.Fatalf("open key-use trail in %s: %v", dir, err)
		}
		page, err := trail.Query(context.Background(), qrdbsdk.NodeAuditFilter{Action: "key_use", Limit: 1000})
		_ = trail.Close()
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		seen := map[string]int{}
		for _, e := range page.Events {
			if id, ok := e.Attributes["key_id"].(string); ok {
				seen[id]++
			}
		}
		if seen[keyID] == 0 || len(seen) != 1 {
			t.Errorf("trail of %s has events by key %v, want only %s", keyDir, seen, keyID)
		}
	}
}

// TestLockKeyUseAudit_OpensInsideTheDataDirectory checks the trail's lock
// file is created in the data directory with owner-only permissions, and
// that a second taker waits for the first to release it.
func TestLockKeyUseAudit_OpensInsideTheDataDirectory(t *testing.T) {
	dir := t.TempDir()

	first, err := lockKeyUseAudit(dir)
	if err != nil {
		t.Fatalf("lockKeyUseAudit: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, keyUseAuditLockFile))
	if err != nil {
		t.Fatalf("lock file not in the data directory: %v", err)
	}
	if runtime.GOOS != "windows" {
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("lock file mode = %o, want 600", got)
		}
	}

	type result struct {
		f   *os.File
		err error
	}
	second := make(chan result, 1)
	go func() {
		f, err := lockKeyUseAudit(dir)
		second <- result{f, err}
	}()

	select {
	case r := <-second:
		if r.f != nil {
			_ = r.f.Close()
		}
		t.Fatalf("second lock returned while the first was held (err=%v)", r.err)
	case <-time.After(200 * time.Millisecond):
	}

	if err := unlockTrail(first); err != nil {
		t.Fatalf("unlockTrail: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first lock: %v", err)
	}

	select {
	case r := <-second:
		if r.err != nil {
			t.Fatalf("second lockKeyUseAudit: %v", r.err)
		}
		_ = unlockTrail(r.f)
		_ = r.f.Close()
	case <-time.After(10 * time.Second):
		t.Fatal("second lock did not succeed after the first was released")
	}
}

// TestKeyUseAuditDir_OneTrailPerKeystore pins that every spelling of one
// keystore (".", its absolute path, a link to it) derives the same trail
// directory, beside the keystore and never inside it.
func TestKeyUseAuditDir_OneTrailPerKeystore(t *testing.T) {
	parent := t.TempDir()
	keyDir := filepath.Join(parent, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "keys-link")
	if err := os.Symlink(keyDir, link); err != nil {
		t.Fatal(err)
	}
	want := keyUseAuditDir(keyDir)
	if filepath.Dir(want) == canonicalKeyDir(keyDir) || !filepath.IsAbs(want) {
		t.Fatalf("trail %s is not an absolute sibling of the keystore", want)
	}
	if got := keyUseAuditDir(link); got != want {
		t.Fatalf("a link to the keystore derives %s, want %s", got, want)
	}
	t.Chdir(keyDir)
	if got := keyUseAuditDir("."); got != want {
		t.Fatalf("--key-dir . derives %s, want %s", got, want)
	}
	t.Chdir(parent)
	if got := keyUseAuditDir("keys"); got != want {
		t.Fatalf("a relative keystore derives %s, want %s", got, want)
	}
	if got := keyUseAuditDir(filepath.Join("keys-link", ".")); got != want {
		t.Fatalf("a relative link derives %s, want %s", got, want)
	}
	notYet := filepath.Join(link, "fresh")
	if got, w := keyUseAuditDir(notYet), filepath.Join(canonicalKeyDir(keyDir), "fresh")+".key-use-audit"; got != w {
		t.Fatalf("a keystore not created yet derives %s, want %s", got, w)
	}
}
