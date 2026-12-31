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

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

const (
	auditChildKeyEnv  = "XKMSCTL_AUDIT_CHILD_KEY"
	auditChildDataEnv = "XKMSCTL_AUDIT_CHILD_DATA"
)

// TestKeyUseAuditChildCommand is the body of one xkmsctl command run in a
// child process by TestCreateXKMSService_KeyUseAuditUnderConcurrentCommands.
// Run directly, without the child environment, it has nothing to do.
func TestKeyUseAuditChildCommand(t *testing.T) {
	keyID, dataDir := os.Getenv(auditChildKeyEnv), os.Getenv(auditChildDataEnv)
	if keyID == "" || dataDir == "" {
		return
	}
	signInCommand(t, filepath.Join(dataDir, "keys"), keyID)
	// Hold the trail open the way a longer command would, so the two
	// commands overlap.
	time.Sleep(time.Second)
	closeKeyUseAudit()
}

// TestCreateXKMSService_KeyUseAuditUnderConcurrentCommands proves two local
// xkmsctl commands run at once, in separate processes, both complete and
// both record their key use exactly once in one valid hash chain.
func TestCreateXKMSService_KeyUseAuditUnderConcurrentCommands(t *testing.T) {
	dataDir := t.TempDir()
	keys := []string{"first-process-key", "second-process-key"}
	outputs := make([][]byte, len(keys))
	errs := make([]error, len(keys))
	var wg sync.WaitGroup
	for i, keyID := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(os.Args[0], "-test.run=^TestKeyUseAuditChildCommand$", "-test.count=1")
			cmd.Env = append(os.Environ(), auditChildKeyEnv+"="+keyID, auditChildDataEnv+"="+dataDir)
			outputs[i], errs[i] = cmd.CombinedOutput()
		}()
	}
	wg.Wait()
	for i, keyID := range keys {
		if errs[i] != nil {
			t.Fatalf("command for %s failed: %v\n%s", keyID, errs[i], outputs[i])
		}
	}

	trail, err := qrdbsdk.NewAuditFileLogger(filepath.Join(keyUseAuditDir(filepath.Join(dataDir, "keys")), keyUseAuditFile))
	if err != nil {
		t.Fatalf("open key-use trail: %v", err)
	}
	t.Cleanup(func() { _ = trail.Close() })
	// The file sink verifies its own hash chain across the whole rotation
	// set; reach it through the logger sdk/go returns, so the test imports
	// go-qrdb through sdk/go only (docs/18 V40).
	chain, ok := trail.(interface{ VerifyChain(context.Context) error })
	if !ok {
		t.Fatalf("the key-use trail %T has no VerifyChain", trail)
	}
	if err := chain.VerifyChain(context.Background()); err != nil {
		t.Fatalf("the key-use chain does not verify: %v", err)
	}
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
	for _, keyID := range keys {
		if seen[keyID] != 1 {
			t.Errorf("%s has %d key-use events in the trail, want 1 (events by key %v)", keyID, seen[keyID], seen)
		}
	}
}
