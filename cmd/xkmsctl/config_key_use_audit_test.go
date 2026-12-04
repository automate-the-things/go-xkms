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
	"path/filepath"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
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
	ctx := context.Background()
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

	trail, err := qrdbsdk.NewAuditFileLogger(filepath.Join(dataDir, "key-use-audit.log"))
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
