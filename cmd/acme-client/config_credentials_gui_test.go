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

//go:build gui

package main

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// TestRunGUI_MalformedCredentialFilesRefused verifies the desktop GUI refuses
// to start on a configuration that cannot be decoded.
func TestRunGUI_MalformedCredentialFilesRefused(t *testing.T) {
	loadMalformedCredentialFiles(t)

	err := runGUI()
	if err == nil || !strings.Contains(err.Error(), "credential_files") {
		t.Fatalf("expected runGUI to refuse a malformed credential_files setting, got: %v", err)
	}
}

// TestRunServe_MalformedCredentialFilesRefused verifies the web service
// refuses to start on a configuration that cannot be decoded.
func TestRunServe_MalformedCredentialFilesRefused(t *testing.T) {
	loadMalformedCredentialFiles(t)
	viper.Set("serve.no_tls", true)
	viper.Set("serve.addr", "127.0.0.1:0")

	err := runServe(serveCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "credential_files") {
		t.Fatalf("expected runServe to refuse a malformed credential_files setting, got: %v", err)
	}
}
