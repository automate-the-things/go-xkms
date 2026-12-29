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

package authenticator

import "testing"

func TestRequireResidentKeyIsReachable(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Storage = NewMemoryStorage()
	cfg.UserPresenceHandler = NewAutoGrantHandler()
	cfg.RequireResidentKey = true
	auth, err := NewAuthenticator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = auth.Close() }()
	if err := auth.SetRequireResidentKey(false); err != nil {
		t.Fatal(err)
	}
	if auth.Config().RequireResidentKey {
		t.Error("SetRequireResidentKey(false) left the setting on")
	}
}
