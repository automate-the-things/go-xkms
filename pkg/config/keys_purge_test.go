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

package config

import (
	"reflect"
	"testing"
)

// TestConfig_HasNoKeyPurgeSetting proves the key purge interval is not a config setting.
func TestConfig_HasNoKeyPurgeSetting(t *testing.T) {
	if _, ok := reflect.TypeOf(Config{}).FieldByName("Keys"); ok {
		t.Fatal("Config.Keys exists: the key purge interval is fixed, not configured")
	}
}
