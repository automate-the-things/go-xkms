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

package netguard

import (
	"net/url"
	"testing"
)

// TestMetadataAddrs_EachNamesItsSource proves every entry names the
// provider's page, and is one the link-local class does not already hold.
func TestMetadataAddrs_EachNamesItsSource(t *testing.T) {
	t.Parallel()
	for _, m := range metadataAddrs {
		if u, err := url.Parse(m.source); err != nil || u.Scheme != "https" || u.Host == "" {
			t.Errorf("%s: source %q is not an https page", m.addr, m.source)
		}
		for _, class := range neverCalledClasses {
			if class.prefix.Contains(m.addr) {
				t.Errorf("%s is already refused as %s", m.addr, class.name)
			}
		}
	}
}
