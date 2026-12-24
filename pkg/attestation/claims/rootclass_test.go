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

package claims

import "testing"

// The root classes are ordered hardware-rooted, platform-rooted, virtual;
// an unknown class is never at least anything, nor is anything at least it.
func TestRootClass_Order(t *testing.T) {
	order := []RootClass{RootHardwareRooted, RootPlatformRooted, RootVirtual}
	wantNames := []string{"hardware-rooted", "platform-rooted", "virtual"}
	for i, c := range order {
		if string(c) != wantNames[i] {
			t.Errorf("class %d is %q, want %q", i, c, wantNames[i])
		}
		if !c.Valid() {
			t.Errorf("%q is not valid", c)
		}
		for j, minimum := range order {
			if got, want := c.AtLeast(minimum), i <= j; got != want {
				t.Errorf("%q.AtLeast(%q) = %v, want %v", c, minimum, got, want)
			}
		}
	}
	for _, bad := range []RootClass{"", "hardware", "Virtual", "firmware-rooted"} {
		if bad.Valid() {
			t.Errorf("%q is valid", bad)
		}
		for _, c := range order {
			if bad.AtLeast(c) {
				t.Errorf("%q.AtLeast(%q) is true", bad, c)
			}
			if c.AtLeast(bad) {
				t.Errorf("%q.AtLeast(%q) is true", c, bad)
			}
		}
	}
}

func TestValidVTPMBoundary(t *testing.T) {
	for _, b := range []string{"hypervisor", "in-guest-svsm", "in-guest-software", "paravisor:openhcl", "paravisor:x"} {
		if !ValidVTPMBoundary(b) {
			t.Errorf("%q is not valid", b)
		}
	}
	for _, b := range []string{"", "paravisor:", "paravisor: ", "paravisor:\t", "paravisor: \n ", "paravisor", "Hypervisor", "hypervisor ", "in-guest", "svsm"} {
		if ValidVTPMBoundary(b) {
			t.Errorf("%q is valid", b)
		}
	}
}

func TestValidHostClass(t *testing.T) {
	for _, h := range []string{"none", "sev-snp", "tdx", "arm-trustzone"} {
		if !ValidHostClass(h) {
			t.Errorf("%q is not valid", h)
		}
	}
	for _, h := range []string{"", "snp", "TDX", "trustzone", "None"} {
		if ValidHostClass(h) {
			t.Errorf("%q is valid", h)
		}
	}
}
