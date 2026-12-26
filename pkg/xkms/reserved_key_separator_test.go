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

package xkms

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A separator inside a tenant CA key name must not hide its reserved prefix:
// the prefix is checked on the full key name, in every reference form, not
// only on the component after the last separator.
func TestRefuseReservedKey_SeparatorInsideKeyName(t *testing.T) {
	const caKey = "tenant-ca-4-acme-int-x/general-1700000000"
	for _, ref := range []string{
		caKey,
		"acme/" + caKey,
		"software:signing:ecdsa:" + caKey,
		"tenant-ca-4-acme-int-x:general-1700000000",
	} {
		assert.ErrorIs(t, refuseReservedKey(ref), errReservedKey, "ref %q", ref)
	}
	for _, ref := range []string{"my-key", "acme/my-key", "software:signing:ecdsa:my-key"} {
		assert.NoError(t, refuseReservedKey(ref), "ref %q", ref)
	}
}
