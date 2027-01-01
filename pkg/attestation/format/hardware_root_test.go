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

package format

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// A caller editing an entry it read never changes the registry: the root
// purposes the hardware-root check reads stay those registered.
func TestRegistry_ReadersCannotMutateEntries(t *testing.T) {
	registered := Entry{
		Name:         "test/known",
		Class:        "test",
		RootPurposes: []string{"ak-root"},
		Registers:    []string{"pcr"},
		Claims:       map[string]claims.Class{"pcrs": claims.ClassMeasured},
	}
	reg := NewRegistry()
	require.NoError(t, reg.Register(registered))
	registered.RootPurposes[0] = "hardware-root"

	got, err := reg.Lookup("test/known")
	require.NoError(t, err)
	got.RootPurposes[0] = "hardware-root"
	got.Registers[0] = "mutated"

	again, err := reg.Lookup("test/known")
	require.NoError(t, err)
	assert.Equal(t, []string{"ak-root"}, again.RootPurposes)
	assert.Equal(t, []string{"pcr"}, again.Registers)
	assert.Equal(t, []string{"ak-root"}, reg.RootPurposes())
}
