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

//go:build !windows

package vtpm

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunAsAttr_DropsGroupsForAnotherUser(t *testing.T) {
	assert.Nil(t, runAsAttr(nil))
	attr := runAsAttr(&Credential{UID: uint32(os.Getuid()) + 1, GID: uint32(os.Getgid()) + 1})
	require.NotNil(t, attr.Credential)
	assert.Equal(t, uint32(os.Getuid())+1, attr.Credential.Uid)
	assert.Equal(t, uint32(os.Getgid())+1, attr.Credential.Gid)
	assert.Empty(t, attr.Credential.Groups)
	assert.NotNil(t, attr.Credential.Groups, "an empty, non-nil list drops every supplementary group")
	assert.False(t, attr.Credential.NoSetGroups)
}
