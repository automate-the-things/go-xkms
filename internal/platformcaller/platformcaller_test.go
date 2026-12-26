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

package platformcaller

import (
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

func TestIdentityIsPlatformScoped(t *testing.T) {
	id := Identity("xkmsctl")
	assert.Equal(t, "xkmsctl", id.Subject)
	assert.Equal(t, qrdbsdk.SystemTenantID, id.TenantID)
	assert.True(t, auth.IsPlatformScoped(id))
}

func TestNewEmbeddedRefusesEmptySubject(t *testing.T) {
	_, err := NewEmbedded(nil, "")
	require.ErrorIs(t, err, errEmptySubject)
}

func TestNewEmbeddedRefusesNilService(t *testing.T) {
	_, err := NewEmbedded(nil, "xkmsctl")
	require.ErrorIs(t, err, embedded.ErrNilService)
}
