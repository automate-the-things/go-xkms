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

package rest

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// storedSafety returns the usage limits the policy store holds for the
// fixture's key "aead".
func storedSafety(t *testing.T, f *keyVersionRESTFixture) *keypolicy.Safety {
	t.Helper()
	rec, found, err := f.svc.KeyPolicyStore().Load(context.Background(), "", "software", "aead")
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, rec.Safety)
	return rec.Safety
}

// TestRotateAtPercentREST_Stored proves rotate_at_percent set together with
// the limits reaches the key's stored limits unchanged, from the wire client
// and from a plain JSON body.
func TestRotateAtPercentREST_Stored(t *testing.T) {
	f := newKeyManagementRESTFixture(t)

	c := wire.KeyManagementClient{Do: f.do}
	_, err := c.SetKeySafety(context.Background(), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 100, MaxBytes: 4096, WarningPercent: 70, RotateAtPercent: 90})
	require.NoError(t, err)
	assert.Equal(t, &keypolicy.Safety{MaxOperations: 100, MaxBytes: 4096, WarningPercent: 70, RotateAtPercent: 90}, storedSafety(t, f))

	for _, tt := range []struct {
		name, body string
		want       int32
	}{
		{"lowest", `{"backend":"software","max_operations":100,"rotate_at_percent":1}`, 1},
		{"highest", `{"backend":"software","max_operations":100,"rotate_at_percent":100}`, 100},
		{"absent", `{"backend":"software","max_operations":100}`, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := f.serve(http.MethodPut, "/api/v1/keys/aead/safety", tt.body)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, &keypolicy.Safety{MaxOperations: 100, RotateAtPercent: tt.want}, storedSafety(t, f))
		})
	}
}

// TestRotateAtPercentREST_OutOfRange proves a rotate_at_percent outside 0 to
// 100 is refused with 400, as other bad limits are, names the field and
// leaves the stored limits as they were.
func TestRotateAtPercentREST_OutOfRange(t *testing.T) {
	f := newKeyManagementRESTFixture(t)
	w := f.serve(http.MethodPut, "/api/v1/keys/aead/safety", `{"backend":"software","max_operations":100,"rotate_at_percent":90}`)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	for name, body := range map[string]string{
		"over 100": `{"backend":"software","max_operations":50,"rotate_at_percent":101}`,
		"negative": `{"backend":"software","max_operations":50,"rotate_at_percent":-1}`,
	} {
		t.Run(name, func(t *testing.T) {
			w := f.serve(http.MethodPut, "/api/v1/keys/aead/safety", body)
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), "rotate_at_percent")
			assert.Equal(t, &keypolicy.Safety{MaxOperations: 100, RotateAtPercent: 90}, storedSafety(t, f))
		})
	}
}
