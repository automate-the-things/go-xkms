package pbconv

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// Deletion protection crosses gRPC presence-aware: unset stays unset, and an
// explicit false (clear) is not lost.
func TestUpdateKeyMetadataRequest_DeletionProtectionPresence(t *testing.T) {
	on, off := true, false
	for name, in := range map[string]*bool{"unset": nil, "set": &on, "clear": &off} {
		t.Run(name, func(t *testing.T) {
			got := UpdateKeyMetadataRequestFromProto(UpdateKeyMetadataRequestToProto(&transport.UpdateKeyMetadataRequest{KeyID: "k", DeletionProtection: in}))
			if in == nil {
				assert.Nil(t, got.DeletionProtection)
				return
			}
			require.NotNil(t, got.DeletionProtection)
			assert.Equal(t, *in, *got.DeletionProtection)
		})
	}
}
