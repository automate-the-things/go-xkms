package xkms

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"
)

// TestWithIdentity_BindsCallerForKMSCalls proves WithIdentity binds the
// identity go-qrdb reads back, the one every KMS call takes its tenant from.
func TestWithIdentity_BindsCallerForKMSCalls(t *testing.T) {
	ctx := WithIdentity(context.Background(), &qrdbsdk.Identity{Subject: "alice", TenantID: "acme"})

	id := qrdbsdk.IdentityFromContext(ctx)
	require.NotNil(t, id)
	require.Equal(t, "acme", id.TenantID)
	require.Equal(t, "alice", id.Subject)
}
