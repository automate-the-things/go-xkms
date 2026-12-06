//go:build frost

package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/frost"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// TestFrostSignRound_CountsAUse checks that a FROST signing round is charged
// to the participant's key once, as GetKeyMetadata reports.
func TestFrostSignRound_CountsAUse(t *testing.T) {
	svc := setupFrostService(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	ctx := context.Background()
	message := []byte("counted")

	dealt, err := svc.FrostGenerateKey(ctx, &FrostGenerateKeyRequest{KeyID: "k", Threshold: 2, Total: 3, DealerMode: true})
	require.NoError(t, err)
	p1, p2 := dealt.Packages[0], dealt.Packages[1]
	frostImport(t, svc, ctx, "k", p2)
	n2, err := svc.FrostGenerateNonces(ctx, "k")
	require.NoError(t, err)
	frostImport(t, svc, ctx, "k", p1)
	n1, err := svc.FrostGenerateNonces(ctx, "k")
	require.NoError(t, err)

	_, err = svc.FrostSignRound(ctx, &FrostSignRoundRequest{
		KeyID: "k", Message: message, SessionID: n1.SessionID,
		HidingNonce: n1.Nonces.HidingNonce, BindingNonce: n1.Nonces.BindingNonce,
		HidingCommitment: n1.Commitments.HidingCommitment, BindingCommitment: n1.Commitments.BindingCommitment,
		Commitments: []*frost.Commitment{
			{ParticipantID: n1.ParticipantID, Commitments: n1.Commitments},
			{ParticipantID: n2.ParticipantID, Commitments: n2.Commitments},
		},
	})
	require.NoError(t, err)

	got, err := svc.GetKeyMetadata(ctx, &transport.KeyManagementRequest{Backend: "frost", KeyID: "k"})
	require.NoError(t, err)
	stats := got.Metadata.UsageStats
	require.NotNil(t, stats)
	assert.Equal(t, uint64(1), stats.Uses)
	assert.Equal(t, uint64(1), stats.Operations[string(keypolicy.OpSign)])
	assert.Zero(t, stats.SafetyOperations, "a signature is not an AEAD invocation")
}
