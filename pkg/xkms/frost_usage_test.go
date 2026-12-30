//go:build frost

package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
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

// TestFrostSignRound_LiteralVersionedIDSigns is finding 10 of the Codex
// round-3 review on #2462: a FROST key stored under a literal versioned ID
// ("k--v2") with no managed version record signs, and the use is recorded
// against version 2 of the parent; the implicit record lists only version
// 1, so admission refused every such round.
func TestFrostSignRound_LiteralVersionedIDSigns(t *testing.T) {
	svc := setupFrostService(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	ctx := context.Background()
	const id = "k--v2"

	dealt, err := svc.FrostGenerateKey(ctx, &FrostGenerateKeyRequest{KeyID: id, Threshold: 2, Total: 3, DealerMode: true})
	require.NoError(t, err)
	p1, p2 := dealt.Packages[0], dealt.Packages[1]
	frostImport(t, svc, ctx, id, p2)
	n2, err := svc.FrostGenerateNonces(ctx, id)
	require.NoError(t, err)
	frostImport(t, svc, ctx, id, p1)
	n1, err := svc.FrostGenerateNonces(ctx, id)
	require.NoError(t, err)

	_, err = svc.FrostSignRound(ctx, &FrostSignRoundRequest{
		KeyID: id, Message: []byte("literal"), SessionID: n1.SessionID,
		HidingNonce: n1.Nonces.HidingNonce, BindingNonce: n1.Nonces.BindingNonce,
		HidingCommitment: n1.Commitments.HidingCommitment, BindingCommitment: n1.Commitments.BindingCommitment,
		Commitments: []*frost.Commitment{
			{ParticipantID: n1.ParticipantID, Commitments: n1.Commitments},
			{ParticipantID: n2.ParticipantID, Commitments: n2.Commitments},
		},
	})
	require.NoError(t, err, "a round on a literal versioned ID signs with the share stored under it")

	events := keyUseEvents(rec, "k")
	require.Len(t, events, 1)
	assert.Equal(t, audit.OutcomeAllow, events[0].Outcome)
	assert.Equal(t, "2", events[0].Details["version"])
}

// TestFrostSignRound_AdmitsOnTheCallerTenantsKey pins the tenant-scoped
// admission: two tenants hold a FROST key with the same ID, and a sign round
// is charged to the caller tenant's key only.
func TestFrostSignRound_AdmitsOnTheCallerTenantsKey(t *testing.T) {
	svc := setupFrostService(t)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	ctxA, ctxB := ctxFor("tenant-a"), ctxFor("tenant-b")

	generate := func(ctx context.Context) []FrostParticipantPackage {
		t.Helper()
		dealt, err := svc.FrostGenerateKey(ctx, &FrostGenerateKeyRequest{KeyID: "k", Threshold: 2, Total: 3, DealerMode: true})
		require.NoError(t, err)
		return dealt.Packages
	}
	signRound := func(ctx context.Context, packages []FrostParticipantPackage) {
		t.Helper()
		p1, p2 := packages[0], packages[1]
		frostImport(t, svc, ctx, "k", p2)
		n2, err := svc.FrostGenerateNonces(ctx, "k")
		require.NoError(t, err)
		frostImport(t, svc, ctx, "k", p1)
		n1, err := svc.FrostGenerateNonces(ctx, "k")
		require.NoError(t, err)
		_, err = svc.FrostSignRound(ctx, &FrostSignRoundRequest{
			KeyID: "k", Message: []byte("tenant scoped"), SessionID: n1.SessionID,
			HidingNonce: n1.Nonces.HidingNonce, BindingNonce: n1.Nonces.BindingNonce,
			HidingCommitment: n1.Commitments.HidingCommitment, BindingCommitment: n1.Commitments.BindingCommitment,
			Commitments: []*frost.Commitment{
				{ParticipantID: n1.ParticipantID, Commitments: n1.Commitments},
				{ParticipantID: n2.ParticipantID, Commitments: n2.Commitments},
			},
		})
		require.NoError(t, err)
	}
	uses := func(ctx context.Context) uint64 {
		t.Helper()
		got, err := svc.GetKeyMetadata(ctx, &transport.KeyManagementRequest{Backend: "frost", KeyID: "k"})
		require.NoError(t, err)
		if got.Metadata.UsageStats == nil {
			return 0
		}
		return got.Metadata.UsageStats.Uses
	}

	packagesA := generate(ctxA)
	frostImport(t, svc, ctxB, "k", generate(ctxB)[0])
	signRound(ctxA, packagesA)
	assert.Equal(t, uint64(1), uses(ctxA), "the sign round is charged to the caller tenant's key")
	assert.Zero(t, uses(ctxB), "another tenant's key with the same ID is not charged")

	signRound(ctxA, packagesA)
	assert.Equal(t, uint64(2), uses(ctxA))
	assert.Zero(t, uses(ctxB))
}
