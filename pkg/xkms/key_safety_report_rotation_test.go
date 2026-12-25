package xkms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// A key whose exhausted version was rotated away is reported by its committed
// version, as GetKeyMetadata reports it, even when the rotation's policy
// update was lost: SafetyCheck and SafetyReport show no warning for it.
func TestSafetyReports_RotatedKeyIsReportedByTheCommittedVersion(t *testing.T) {
	svc := keyManagementService(t)
	ctx := ctxFor("")
	_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 1})
	require.NoError(t, err)
	_, err = svc.Encrypt(ctx, &transport.EncryptRequest{Backend: "software", KeyID: "aead", Plaintext: []byte("x")})
	require.NoError(t, err)

	// The rotation commits version 2, but its policy update is lost.
	store := svc.keyPolicies.load()
	svc.SetKeyPolicyStore(nil)
	_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)

	md, err := svc.GetKeyMetadata(ctx, keyRequest("aead"))
	require.NoError(t, err)
	require.NotNil(t, md.Metadata.UsageStats)
	require.Zero(t, md.Metadata.UsageStats.SafetyOperations, "the metadata reports the committed version")

	check, err := svc.SafetyCheck(ctx, &transport.SafetyCheckRequest{})
	require.NoError(t, err)
	for _, w := range check.Warnings {
		assert.NotEqual(t, "software/aead", w.Path, "the rotated key is flagged: %+v", w)
	}

	report, err := svc.SafetyReport(ctx, &transport.SafetyReportRequest{Format: "json"})
	require.NoError(t, err)
	assert.Zero(t, report.KeysAtWarning+report.KeysAtCritical)
	for _, it := range report.AllItems {
		if it.Path == "software/aead" {
			assert.Zero(t, it.OperationsUsed)
			assert.Empty(t, it.Status, "no warning level")
		}
	}
}
