package xkms_test

import (
	"reflect"
	"testing"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// consumerResolver is a resolver written outside the SDK, as go-quicbaas
// writes one: it names only SDK types and answers from the SDK's static
// resolver.
type consumerResolver struct {
	static xkms.TPMPolicyBindingResolver
}

func (c consumerResolver) PolicyIndex(scope, name string) (xkms.TPMPolicyIndexInfo, error) {
	return c.static.PolicyIndex(scope, name)
}

func (c consumerResolver) Approvals(scope, name string) ([]*xkms.TPMPolicyBranchApproval, error) {
	return c.static.Approvals(scope, name)
}

// TestTPMPolicyBindingResolver_OutsideTheSDK proves a consumer of sdk/go can
// build a .tpmpolicy binding record, the static resolver from it, and its own
// PolicyBindingResolver, through the SDK's exports alone.
func TestTPMPolicyBindingResolver_OutsideTheSDK(t *testing.T) {
	record, err := (&xkms.TPMPolicyBindingRecord{
		Scope:   "system",
		Policy:  "boot",
		Index:   0x01500020,
		HashAlg: 0x000B,
	}).MarshalBinary()
	require.NoError(t, err)

	static, err := xkms.NewTPMStaticPolicyResolver(record)
	require.NoError(t, err)
	var resolver xkms.TPMPolicyBindingResolver = consumerResolver{static: static}

	info, err := resolver.PolicyIndex("system", "boot")
	require.NoError(t, err)
	assert.EqualValues(t, 0x01500020, info.Index)
	assert.EqualValues(t, 0x000B, info.HashAlg)

	_, err = resolver.Approvals("system", "boot")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyRevoked)
	_, err = resolver.PolicyIndex("system", "other")
	assert.ErrorIs(t, err, xkms.ErrTPMPolicyUnbound)
}

// A PCR policy changes only through a signed CoRIM, so the SDK service
// offers no entry point that captures and signs live PCR values: the
// UpdatePolicy docs/SPEC.md names is kept in its signed form only, taking
// the branch and the signed CoRIM as UpdateBranch does.
func TestTPMPolicyService_NoLiveCaptureUpdate(t *testing.T) {
	svc := reflect.TypeOf((*xkms.TPMPolicyService)(nil))
	update, ok := svc.MethodByName("UpdatePolicy")
	require.True(t, ok, "TPMPolicyService keeps the SPEC's UpdatePolicy in its signed form")
	branch, ok := svc.MethodByName("UpdateBranch")
	require.True(t, ok)
	assert.Equal(t, branch.Type, update.Type, "UpdatePolicy takes the branch and signed CoRIM, never only a name")
	_, ok = svc.MethodByName("UpdateBranch")
	assert.True(t, ok, "TPMPolicyService updates a PCR branch from a signed CoRIM")
	_, ok = svc.MethodByName("ReapprovePolicy")
	assert.True(t, ok, "TPMPolicyService re-approves a policy with no PCR condition")
}
