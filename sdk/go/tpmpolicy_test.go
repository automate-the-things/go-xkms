package xkms

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sdkBindingRecord returns a binding record of system/boot written while the
// policy was revoked: it names the policy's NV index and carries no approvals.
func sdkBindingRecord(t *testing.T) []byte {
	t.Helper()
	record, err := (&store.TPMPolicyBinding{
		Scope:   "system",
		Policy:  "boot",
		Index:   0x01500020,
		HashAlg: 0x000B,
	}).MarshalBinary()
	require.NoError(t, err)
	return record
}

// TestNewTPMStaticPolicyResolver proves the SDK's static resolver answers
// from a binding record and classifies with the SDK's own errors.
func TestNewTPMStaticPolicyResolver(t *testing.T) {
	r, err := NewTPMStaticPolicyResolver(sdkBindingRecord(t))
	require.NoError(t, err)
	var resolver TPMPolicyBindingResolver = r

	info, err := resolver.PolicyIndex("system", "boot")
	require.NoError(t, err)
	assert.EqualValues(t, 0x01500020, info.Index)

	_, err = resolver.Approvals("system", "boot")
	assert.ErrorIs(t, err, ErrTPMPolicyRevoked, "a record without approvals authorizes nothing")
	_, err = resolver.Approvals("system", "other")
	assert.ErrorIs(t, err, ErrTPMPolicyUnbound)
}

// TestNewTPMStaticPolicyResolver_Refusals proves a record that does not
// decode is refused as a TPMPolicyBindingFormatError.
func TestNewTPMStaticPolicyResolver_Refusals(t *testing.T) {
	_, err := NewTPMStaticPolicyResolver([]byte("not a binding record"))
	var formatErr *TPMPolicyBindingFormatError
	assert.ErrorAs(t, err, &formatErr)

	record := sdkBindingRecord(t)
	_, err = NewTPMStaticPolicyResolver(record[:len(record)-1])
	assert.ErrorAs(t, err, &formatErr, "a truncated record")
}

// storedPolicyRecord is a policy record in the registry's stored form.
type storedPolicyRecord struct {
	ID     uint64           `json:"id"`
	Key    string           `json:"key"`
	Policy tpmpolicy.Policy `json:"policy"`
}

// EntityID returns the record's ID.
func (r *storedPolicyRecord) EntityID() uint64 { return r.ID }

// SetEntityID sets the record's ID.
func (r *storedPolicyRecord) SetEntityID(id uint64) { r.ID = id }

// TestTPMPolicyRegistry_RefusesAMisplacedRecord proves the refusal of a record
// that holds another policy is found as the SDK's TPMPolicyStoredPolicyError.
func TestTPMPolicyRegistry_RefusesAMisplacedRecord(t *testing.T) {
	ctx := context.Background()
	daos := testutil.NewMemoryDAOFactory()
	registry, err := NewTPMPolicyRegistry(daos, 0)
	require.NoError(t, err)
	records, err := dao.New(daos, tpmpolicy.DatabaseName, "tpm_policies",
		func() *storedPolicyRecord { return &storedPolicyRecord{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Key")))
	require.NoError(t, err)
	require.NoError(t, records.Save(ctx, &storedPolicyRecord{
		Key:    "0/acme/boot",
		Policy: tpmpolicy.Policy{Name: "other"},
	}))

	_, err = registry.Policy(ctx, "acme", "boot")
	var stored *TPMPolicyStoredPolicyError
	require.ErrorAs(t, err, &stored)
	assert.Equal(t, "acme", stored.Scope)
	assert.Equal(t, "boot", stored.Policy)
}
