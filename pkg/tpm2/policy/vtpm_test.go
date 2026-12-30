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

package policy

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/google/go-tpm/tpm2"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/vtpm"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests run the real swtpm binary, a declared test dependency of
// `make test`. They never open the in-process simulator: it is a process-wide
// singleton, and a vTPM is by definition a second TPM. The "physical" TPM
// here is a swtpm of its own, started for the pseudo-tenant
// "system-physical" by a separate supervisor.

// physicalTenant names the swtpm standing in for the physical TPM.
const physicalTenant = "system-physical"

// fixedStateKey is the state key of the swtpm standing in for the physical
// TPM.
type fixedStateKey []byte

// StateKey returns the fixed key.
func (k fixedStateKey) StateKey(string) ([]byte, error) { return k, nil }

// shortDir returns a temporary directory with a short path: Unix socket
// paths are limited to about 108 bytes, which t.TempDir() can exceed.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tpmpolicy")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	return dir
}

// newSWTPMFixture starts a swtpm as the physical TPM, provisions it, and
// builds a Service over it whose vTPMs run under their own supervisor.
func newSWTPMFixture(t *testing.T) *fixture {
	t.Helper()
	manager, err := vtpm.NewManager(vtpm.Config{StateDir: t.TempDir(), RunDir: shortDir(t), Logger: quietLogger},
		fixedStateKey(bytes.Repeat([]byte{0x5a}, vtpm.StateKeySize)))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	require.NoError(t, manager.Start(context.Background(), physicalTenant))
	socket, err := manager.Transport(physicalTenant)
	require.NoError(t, err)
	conn := socket
	t.Cleanup(func() { require.NoError(t, conn.Close()) })

	keys := memoryBlobs(t)
	cfg := pkgtpm2.DefaultConfig
	cfg.UseSimulator = false
	tpm := provisionedTPM(t, &pkgtpm2.Params{Config: &cfg, Backend: keys, Logger: quietLogger, Transport: conn})
	return newFixture(t, tpm, keys, &vtpm.Config{StateDir: t.TempDir(), RunDir: shortDir(t), Logger: quietLogger})
}

// TestService_VTPMMode proves a vtpm tenant's objects live in a vTPM of its
// own that survives a stop and start -- and a service restart -- with the
// same state key, and that the key is sealed in the system scope under the
// vtpm-state policy.
func TestService_VTPMMode(t *testing.T) {
	f := newSWTPMFixture(t)

	require.NoError(t, f.svc.SetMode(f.ctx, "acme", ModeVTPM, nil))
	status := f.svc.VTPMStatus("acme")
	assert.True(t, status.Running)
	mode, err := f.svc.Mode(f.ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, ModeVTPM, mode)

	st := f.scopeTPM("acme")
	f.closeScopeTPM(st)
	assert.NotSame(t, f.tpm, st.TPM, "a vtpm tenant's objects are not on the physical TPM")

	statePolicy, err := f.svc.Policy(f.ctx, "", VTPMStatePolicy)
	require.NoError(t, err)
	require.Len(t, statePolicy.Branches, 1)
	assert.Equal(t, []Condition{{
		Type:      ConditionPCR,
		Bank:      pkgtpm2.PCRBankSHA256,
		PCRs:      []uint(pkgtpm2.DefaultPlatformPCRs()),
		PCRValues: statePolicy.Branches[0].Conditions[0].PCRValues,
		PCRDigest: statePolicy.Branches[0].Conditions[0].PCRDigest,
	}}, statePolicy.Branches[0].Conditions)
	assert.NotEmpty(t, statePolicy.Description)
	objects, err := f.svc.ObjectsOf(f.ctx, "", VTPMStatePolicy)
	require.NoError(t, err)
	assert.Equal(t, []string{"sealed/vtpm-state-acme"}, objects)

	f.createPolicy("acme", "boot")
	key := f.createKey("acme", "signer", "boot", nil)
	require.NoError(t, f.sign("acme", key))
	stateKey, err := f.svc.StateKey("acme")
	require.NoError(t, err)
	assert.Len(t, stateKey, vtpm.StateKeySize)

	require.NoError(t, f.svc.StopVTPM(f.ctx, "acme"))
	assert.False(t, f.svc.VTPMStatus("acme").Running)
	require.NoError(t, f.svc.StartVTPM(f.ctx, "acme"))
	assert.True(t, f.svc.VTPMStatus("acme").Running)
	require.NoError(t, f.svc.StartVTPM(f.ctx, "acme"), "starting a running vTPM is a no-op")
	require.NoError(t, f.sign("acme", key), "the key survives the vTPM restart")
	again, err := f.svc.StateKey("acme")
	require.NoError(t, err)
	assert.Equal(t, stateKey, again)

	// A new process has no cached state key: it unseals it from the system
	// scope, and the vTPM's saved state opens with it.
	f.restart()
	unsealed, err := f.svc.StateKey("acme")
	require.NoError(t, err)
	assert.Equal(t, stateKey, unsealed)
	require.NoError(t, f.sign("acme", key))

	// A vtpm tenant with objects cannot change mode; the vTPM keeps its
	// state key when an empty tenant leaves and returns to vtpm mode.
	var inUse *ScopeInUseError
	require.ErrorAs(t, f.svc.SetMode(f.ctx, "acme", ModeShared, nil), &inUse)
	require.NoError(t, f.svc.SetMode(f.ctx, "globex", ModeVTPM, nil))
	globexKey, err := f.svc.StateKey("globex")
	require.NoError(t, err)
	require.NoError(t, f.svc.SetMode(f.ctx, "globex", ModeShared, nil))
	assert.False(t, f.svc.VTPMStatus("globex").Running, "leaving vtpm mode stops the vTPM")
	require.NoError(t, f.svc.SetMode(f.ctx, "globex", ModeVTPM, nil))
	resumed, err := f.svc.StateKey("globex")
	require.NoError(t, err)
	assert.Equal(t, globexKey, resumed)
	f.createPolicy("globex", "boot")

	require.ErrorIs(t, f.svc.StopVTPM(f.ctx, "initech"), ErrNotVTPMMode)
	require.ErrorIs(t, f.svc.StartVTPM(f.ctx, "initech"), ErrNotVTPMMode)
}

// TestService_VTPMStartRefusesAHostBootOutsideTheStatePolicy proves a host
// that booted outside the vtpm-state policy cannot start a vTPM: the state
// key does not unseal, and the start fails with a typed error.
func TestService_VTPMStartRefusesAHostBootOutsideTheStatePolicy(t *testing.T) {
	f := newSWTPMFixture(t)
	require.NoError(t, f.svc.SetMode(f.ctx, "acme", ModeVTPM, nil))
	require.NoError(t, f.svc.StopVTPM(f.ctx, "acme"))

	// The host boots outside the policy: a platform PCR differs, and the
	// node starts again with no cached state key.
	pcr := pkgtpm2.DefaultPlatformPCRs()[0]
	_, err := tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(pcr), Auth: tpm2.PasswordAuth(nil)},
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{
			HashAlg: tpm2.TPMAlgSHA256,
			Digest:  bytes.Repeat([]byte{0xb0}, 32),
		}}},
	}.Execute(f.tpm.Transport())
	require.NoError(t, err)
	f.restart()

	err = f.svc.StartVTPM(f.ctx, "acme")
	var secretsErr *SecretsError
	require.ErrorAs(t, err, &secretsErr, "a start outside the policy must fail with a typed error")
	assert.Equal(t, "acme", secretsErr.Scope)
	assert.False(t, f.svc.VTPMStatus("acme").Running)

	// The vTPM's own state key is refused too (the system scope's secrets
	// and the vtpm-state policy are both bound to the boot), so the Manager
	// can never start the vTPM on this boot.
	_, err = f.svc.StateKey("acme")
	require.ErrorAs(t, err, &secretsErr)
	manager, err := vtpm.NewManager(vtpm.Config{StateDir: t.TempDir(), RunDir: shortDir(t), Logger: quietLogger}, f.svc)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	var keyErr *vtpm.StateKeyError
	require.ErrorAs(t, manager.Start(f.ctx, "acme"), &keyErr)
	assert.Equal(t, "acme", keyErr.Tenant)
	assert.False(t, manager.Status("acme").Running)
}

// TestService_InstanceStateKeyIsSealedUnderVTPMState proves a named
// instance's state key is a random AES-256 key sealed under vtpm-state,
// unsealed again after a restart, and starts the instance.
func TestService_InstanceStateKeyIsSealedUnderVTPMState(t *testing.T) {
	f := newSWTPMFixture(t)
	require.ErrorIs(t, f.svc.EnsureInstanceStateKey(f.ctx, "a/b", nil), vtpm.ErrInvalidTenant)
	require.ErrorIs(t, f.svc.EnsureInstanceStateKey(f.ctx, "", nil), vtpm.ErrInvalidTenant)

	require.NoError(t, f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil))
	stateKey, err := f.svc.StateKey(vtpm.InstanceID("vm1"))
	require.NoError(t, err)
	assert.Len(t, stateKey, vtpm.StateKeySize)
	require.NoError(t, f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil), "an existing key is kept")
	objects, err := f.svc.ObjectsOf(f.ctx, "", VTPMStatePolicy)
	require.NoError(t, err)
	assert.Contains(t, objects, "sealed/vtpm-instance-state-vm1")

	f.restart()
	unsealed, err := f.svc.StateKey(vtpm.InstanceID("vm1"))
	require.NoError(t, err)
	assert.Equal(t, stateKey, unsealed, "the key survives a restart, so the instance's state still opens")

	if os.Geteuid() != 0 {
		t.Log("an instance runs as its own user, which only root can switch to: the start is not exercised")
		return
	}
	manager, err := vtpm.NewManager(vtpm.Config{StateDir: t.TempDir(), RunDir: shortDir(t), Logger: quietLogger}, f.svc)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	nobody := &vtpm.Credential{UID: 65534, GID: 65534}
	require.NoError(t, manager.StartInstance(f.ctx, vtpm.InstanceSpec{Name: "vm1", Mode: vtpm.ModeServer, RunAs: nobody}))
	assert.True(t, manager.InstanceStatus("vm1").Running)
	require.NoError(t, manager.StopInstance("vm1"))
}

// TestService_InstanceStateKeyIsUnsealedAtEveryStart proves a named
// instance's key is never served from a cache: once the host leaves the
// vtpm-state policy, the same running service refuses the key.
func TestService_InstanceStateKeyIsUnsealedAtEveryStart(t *testing.T) {
	f := newSWTPMFixture(t)
	require.NoError(t, f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil))
	_, err := f.svc.StateKey(vtpm.InstanceID("vm1"))
	require.NoError(t, err)

	// An instance runs as its own user, which only root can switch to.
	var manager *vtpm.Manager
	nobody := &vtpm.Credential{UID: 65534, GID: 65534}
	spec := vtpm.InstanceSpec{Name: "vm1", Mode: vtpm.ModeServer, RunAs: nobody}
	if os.Geteuid() == 0 {
		manager, err = vtpm.NewManager(vtpm.Config{StateDir: t.TempDir(), RunDir: shortDir(t), Logger: quietLogger}, f.svc)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, manager.Close()) })
		require.NoError(t, manager.StartInstance(f.ctx, spec), "the instance starts on an allowed boot")
		require.NoError(t, manager.StopInstance("vm1"))
	}

	pcr := pkgtpm2.DefaultPlatformPCRs()[0]
	_, err = tpm2.PCRExtend{
		PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(pcr), Auth: tpm2.PasswordAuth(nil)},
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{
			HashAlg: tpm2.TPMAlgSHA256,
			Digest:  bytes.Repeat([]byte{0xb1}, 32),
		}}},
	}.Execute(f.tpm.Transport())
	require.NoError(t, err)

	_, err = f.svc.StateKey(vtpm.InstanceID("vm1"))
	var secretsErr *SecretsError
	require.ErrorAs(t, err, &secretsErr, "a key unsealed before the policy failed must not be served again")

	if manager == nil {
		t.Log("not root: the named instance's start on the disallowed boot is not exercised")
		return
	}
	// The provisioned instance's next start, on the boot outside the
	// policy, is refused with the typed policy failure and leaves it
	// stopped.
	err = manager.StartInstance(f.ctx, spec)
	var keyErr *vtpm.StateKeyError
	require.ErrorAs(t, err, &keyErr)
	assert.Equal(t, vtpm.InstanceID("vm1"), keyErr.Tenant)
	require.ErrorAs(t, err, &secretsErr)
	assert.False(t, manager.InstanceStatus("vm1").Running)
}

// TestService_SealStateKeyClearsItsCopies proves a seal leaves no copy of
// the state key in the attributes it was sealed from, and that a refused seal
// clears the key too.
func TestService_SealStateKeyClearsItsCopies(t *testing.T) {
	f := newSWTPMFixture(t)
	// The vtpm-state policy exists once an instance has a key.
	require.NoError(t, f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil))
	id := vtpm.InstanceID("vm2")
	key := bytes.Repeat([]byte{0x42}, vtpm.StateKeySize)
	sealed := bytes.Clone(key)

	attrs := f.svc.stateKeyAttrs(id, key)
	authPolicy, err := f.svc.sealStateKey(id, attrs, key)
	require.NoError(t, err)
	assert.NotEmpty(t, authPolicy)
	assert.NotContains(t, string(attrs.SealData.Bytes()), string(sealed[:4]), "the attributes' copy is cleared")
	assert.Equal(t, sealed, key, "a sealed key stays the caller's")
	unsealed, err := f.svc.StateKey(id)
	require.NoError(t, err)
	assert.Equal(t, sealed, unsealed, "the object holds the key itself")

	attrs = f.svc.stateKeyAttrs(id, key)
	_, err = f.svc.sealStateKey(id, attrs, key)
	var secretsErr *SecretsError
	require.ErrorAs(t, err, &secretsErr, "an existing key is not written over")
	assert.NotContains(t, string(attrs.SealData.Bytes()), string(sealed[:4]), "the attributes' copy is cleared")
	assert.Equal(t, make([]byte, vtpm.StateKeySize), key, "the refused key is cleared")
}

// TestService_CachedStateKeyIsNeverHandedOut proves a caller that clears the
// tenant state key it was given does not change the one the next start gets,
// whether that call unsealed the key or found it cached.
func TestService_CachedStateKeyIsNeverHandedOut(t *testing.T) {
	f := newSWTPMFixture(t)
	require.NoError(t, f.svc.SetMode(f.ctx, "acme", ModeVTPM, nil))
	first, err := f.svc.StateKey("acme")
	require.NoError(t, err)
	want := bytes.Clone(first)
	f.restart()
	for range 3 {
		key, err := f.svc.StateKey("acme")
		require.NoError(t, err)
		assert.Equal(t, want, key)
		clear(key)
	}
}

// TestService_InstanceStateKeyUnderAnotherPolicyIsNotAdopted proves an
// object a system-scope caller sealed at an instance's state-key name, under
// a policy other than vtpm-state, is neither adopted as the instance's key
// nor unsealed for it.
func TestService_InstanceStateKeyUnderAnotherPolicyIsNotAdopted(t *testing.T) {
	f := newSWTPMFixture(t)
	f.createPolicy("", "other")
	st := f.scopeTPM("")
	attrs := &types.KeyAttributes{
		CN:            instanceStateKeyCNPrefix + "vm1",
		KeyType:       types.KeyTypeHMAC,
		Parent:        st.Parent,
		SealData:      types.NewSealData(bytes.Repeat([]byte{0x42}, vtpm.StateKeySize)),
		StoreType:     types.StoreTPM2,
		TPMPolicy:     "other",
		TPMAttributes: &types.TPMAttributes{Hierarchy: tpm2.TPMRHOwner},
	}
	_, err := st.TPM.SealKey(attrs, st.Keys, false)
	require.NoError(t, err)
	f.closeScopeTPM(st)

	err = f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil)
	require.ErrorIs(t, err, ErrStateKeyPolicyMismatch)
	objects, err := f.svc.ObjectsOf(f.ctx, "", VTPMStatePolicy)
	require.NoError(t, err)
	assert.NotContains(t, objects, "sealed/vtpm-instance-state-vm1", "the object is not adopted")

	_, err = f.svc.StateKey(vtpm.InstanceID("vm1"))
	require.ErrorIs(t, err, ErrStateKeyPolicyMismatch, "nor unsealed as the instance's key")
}

// TestService_InstanceStateKeyRetryReconcilesAPartialKey proves a retried
// EnsureInstanceStateKey restores a missing assignment without replacing the
// key, and seals a fresh key when no blob of it exists.
func TestService_InstanceStateKeyRetryReconcilesAPartialKey(t *testing.T) {
	f := newSWTPMFixture(t)
	id := vtpm.InstanceID("vm1")
	object := "sealed/vtpm-instance-state-vm1"
	require.NoError(t, f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil))
	key, err := f.svc.StateKey(id)
	require.NoError(t, err)

	// The assignment was never written.
	require.NoError(t, f.svc.registry.Unassign(f.ctx, "", ObjectID(ObjectSealed, f.svc.stateKeyAttrs(id, nil).CN)))
	objects, err := f.svc.ObjectsOf(f.ctx, "", VTPMStatePolicy)
	require.NoError(t, err)
	require.NotContains(t, objects, object)
	require.NoError(t, f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil))
	objects, err = f.svc.ObjectsOf(f.ctx, "", VTPMStatePolicy)
	require.NoError(t, err)
	assert.Contains(t, objects, object, "the retry restores the assignment")
	kept, err := f.svc.StateKey(id)
	require.NoError(t, err)
	assert.Equal(t, key, kept, "the key that encrypts the saved state is kept")

	// No part of the sealed object exists.
	require.NoError(t, f.svc.keys.Delete(f.svc.stateKeyAttrs(id, nil)))
	_, err = f.svc.StateKey(id)
	require.Error(t, err)
	require.NoError(t, f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil))
	resealed, err := f.svc.StateKey(id)
	require.NoError(t, err, "the retry leaves a usable key")
	assert.Len(t, resealed, vtpm.StateKeySize)
}

// TestService_InstanceStateKeyWithoutItsBindingIsNeverReplaced proves a
// sealed key whose blobs survive but whose policy binding is lost is refused,
// not replaced: state may be encrypted under it.
func TestService_InstanceStateKeyWithoutItsBindingIsNeverReplaced(t *testing.T) {
	f := newSWTPMFixture(t)
	id := vtpm.InstanceID("vm1")
	require.NoError(t, f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil))
	attrs := f.svc.stateKeyAttrs(id, nil)
	private, err := f.svc.keys.Get(attrs, store.FSEXT_PRIVATE_BLOB)
	require.NoError(t, err)
	public, err := f.svc.keys.Get(attrs, store.FSEXT_PUBLIC_BLOB)
	require.NoError(t, err)

	// Only the policy file is lost.
	require.NoError(t, f.svc.keys.Delete(attrs))
	require.NoError(t, f.svc.keys.Save(attrs, private, store.FSEXT_PRIVATE_BLOB, false))
	require.NoError(t, f.svc.keys.Save(attrs, public, store.FSEXT_PUBLIC_BLOB, false))

	err = f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil)
	require.ErrorIs(t, err, ErrStateKeyUnbound)
	var secretsErr *SecretsError
	require.ErrorAs(t, err, &secretsErr)
	assert.Equal(t, id, secretsErr.Scope)
	kept, err := f.svc.keys.Get(attrs, store.FSEXT_PRIVATE_BLOB)
	require.NoError(t, err)
	assert.Equal(t, private, kept, "the sealed key is not replaced")
	_, err = f.svc.keys.Get(attrs, store.FSEXT_TPM_POLICY)
	assert.ErrorIs(t, err, store.ErrBlobNotFound, "nothing is resealed over it")
}

// TestService_InstanceIDIsNotATenantScope proves no tenant scope can take a
// named instance's ID, whose state key shares the tenant key namespace.
func TestService_InstanceIDIsNotATenantScope(t *testing.T) {
	f := newSWTPMFixture(t)
	require.NoError(t, f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil))
	for _, call := range map[string]func() error{
		"EnsureScope": func() error { _, err := f.svc.EnsureScope(f.ctx, vtpm.InstanceID("vm1"), nil); return err },
		"Mode":        func() error { _, err := f.svc.Mode(f.ctx, vtpm.InstanceID("vm1")); return err },
		"StartVTPM":   func() error { return f.svc.StartVTPM(f.ctx, vtpm.InstanceID("vm1")) },
	} {
		err := call()
		require.ErrorIs(t, err, ErrReservedScope)
		var invalid *InvalidTenantError
		require.ErrorAs(t, err, &invalid)
	}
	objects, err := f.svc.ObjectsOf(f.ctx, "", VTPMStatePolicy)
	require.NoError(t, err)
	assert.Contains(t, objects, "sealed/vtpm-instance-state-vm1", "the instance's key is untouched")

	for _, tenant := range []string{"_instance-vm1", "_generations", "instance-vm1"} {
		name, err := scopeName(tenant)
		require.NoError(t, err, "%q is a valid tenant scope; only IDs no tenant can take are reserved", tenant)
		assert.Equal(t, tenant, name)
	}
}

// TestService_InstanceStateKeyWithSomeBlobsIsNeverReplaced proves a sealed
// key only part of whose blobs exist is refused with ErrStateKeyIncomplete,
// and nothing is sealed over what is left: the missing part may have been
// lost, and state may be encrypted under the key.
func TestService_InstanceStateKeyWithSomeBlobsIsNeverReplaced(t *testing.T) {
	f := newSWTPMFixture(t)
	id := vtpm.InstanceID("vm1")
	require.NoError(t, f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil))
	attrs := f.svc.stateKeyAttrs(id, nil)
	private, err := f.svc.keys.Get(attrs, store.FSEXT_PRIVATE_BLOB)
	require.NoError(t, err)

	// Only the private blob survives.
	require.NoError(t, f.svc.keys.Delete(attrs))
	require.NoError(t, f.svc.keys.Save(attrs, private, store.FSEXT_PRIVATE_BLOB, false))

	err = f.svc.EnsureInstanceStateKey(f.ctx, "vm1", nil)
	require.ErrorIs(t, err, ErrStateKeyIncomplete)
	var secretsErr *SecretsError
	require.ErrorAs(t, err, &secretsErr)
	assert.Equal(t, id, secretsErr.Scope)
	kept, err := f.svc.keys.Get(attrs, store.FSEXT_PRIVATE_BLOB)
	require.NoError(t, err)
	assert.Equal(t, private, kept, "the surviving blob is not replaced")
	_, err = f.svc.keys.Get(attrs, store.FSEXT_PUBLIC_BLOB)
	assert.ErrorIs(t, err, store.ErrBlobNotFound, "nothing is sealed over it")
}
