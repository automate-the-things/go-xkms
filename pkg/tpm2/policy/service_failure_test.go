//go:build tpm_simulator

package policy

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/vtpm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newFailingVTPMFixture returns a simulator-backed fixture whose vTPM
// manager runs a fake swtpm that exits at once.
func newFailingVTPMFixture(t *testing.T) *fixture {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "fake-swtpm")
	require.NoError(t, os.WriteFile(binary, []byte("#!/bin/sh\nexit 3\n"), 0o700))

	keys := memoryBlobs(t)
	cfg := pkgtpm2.DefaultConfig
	cfg.UseSimulator = true
	tpm := provisionedTPM(t, &pkgtpm2.Params{Config: &cfg, Backend: keys, Logger: quietLogger})
	return newFixture(t, tpm, keys, &vtpm.Config{Binary: binary, StateDir: t.TempDir(), RunDir: shortDir(t), Logger: quietLogger})
}

// newServiceOverFailingStore returns a service with f's TPM and keys over a
// registry whose entity keys fail once the returned store is armed.
func newServiceOverFailingStore(t *testing.T, f *fixture, entity string) (*Service, *entityFailingStore) {
	t.Helper()
	store := &entityFailingStore{AtomicKVStore: qrdbsdk.NewMemoryKVStore(), entity: entity, ops: map[string]bool{}}
	registry, err := NewRegistry(dao.NewStoreFactory(store), 0)
	require.NoError(t, err)
	cfg := f.cfg
	cfg.Registry = registry
	svc, err := NewService(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, svc.Close()) })
	return svc, store
}

// TestService_VTPMThatCannotStartLeavesTheTenantOutOfVTPMMode proves a node
// whose swtpm will not start reports a *VTPMError and records no vtpm scope,
// so the tenant is not left pointing at a vTPM that does not exist.
func TestService_VTPMThatCannotStartLeavesTheTenantOutOfVTPMMode(t *testing.T) {
	f := newFailingVTPMFixture(t)

	err := f.svc.SetMode(f.ctx, "acme", ModeVTPM, nil)
	var vtpmErr *VTPMError
	require.ErrorAs(t, err, &vtpmErr)
	assert.Equal(t, "acme", vtpmErr.Tenant)
	assert.Equal(t, "start", vtpmErr.Op)
	assert.ErrorIs(t, err, vtpm.ErrNotRunning)
	assert.False(t, f.svc.VTPMStatus("acme").Running)

	mode, err := f.svc.Mode(f.ctx, "acme")
	require.NoError(t, err)
	assert.NotEqual(t, ModeVTPM, mode)
	assert.ErrorIs(t, f.svc.StartVTPM(f.ctx, "acme"), ErrNotVTPMMode)
}

// TestService_ReportsAScopeReadFailureInsteadOfAssumingTheDefaultMode proves
// a scope the registry cannot read is a *StoreError, never mistaken for an
// absent scope and its default mode.
func TestService_ReportsAScopeReadFailureInsteadOfAssumingTheDefaultMode(t *testing.T) {
	svc, store := newServiceOverFailingStore(t, newFailingVTPMFixture(t), scopeEntityType)
	store.arm("get")

	ctx := context.Background()
	ops := map[string]func() error{
		"mode":          func() error { _, err := svc.Mode(ctx, "acme"); return err },
		"set mode":      func() error { return svc.SetMode(ctx, "acme", ModeVTPM, nil) },
		"start vtpm":    func() error { return svc.StartVTPM(ctx, "acme") },
		"stop vtpm":     func() error { return svc.StopVTPM(ctx, "acme") },
		"list policies": func() error { _, err := svc.ListPolicies(ctx, "acme"); return err },
		"policy":        func() error { _, err := svc.Policy(ctx, "acme", "boot"); return err },
		"assign":        func() error { return svc.Assign(ctx, "acme", ObjectKey, "signer", "boot", nil) },
		"unassign":      func() error { return svc.Unassign(ctx, "acme", ObjectKey, "signer") },
		"unassignment":  func() error { _, err := svc.Unassignment(ctx, "acme", ObjectKey, "signer"); return err },
		"policy of":     func() error { _, err := svc.PolicyOf(ctx, "acme", ObjectKey, "signer"); return err },
		"objects of":    func() error { _, err := svc.ObjectsOf(ctx, "acme", "boot"); return err },
	}
	for name, run := range ops {
		t.Run(name, func(t *testing.T) {
			requireStoreOp(t, run(), "get")
		})
	}
}

// TestService_ReportsPolicyChangesItCannotStore proves a policy change the
// registry refuses is reported and leaves the stored policy as it was; in
// particular a revocation that is not stored does not move the counter.
func TestService_ReportsPolicyChangesItCannotStore(t *testing.T) {
	svc, store := newServiceOverFailingStore(t, newSimFixture(t), policyEntityType)
	ctx := context.Background()
	request := CreatePolicyRequest{Name: "boot", Branches: []Branch{PCRBranch("sha256", testPCR)}}
	created, err := svc.CreatePolicy(ctx, "acme", request)
	require.NoError(t, err)
	require.True(t, created.approved())
	store.arm("put")

	_, err = svc.RevokePolicy(ctx, "acme", "boot")
	requireStoreOp(t, err, "put")
	_, err = svc.SetDescription(ctx, "acme", "boot", "boot chain")
	requireStoreOp(t, err, "put")
	requireStoreOp(t, svc.SetAutoUnseal(ctx, "acme", "boot", true), "put")

	stored, err := svc.Policy(ctx, "acme", "boot")
	require.NoError(t, err)
	assert.True(t, stored.approved(), "an unstored revocation leaves the policy approved")
	assert.Equal(t, created.Description, stored.Description)
	assert.False(t, stored.AutoUnseal)
}

// newServiceOverFailingBlobs returns a service with f's TPM whose tenant key
// store fails once the returned store is armed.
func newServiceOverFailingBlobs(t *testing.T, f *fixture) (*Service, *entityFailingStore) {
	t.Helper()
	failing := &entityFailingStore{AtomicKVStore: qrdbsdk.NewMemoryKVStore(), entity: "tpm_blobs", ops: map[string]bool{}}
	blobs, err := store.NewBlobStore(quietLogger, dao.NewStoreFactory(failing))
	require.NoError(t, err)
	f.cfg.TenantKeys = blobs
	f.restart()
	return f.svc, failing
}

// requireUsableScope proves tenant's scope signs policies on f's TPM.
func requireUsableScope(t *testing.T, f *fixture, tenant string) {
	t.Helper()
	f.createPolicy(tenant, "boot")
	check, err := f.svc.VerifyPolicy(f.ctx, tenant, "boot")
	require.NoError(t, err)
	assert.True(t, check.Approved)
}

// TestSetMode_RetryAfterTeardownFailure proves a mode change that failed part
// way is finished by the next one: the first deletes the counter and fails on
// the authority's blob, and the second, in the same process or after a
// restart, and to the new mode or back to the old one, succeeds. Until then
// the scope's TPM cannot be opened.
func TestSetMode_RetryAfterTeardownFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restart bool
		retry   Mode
	}{
		{"to the new mode", false, ModeNone},
		{"to the new mode after a restart", true, ModeNone},
		{"back to the old mode", false, ModeShared},
		{"back to the old mode after a restart", true, ModeShared},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSimFixture(t)
			_, blobs := newServiceOverFailingBlobs(t, f)
			created, err := f.svc.EnsureScope(f.ctx, "acme", nil)
			require.NoError(t, err)

			blobs.arm("delete")
			require.ErrorIs(t, f.svc.SetMode(f.ctx, "acme", ModeNone, nil), errStoreDown)
			blobs.disarm("delete")
			_, err = f.tpm.NVIndexName(tpm2.TPMHandle(created.Counter))
			require.ErrorIs(t, err, tpm2.TPMRCHandle, "the failed change had already removed the counter")
			if tc.restart {
				f.restart()
			}
			_, err = f.svc.ScopeTPM(f.ctx, "acme")
			require.ErrorIs(t, err, errModeChangeUnfinished)
			_, err = f.svc.EnsureScope(f.ctx, "acme", nil)
			require.ErrorIs(t, err, errModeChangeUnfinished)

			require.NoError(t, f.svc.SetMode(f.ctx, "acme", tc.retry, nil))
			mode, err := f.svc.Mode(f.ctx, "acme")
			require.NoError(t, err)
			assert.Equal(t, tc.retry, mode)
			require.NoError(t, f.svc.SetMode(f.ctx, "acme", ModeShared, nil))
			requireUsableScope(t, f, "acme")
		})
	}
}

// TestSetMode_RetryAfterLeavingVTPMFails proves a change away from the vtpm
// mode that failed part way is finished by the next one, in the same process
// or after a restart: until then every use of the scope's vTPM is refused, the
// new mode stops the vTPM, and the old one resumes it with its state key.
func TestSetMode_RetryAfterLeavingVTPMFails(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restart bool
		retry   Mode
	}{
		{"to the new mode", false, ModeShared},
		{"to the new mode after a restart", true, ModeShared},
		{"back to the old mode", false, ModeVTPM},
		{"back to the old mode after a restart", true, ModeVTPM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSWTPMFixture(t)
			_, blobs := newServiceOverFailingBlobs(t, f)
			require.NoError(t, f.svc.SetMode(f.ctx, "acme", ModeVTPM, nil))
			stateKey, err := f.svc.StateKey("acme")
			require.NoError(t, err)

			blobs.arm("delete")
			require.ErrorIs(t, f.svc.SetMode(f.ctx, "acme", ModeShared, nil), errStoreDown)
			blobs.disarm("delete")
			if tc.restart {
				f.restart()
			}
			for name, use := range map[string]func() error{
				"EnsureScope": func() error { _, err := f.svc.EnsureScope(f.ctx, "acme", nil); return err },
				"ScopeTPM":    func() error { _, err := f.svc.ScopeTPM(f.ctx, "acme"); return err },
				"StartVTPM":   func() error { return f.svc.StartVTPM(f.ctx, "acme") },
				"CreatePolicy": func() error {
					_, err := f.svc.CreatePolicy(f.ctx, "acme", CreatePolicyRequest{Name: "boot", Branches: []Branch{PCRBranch("sha256", testPCR)}})
					return err
				},
				"VerifyPolicy":    func() error { _, err := f.svc.VerifyPolicy(f.ctx, "acme", "boot"); return err },
				"DeletePolicy":    func() error { return f.svc.DeletePolicy(f.ctx, "acme", "boot", nil) },
				"RotateAuthority": func() error { _, err := f.svc.RotateAuthority(f.ctx, "acme"); return err },
			} {
				require.ErrorIs(t, use(), errModeChangeUnfinished, name)
			}

			require.NoError(t, f.svc.SetMode(f.ctx, "acme", tc.retry, nil))
			mode, err := f.svc.Mode(f.ctx, "acme")
			require.NoError(t, err)
			assert.Equal(t, tc.retry, mode)
			assert.Equal(t, tc.retry == ModeVTPM, f.svc.VTPMStatus("acme").Running)
			kept, err := f.svc.StateKey("acme")
			require.NoError(t, err)
			assert.Equal(t, stateKey, kept)
			requireUsableScope(t, f, "acme")
		})
	}
}

// TestAssign_RefusedWhileAModeChangeIsUnfinished proves a scope whose mode
// change failed part way takes no new assignment, so the change can still be
// repeated; its records can be read, and an assignment removed.
func TestAssign_RefusedWhileAModeChangeIsUnfinished(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restart bool
		retry   Mode
	}{
		{"to the new mode", false, ModeNone},
		{"back to the old mode after a restart", true, ModeShared},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSimFixture(t)
			_, blobs := newServiceOverFailingBlobs(t, f)
			_, err := f.svc.EnsureScope(f.ctx, "acme", nil)
			require.NoError(t, err)
			blobs.arm("delete")
			require.ErrorIs(t, f.svc.SetMode(f.ctx, "acme", ModeNone, nil), errStoreDown)
			blobs.disarm("delete")
			if tc.restart {
				f.restart()
			}

			err = f.svc.Assign(f.ctx, "acme", ObjectKey, "signer", "", nil)
			assert.ErrorIs(t, err, errModeChangeUnfinished)
			var tpmErr *TPMError
			assert.ErrorAs(t, err, &tpmErr)
			require.NoError(t, f.svc.SetMode(f.ctx, "acme", tc.retry, nil), "no assignment blocks the retry")

			require.NoError(t, f.svc.SetMode(f.ctx, "acme", ModeShared, nil))
			require.NoError(t, f.svc.Assign(f.ctx, "acme", ObjectKey, "signer", "", nil))
			requireUsableScope(t, f, "acme")
		})
	}
}

// TestUnfinishedModeChange_RecordsStayReadable proves the calls that only
// read the records of a scope, and Unassign, work while its mode change is
// unfinished.
func TestUnfinishedModeChange_RecordsStayReadable(t *testing.T) {
	f := newSimFixture(t)
	_, blobs := newServiceOverFailingBlobs(t, f)
	_, err := f.svc.EnsureScope(f.ctx, "acme", nil)
	require.NoError(t, err)
	blobs.arm("delete")
	require.ErrorIs(t, f.svc.SetMode(f.ctx, "acme", ModeNone, nil), errStoreDown)
	blobs.disarm("delete")

	policies, err := f.svc.ListPolicies(f.ctx, "acme")
	require.NoError(t, err)
	assert.Empty(t, policies)
	_, err = f.svc.Policy(f.ctx, "acme", "boot")
	require.ErrorIs(t, err, ErrPolicyNotFound)
	_, err = f.svc.AutoUnsealPolicy(f.ctx, "acme")
	require.ErrorIs(t, err, ErrPolicyNotFound)
	_, err = f.svc.PolicyOf(f.ctx, "acme", ObjectKey, "signer")
	require.ErrorIs(t, err, ErrNotAssigned)
	objects, err := f.svc.ObjectsOf(f.ctx, "acme", "")
	require.NoError(t, err)
	assert.Empty(t, objects)
	require.NoError(t, f.svc.Unassign(f.ctx, "acme", ObjectKey, "signer"))
}

// TestAssign_WaitsForTheScopeLock proves an assignment is not recorded while
// a mode change holds the scope, and that it sees what the change left.
func TestAssign_WaitsForTheScopeLock(t *testing.T) {
	f := newSimFixture(t)
	scope, err := f.svc.EnsureScope(f.ctx, "acme", nil)
	require.NoError(t, err)

	_, unlock, err := f.svc.lockScope("acme")
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- f.svc.Assign(f.ctx, "acme", ObjectKey, "signer", "", nil) }()
	select {
	case err = <-done:
		unlock()
		require.Fail(t, "Assign did not wait for the scope lock", "it returned %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	scope.removing = true
	err = f.registry.PutScope(f.ctx, scope)
	unlock()
	require.NoError(t, err)

	require.ErrorIs(t, <-done, errModeChangeUnfinished)
	objects, err := f.svc.ObjectsOf(f.ctx, "acme", "")
	require.NoError(t, err)
	assert.Empty(t, objects)
}

// TestSetMode_RetryAfterEveryRemovalFailure proves the change is also
// finished when the last steps failed: the storage key and authority are gone
// and only the scope record is left.
func TestSetMode_RetryAfterEveryRemovalFailure(t *testing.T) {
	f := newSimFixture(t)
	svc, records := newServiceOverFailingStore(t, f, scopeEntityType)
	ctx := context.Background()
	_, err := svc.EnsureScope(ctx, "acme", nil)
	require.NoError(t, err)

	records.arm("delete")
	requireStoreOp(t, svc.SetMode(ctx, "acme", ModeNone, nil), "delete")
	records.disarm("delete")

	require.NoError(t, svc.SetMode(ctx, "acme", ModeNone, nil))
	mode, err := svc.Mode(ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, ModeNone, mode)
}

// TestSetMode_RetryKeepsAnotherScopesIndex proves a repeated mode change does
// not delete the NV index another tenant's scope was given after the first
// one freed it, whether that index is a counter or a policy index.
func TestSetMode_RetryKeepsAnotherScopesIndex(t *testing.T) {
	f := newSimFixture(t)
	_, blobs := newServiceOverFailingBlobs(t, f)
	acme, err := f.svc.EnsureScope(f.ctx, "acme", nil)
	require.NoError(t, err)
	hooli, err := f.svc.EnsureScope(f.ctx, "hooli", nil)
	require.NoError(t, err)

	blobs.arm("delete")
	require.ErrorIs(t, f.svc.SetMode(f.ctx, "acme", ModeNone, nil), errStoreDown)
	require.ErrorIs(t, f.svc.SetMode(f.ctx, "hooli", ModeNone, nil), errStoreDown)
	blobs.disarm("delete")

	globex, err := f.svc.EnsureScope(f.ctx, "globex", nil)
	require.NoError(t, err)
	policy := f.createPolicy("globex", "boot")
	require.ElementsMatch(t, []uint32{acme.Counter, hooli.Counter}, []uint32{globex.Counter, policy.Index},
		"globex was given both freed indices")
	before, err := f.tpm.ReadCounter(tpm2.TPMHandle(globex.Counter))
	require.NoError(t, err)

	require.NoError(t, f.svc.SetMode(f.ctx, "acme", ModeNone, nil))
	require.NoError(t, f.svc.SetMode(f.ctx, "hooli", ModeNone, nil))
	after, err := f.tpm.ReadCounter(tpm2.TPMHandle(globex.Counter))
	require.NoError(t, err, "the other scope's counter is kept")
	assert.Equal(t, before, after)
	check, err := f.svc.VerifyPolicy(f.ctx, "globex", "boot")
	require.NoError(t, err)
	assert.True(t, check.Approved)
	f.restart()
	require.NoError(t, f.sign("globex", f.createKey("globex", "signer", "boot", nil)))
}

// TestSetMode_RefusedOwnerAuthKeepsTheScope proves a mode change that removed
// nothing, here for a wrong owner auth, leaves the scope in use.
func TestSetMode_RefusedOwnerAuthKeepsTheScope(t *testing.T) {
	f := newSimFixture(t)
	_, err := f.svc.EnsureScope(f.ctx, "acme", nil)
	require.NoError(t, err)

	var tpmErr *TPMError
	require.ErrorAs(t, f.svc.SetMode(f.ctx, "acme", ModeNone, []byte("wrong")), &tpmErr)
	requireUsableScope(t, f, "acme")
	mode, err := f.svc.Mode(f.ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, ModeShared, mode)
}

// TestSetMode_RemovesAScopeWhoseCounterIsGone proves a scope a failed mode
// change left without its counter, and without a record of that change, is
// removed by the next one.
func TestSetMode_RemovesAScopeWhoseCounterIsGone(t *testing.T) {
	f := newSimFixture(t)
	scope, err := f.svc.EnsureScope(f.ctx, "acme", nil)
	require.NoError(t, err)
	require.NoError(t, f.tpm.UndefineNVIndex(tpm2.TPMHandle(scope.Counter), nil))
	f.restart()

	require.NoError(t, f.svc.SetMode(f.ctx, "acme", ModeNone, nil))
	require.NoError(t, f.svc.SetMode(f.ctx, "acme", ModeShared, nil))
	requireUsableScope(t, f, "acme")
}

// TestCreatePolicy_AutoUnsealFailureLeavesNoRecord proves a create that fails
// while it moves the auto-unseal mark leaves neither the policy's record nor
// its NV index, so it can be repeated.
func TestCreatePolicy_AutoUnsealFailureLeavesNoRecord(t *testing.T) {
	f := newSimFixture(t)
	svc, records := newServiceOverFailingStore(t, f, policyEntityType)
	ctx := context.Background()
	_, err := svc.EnsureScope(ctx, "acme", nil)
	require.NoError(t, err)
	free, err := f.tpm.FindFreeNVIndex(pkgtpm2.NVOwnerIndexFirst, pkgtpm2.NVOwnerIndexLast)
	require.NoError(t, err)
	request := CreatePolicyRequest{Name: "boot", Branches: []Branch{PCRBranch("sha256", testPCR)}, AutoUnseal: true}

	records.arm("list")
	_, err = svc.CreatePolicy(ctx, "acme", request)
	require.ErrorIs(t, err, errStoreDown)
	records.disarm("list")

	_, err = svc.Policy(ctx, "acme", "boot")
	require.ErrorIs(t, err, ErrPolicyNotFound)
	after, err := f.tpm.FindFreeNVIndex(pkgtpm2.NVOwnerIndexFirst, pkgtpm2.NVOwnerIndexLast)
	require.NoError(t, err)
	assert.Equal(t, free, after, "the policy's NV index is removed")
	_, err = svc.CreatePolicy(ctx, "acme", request)
	require.NoError(t, err)
	marked, err := svc.AutoUnsealPolicy(ctx, "acme")
	require.NoError(t, err)
	assert.Equal(t, "boot", marked.Name)
}

// TestCreatePolicy_KeepsTheIndexOfARecordItCannotRemove proves a create whose
// clean-up cannot delete the record keeps the NV index too, so the policy is
// whole and DeletePolicy removes both.
func TestCreatePolicy_KeepsTheIndexOfARecordItCannotRemove(t *testing.T) {
	f := newSimFixture(t)
	svc, records := newServiceOverFailingStore(t, f, policyEntityType)
	ctx := context.Background()
	_, err := svc.EnsureScope(ctx, "acme", nil)
	require.NoError(t, err)

	records.arm("list", "delete")
	_, err = svc.CreatePolicy(ctx, "acme", CreatePolicyRequest{Name: "boot", Branches: []Branch{PCRBranch("sha256", testPCR)}, AutoUnseal: true})
	require.ErrorIs(t, err, errStoreDown)
	records.disarm("list", "delete")

	p, err := svc.Policy(ctx, "acme", "boot")
	require.NoError(t, err)
	_, err = f.tpm.NVIndexName(tpm2.TPMHandle(p.Index))
	require.NoError(t, err, "the stored policy still has its index")
	require.NoError(t, svc.DeletePolicy(ctx, "acme", "boot", nil))
	_, err = f.tpm.NVIndexName(tpm2.TPMHandle(p.Index))
	require.ErrorIs(t, err, tpm2.TPMRCHandle)
}
