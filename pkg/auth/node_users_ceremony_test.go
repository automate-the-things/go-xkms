// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package auth

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	ceremonyTenant = "tenant-b"
	otherTenant    = "tenant-c"
)

// fakeNodeUsers is the node user service: users by ID, the tenant each call
// ran under, and an error every call returns when set.
type fakeNodeUsers struct {
	users     map[uint64]*qrdbsdk.User
	err       error
	tenants   []string
	updates   []*qrdbsdk.UpdateUserRequest
	bindings  []string
	updateErr error
	bindErr   error
	// activations records the activation verbs the node served.
	activations []string
}

func (f *fakeNodeUsers) record(ctx context.Context) {
	tenant, _ := qrdbsdk.TenantFromContext(ctx)
	f.tenants = append(f.tenants, tenant)
}

func (f *fakeNodeUsers) GetUser(ctx context.Context, id uint64) (*qrdbsdk.User, error) {
	f.record(ctx)
	if f.err != nil {
		return nil, f.err
	}
	return f.users[id], nil
}

func (f *fakeNodeUsers) find(match func(*qrdbsdk.User) bool) *qrdbsdk.User {
	for _, u := range f.users {
		if match(u) {
			return u
		}
	}
	return nil
}

func (f *fakeNodeUsers) GetUserByEmail(ctx context.Context, _ string, email string) (*qrdbsdk.User, error) {
	f.record(ctx)
	if f.err != nil {
		return nil, f.err
	}
	return f.find(func(u *qrdbsdk.User) bool { return u.Email == email }), nil
}

func (f *fakeNodeUsers) GetUserByUsername(ctx context.Context, _ string, username string) (*qrdbsdk.User, error) {
	f.record(ctx)
	if f.err != nil {
		return nil, f.err
	}
	return f.find(func(u *qrdbsdk.User) bool { return u.Username == username }), nil
}

func (f *fakeNodeUsers) UpdateUser(ctx context.Context, req *qrdbsdk.UpdateUserRequest) (*qrdbsdk.User, error) {
	f.record(ctx)
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	f.updates = append(f.updates, req)
	u := *f.users[req.ID]
	if req.Name != "" {
		u.Name = req.Name
	}
	if req.Lifecycle != "" {
		u.Lifecycle = req.Lifecycle
	}
	return &u, nil
}

func (f *fakeNodeUsers) AddCertBinding(ctx context.Context, userID uint64, thumbprint string, _ int64) (*qrdbsdk.User, error) {
	f.record(ctx)
	if f.bindErr != nil {
		return nil, f.bindErr
	}
	f.bindings = append(f.bindings, thumbprint)
	return f.users[userID], nil
}

// ActivatePending is the node store's PendingActivator: it refuses any
// account that is not pending, as the store's conditional commit does.
func (f *fakeNodeUsers) ActivatePending(ctx context.Context, userID uint64) (*qrdbsdk.User, error) {
	f.record(ctx)
	u := *f.users[userID]
	if u.Lifecycle != qrdbsdk.LifecyclePending {
		return nil, &qrdbtransport.AccountNotPendingError{ID: userID, Lifecycle: string(u.Lifecycle)}
	}
	f.activations = append(f.activations, "ActivatePending")
	u.Lifecycle = qrdbsdk.LifecycleActive
	return &u, nil
}

// ActivateWithCertBinding is the node store's CertActivator: it refuses any
// account that is not pending or already holds a binding.
func (f *fakeNodeUsers) ActivateWithCertBinding(ctx context.Context, userID uint64, thumbprint string, _ int64) (*qrdbsdk.User, error) {
	f.record(ctx)
	u := *f.users[userID]
	if u.Lifecycle != qrdbsdk.LifecyclePending || len(u.CertBindings) > 0 {
		return nil, &qrdbtransport.AccountNotPendingError{
			ID: userID, Lifecycle: string(u.Lifecycle), HasCredential: len(u.CertBindings) > 0,
		}
	}
	f.activations = append(f.activations, "ActivateWithCertBinding:"+thumbprint)
	u.Lifecycle = qrdbsdk.LifecycleActive
	u.CertBindings = []qrdbsdk.CertBinding{{Thumbprint: thumbprint}}
	return &u, nil
}

// recordingUserClient is the authorized client: it names each verb it serves.
type recordingUserClient struct {
	qrdbtransport.UserClient
	calls []string
}

func (r *recordingUserClient) served(verb string) { r.calls = append(r.calls, verb) }

func (r *recordingUserClient) CreateUser(context.Context, *qrdbtransport.CreateUserRequest) (*qrdbtransport.User, error) {
	r.served("CreateUser")
	return &qrdbtransport.User{}, nil
}

func (r *recordingUserClient) UpdateUser(context.Context, *qrdbtransport.UpdateUserRequest) (*qrdbtransport.User, error) {
	r.served("UpdateUser")
	return &qrdbtransport.User{}, nil
}

func (r *recordingUserClient) AddCertBinding(context.Context, uint64, string, int64) (*qrdbtransport.User, error) {
	r.served("AddCertBinding")
	return &qrdbtransport.User{}, nil
}

func (r *recordingUserClient) GetUserByCertThumbprint(context.Context, string) (*qrdbtransport.User, error) {
	r.served("GetUserByCertThumbprint")
	return &qrdbtransport.User{}, nil
}

func (r *recordingUserClient) RemoveCertBinding(context.Context, uint64, string) (*qrdbtransport.User, error) {
	r.served("RemoveCertBinding")
	return &qrdbtransport.User{}, nil
}

func (r *recordingUserClient) DeleteUser(context.Context, uint64) error {
	r.served("DeleteUser")
	return nil
}

func (r *recordingUserClient) ListUsers(context.Context, *qrdbtransport.ListUsersRequest) (*qrdbtransport.ListUsersResponse, error) {
	r.served("ListUsers")
	return &qrdbtransport.ListUsersResponse{}, nil
}

func (r *recordingUserClient) EnableUser(context.Context, uint64) error {
	r.served("EnableUser")
	return nil
}

func (r *recordingUserClient) ActivatePending(context.Context, uint64) (*qrdbtransport.User, error) {
	r.served("ActivatePending")
	return &qrdbtransport.User{}, nil
}

func (r *recordingUserClient) ActivateWithCertBinding(context.Context, uint64, string, int64) (*qrdbtransport.User, error) {
	r.served("ActivateWithCertBinding")
	return &qrdbtransport.User{}, nil
}

func (r *recordingUserClient) DisableUser(context.Context, uint64) error {
	r.served("DisableUser")
	return nil
}

func (r *recordingUserClient) SuspendUser(context.Context, uint64) error {
	r.served("SuspendUser")
	return nil
}

func (r *recordingUserClient) UnsuspendUser(context.Context, uint64) error {
	r.served("UnsuspendUser")
	return nil
}

func newCeremonyFixture() (*CeremonyUsers, *fakeNodeUsers, *recordingUserClient) {
	node := &fakeNodeUsers{users: map[uint64]*qrdbsdk.User{
		1: {ID: 1, Username: "alice", Email: "alice@example.com", TenantID: ceremonyTenant, Lifecycle: qrdbsdk.LifecycleActive},
		2: {ID: 2, Username: "pending", Email: "pending@example.com", TenantID: ceremonyTenant, Lifecycle: qrdbsdk.LifecyclePending},
		3: {ID: 3, Username: "carol", Email: "carol@example.com", TenantID: otherTenant, Lifecycle: qrdbsdk.LifecycleActive},
	}}
	authorized := &recordingUserClient{}
	users := NewCeremonyUsers(ceremonyTenant, func() CeremonyUserService { return node }, authorized)
	return users, node, authorized
}

// TestCeremonyUsers_ReadsAreConfinedToTheTenant verifies reads run in the
// tenant and a user of another tenant, or of none, reads as not found.
func TestCeremonyUsers_ReadsAreConfinedToTheTenant(t *testing.T) {
	ctx := context.Background()
	users, node, authorized := newCeremonyFixture()
	var notFound *qrdbtransport.UserNotFoundError

	u, err := users.GetUser(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, "alice", u.Username)
	_, err = users.GetUser(ctx, 3)
	assert.ErrorAs(t, err, &notFound, "another tenant's user is not found")
	_, err = users.GetUser(ctx, 99)
	assert.ErrorAs(t, err, &notFound)

	u, err = users.GetUserByEmail(ctx, ceremonyTenant, "alice@example.com")
	require.NoError(t, err)
	assert.Equal(t, uint64(1), u.ID)
	_, err = users.GetUserByEmail(ctx, ceremonyTenant, "carol@example.com")
	assert.ErrorAs(t, err, &notFound)
	_, err = users.GetUserByEmail(ctx, otherTenant, "carol@example.com")
	assert.ErrorAs(t, err, &notFound, "a lookup naming another tenant never reaches the node")

	u, err = users.GetUserByUsername(ctx, ceremonyTenant, "alice")
	require.NoError(t, err)
	assert.Equal(t, uint64(1), u.ID)
	_, err = users.GetUserByUsername(ctx, ceremonyTenant, "carol")
	assert.ErrorAs(t, err, &notFound)
	_, err = users.GetUserByUsername(ctx, otherTenant, "carol")
	assert.ErrorAs(t, err, &notFound)

	for _, tenant := range node.tenants {
		assert.Equal(t, ceremonyTenant, tenant, "every node call runs in the ceremony's tenant")
	}
	assert.Empty(t, authorized.calls)
}

// TestCeremonyUsers_NodeNotServingOrFailing verifies a node that has not
// published its user service, or one that fails, surfaces its error.
func TestCeremonyUsers_NodeNotServingOrFailing(t *testing.T) {
	ctx := context.Background()
	for name, users := range map[string]*CeremonyUsers{
		"nil source":  NewCeremonyUsers(ceremonyTenant, nil, &recordingUserClient{}),
		"nil service": NewCeremonyUsers(ceremonyTenant, func() CeremonyUserService { return nil }, &recordingUserClient{}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := users.GetUser(ctx, 1)
			assert.ErrorIs(t, err, ErrNodeUsersNotServing)
			_, err = users.GetUserByEmail(ctx, ceremonyTenant, "alice@example.com")
			assert.ErrorIs(t, err, ErrNodeUsersNotServing)
			_, err = users.GetUserByUsername(ctx, ceremonyTenant, "alice")
			assert.ErrorIs(t, err, ErrNodeUsersNotServing)
			_, err = users.UpdateUser(ctx, &qrdbtransport.UpdateUserRequest{ID: 1, Name: "A"})
			assert.ErrorIs(t, err, ErrNodeUsersNotServing)
			_, err = users.AddCertBinding(ctx, 2, "tp", 0)
			assert.ErrorIs(t, err, ErrNodeUsersNotServing)
		})
	}

	users, node, _ := newCeremonyFixture()
	node.err = errors.New("node unavailable")
	_, err := users.GetUser(ctx, 1)
	assert.ErrorIs(t, err, node.err)
	_, err = users.GetUserByEmail(ctx, ceremonyTenant, "alice@example.com")
	assert.ErrorIs(t, err, node.err)
	_, err = users.GetUserByUsername(ctx, ceremonyTenant, "alice")
	assert.ErrorIs(t, err, node.err)
}

// TestCeremonyUsers_UpdateUser verifies the node applies only a display-name
// change or a pending account's activation; any other change goes to the
// authorized client.
func TestCeremonyUsers_UpdateUser(t *testing.T) {
	ctx := context.Background()
	users, node, authorized := newCeremonyFixture()

	u, err := users.UpdateUser(ctx, &qrdbtransport.UpdateUserRequest{ID: 1, Name: "Alice A"})
	require.NoError(t, err)
	assert.Equal(t, "Alice A", u.Name)

	u, err = users.UpdateUser(ctx, &qrdbtransport.UpdateUserRequest{ID: 2, Lifecycle: string(qrdbsdk.LifecycleActive)})
	require.NoError(t, err)
	assert.Equal(t, string(qrdbsdk.LifecycleActive), u.Lifecycle)
	require.Len(t, node.updates, 2)
	assert.Empty(t, authorized.calls)

	for name, req := range map[string]*qrdbtransport.UpdateUserRequest{
		"nil request":             nil,
		"email change":            {ID: 1, Email: "new@example.com"},
		"username change":         {ID: 1, Username: "alice2"},
		"roles change":            {ID: 1, RoleIDs: []string{"admin"}},
		"suspend":                 {ID: 1, Lifecycle: "suspended"},
		"nothing to change":       {ID: 1},
		"activate active account": {ID: 1, Lifecycle: string(qrdbsdk.LifecycleActive)},
	} {
		t.Run(name, func(t *testing.T) {
			authorized.calls = nil
			_, err := users.UpdateUser(ctx, req)
			require.NoError(t, err)
			assert.Equal(t, []string{"UpdateUser"}, authorized.calls)
		})
	}

	_, err = users.UpdateUser(ctx, &qrdbtransport.UpdateUserRequest{ID: 3, Name: "Carol"})
	var notFound *qrdbtransport.UserNotFoundError
	assert.ErrorAs(t, err, &notFound, "another tenant's user is not updated")

	node.updateErr = errors.New("update refused")
	_, err = users.UpdateUser(ctx, &qrdbtransport.UpdateUserRequest{ID: 1, Name: "Alice B"})
	assert.ErrorIs(t, err, node.updateErr)
}

// TestCeremonyUsers_AddCertBinding verifies the node binds an invitation's
// certificate only to a pending tenant user.
func TestCeremonyUsers_AddCertBinding(t *testing.T) {
	ctx := context.Background()
	users, node, authorized := newCeremonyFixture()

	u, err := users.AddCertBinding(ctx, 2, "tp-pending", 0)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), u.ID)
	assert.Equal(t, []string{"tp-pending"}, node.bindings)
	assert.Empty(t, authorized.calls)

	_, err = users.AddCertBinding(ctx, 1, "tp-active", 0)
	require.NoError(t, err)
	assert.Equal(t, []string{"AddCertBinding"}, authorized.calls, "an active user's binding keeps the authorized client")

	_, err = users.AddCertBinding(ctx, 3, "tp-other", 0)
	var notFound *qrdbtransport.UserNotFoundError
	assert.ErrorAs(t, err, &notFound)

	node.bindErr = errors.New("bind refused")
	_, err = users.AddCertBinding(ctx, 2, "tp-again", 0)
	assert.ErrorIs(t, err, node.bindErr)
}

// TestCeremonyUsers_ActivatePending pins invitation activation on an
// unauthenticated context: a pending member of the tenant is activated
// through the node service's conditional commit, never the authorized
// client, and a non-member or non-pending account is refused.
func TestCeremonyUsers_ActivatePending(t *testing.T) {
	ctx := context.Background()
	users, node, authorized := newCeremonyFixture()

	u, err := users.ActivatePending(ctx, 2)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), u.ID)
	assert.Equal(t, string(qrdbsdk.LifecycleActive), u.Lifecycle)
	assert.Equal(t, []string{"ActivatePending"}, node.activations)
	assert.Contains(t, node.tenants, ceremonyTenant)

	_, err = users.ActivatePending(ctx, 1)
	var notPending *qrdbtransport.AccountNotPendingError
	assert.ErrorAs(t, err, &notPending, "an active account is not activated again")

	_, err = users.ActivatePending(ctx, 3)
	var notFound *qrdbtransport.UserNotFoundError
	assert.ErrorAs(t, err, &notFound, "another tenant's account is not found")

	assert.Equal(t, []string{"ActivatePending"}, node.activations)
	assert.Empty(t, authorized.calls)
}

// TestCeremonyUsers_ActivateWithCertBinding pins the bind-and-activate
// commit on an unauthenticated context: a pending member holding no binding
// gets its first credential through the node service in one call; a
// non-member, an active account or a pending one already bound is refused.
func TestCeremonyUsers_ActivateWithCertBinding(t *testing.T) {
	ctx := context.Background()
	users, node, authorized := newCeremonyFixture()

	u, err := users.ActivateWithCertBinding(ctx, 2, "tp-invite", 0)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), u.ID)
	assert.Equal(t, string(qrdbsdk.LifecycleActive), u.Lifecycle)
	require.Len(t, u.CertBindings, 1)
	assert.Equal(t, "tp-invite", u.CertBindings[0].Thumbprint)
	assert.Equal(t, []string{"ActivateWithCertBinding:tp-invite"}, node.activations)
	assert.Contains(t, node.tenants, ceremonyTenant)

	var notPending *qrdbtransport.AccountNotPendingError
	_, err = users.ActivateWithCertBinding(ctx, 1, "tp-active", 0)
	assert.ErrorAs(t, err, &notPending, "an active account is not activated again")

	node.users[2].CertBindings = []qrdbsdk.CertBinding{{Thumbprint: "tp-held"}}
	_, err = users.ActivateWithCertBinding(ctx, 2, "tp-again", 0)
	assert.ErrorAs(t, err, &notPending, "a pending account holding a binding is refused")

	_, err = users.ActivateWithCertBinding(ctx, 3, "tp-other", 0)
	var notFound *qrdbtransport.UserNotFoundError
	assert.ErrorAs(t, err, &notFound, "another tenant's account is not found")

	assert.Equal(t, []string{"ActivateWithCertBinding:tp-invite"}, node.activations)
	assert.Empty(t, authorized.calls)
}

// nodeWithoutActivation is a node user service that serves the ceremony
// reads but lacks both activation verbs.
type nodeWithoutActivation struct {
	CeremonyUserService
}

// TestCeremonyUsers_ActivationFailsClosedOnANodeThatCannotActivate proves
// both activation verbs refuse with ErrNodeCannotActivate when the node
// user service lacks them, and never fall back to the authorized client.
func TestCeremonyUsers_ActivationFailsClosedOnANodeThatCannotActivate(t *testing.T) {
	ctx := context.Background()
	_, node, authorized := newCeremonyFixture()
	users := NewCeremonyUsers(ceremonyTenant, func() CeremonyUserService {
		return nodeWithoutActivation{CeremonyUserService: node}
	}, authorized)

	_, err := users.ActivatePending(ctx, 2)
	assert.ErrorIs(t, err, ErrNodeCannotActivate)
	_, err = users.ActivateWithCertBinding(ctx, 2, "tp-invite", 0)
	assert.ErrorIs(t, err, ErrNodeCannotActivate)

	assert.Empty(t, node.activations)
	assert.Empty(t, authorized.calls, "activation never falls back to the authorized client")
	assert.Equal(t, qrdbsdk.LifecyclePending, node.users[2].Lifecycle)
}

// TestCeremonyUsers_OtherVerbsKeepTheAuthorizedClient verifies every verb
// outside the ceremonies is served by the authorized client.
func TestCeremonyUsers_OtherVerbsKeepTheAuthorizedClient(t *testing.T) {
	ctx := context.Background()
	users, node, authorized := newCeremonyFixture()

	_, err := users.CreateUser(ctx, &qrdbtransport.CreateUserRequest{})
	require.NoError(t, err)
	_, err = users.GetUserByCertThumbprint(ctx, "tp")
	require.NoError(t, err)
	_, err = users.RemoveCertBinding(ctx, 1, "tp")
	require.NoError(t, err)
	require.NoError(t, users.DeleteUser(ctx, 1))
	_, err = users.ListUsers(ctx, &qrdbtransport.ListUsersRequest{})
	require.NoError(t, err)
	require.NoError(t, users.EnableUser(ctx, 1))
	require.NoError(t, users.DisableUser(ctx, 1))
	require.NoError(t, users.SuspendUser(ctx, 1))
	require.NoError(t, users.UnsuspendUser(ctx, 1))

	assert.Equal(t, []string{
		"CreateUser", "GetUserByCertThumbprint", "RemoveCertBinding", "DeleteUser", "ListUsers",
		"EnableUser", "DisableUser", "SuspendUser", "UnsuspendUser",
	}, authorized.calls)
	assert.Empty(t, node.tenants, "no verb outside the ceremonies reaches the node")
}

// TestWireUser_Nil verifies a nil node user projects to nil.
func TestWireUser_Nil(t *testing.T) {
	assert.Nil(t, wireUser(nil))
}

// fakeRefreshResolver is the system resolver: it echoes the identity back.
type fakeRefreshResolver struct{ calls int }

func (f *fakeRefreshResolver) ResolveUser(_ context.Context, id *Identity) (*Identity, error) {
	f.calls++
	return id, nil
}

// TestTenantUserResolver_RoutesByTenant verifies a system or tenantless
// subject, or a tenant with no confined client, is re-checked by the system
// resolver, and a tenant subject through its tenant's client.
func TestTenantUserResolver_RoutesByTenant(t *testing.T) {
	ctx := context.Background()
	system := &fakeRefreshResolver{}
	var asked []string
	r := NewTenantUserResolver("system", system, func(tenantID string) qrdbtransport.UserClient {
		asked = append(asked, tenantID)
		return nil
	})

	for _, id := range []*Identity{nil, {TenantID: ""}, {TenantID: "system"}, {TenantID: ceremonyTenant}} {
		_, err := r.ResolveUser(ctx, id)
		require.NoError(t, err)
	}
	assert.Equal(t, 4, system.calls)
	assert.Equal(t, []string{ceremonyTenant}, asked, "only a tenant subject asks for its client")

	none := NewTenantUserResolver("system", system, nil)
	_, err := none.ResolveUser(ctx, &Identity{TenantID: ceremonyTenant})
	require.NoError(t, err)
	assert.Equal(t, 5, system.calls)
}

// TestTenantUserResolver_RefusesUnadmittedTenant pins that a refresh for
// a tenant the admission check no longer admits (a soft-deleted tenant) is
// refused before any user lookup, while an admitted tenant and the system
// tenant still refresh.
func TestTenantUserResolver_RefusesUnadmittedTenant(t *testing.T) {
	ctx := context.Background()
	system := &fakeRefreshResolver{}
	var asked []string
	r := NewTenantUserResolver("system", system, func(tenantID string) qrdbtransport.UserClient {
		asked = append(asked, tenantID)
		return nil
	}).WithTenantAdmission(func(_ context.Context, tenantID string) (bool, error) {
		return tenantID != "deleted-tenant", nil
	})

	_, err := r.ResolveUser(ctx, &Identity{TenantID: "deleted-tenant"})
	require.ErrorIs(t, err, ErrRefreshSubjectNotFound)
	assert.Empty(t, asked, "no user lookup for a tenant that is not admitted")
	assert.Equal(t, 0, system.calls, "a refused tenant never falls through to the system resolver")

	_, err = r.ResolveUser(ctx, &Identity{TenantID: ceremonyTenant})
	require.NoError(t, err)
	_, err = r.ResolveUser(ctx, &Identity{TenantID: "system"})
	require.NoError(t, err)

	lookupErr := errors.New("tenant directory unavailable")
	failing := NewTenantUserResolver("system", system, nil).WithTenantAdmission(func(context.Context, string) (bool, error) {
		return false, lookupErr
	})
	_, err = failing.ResolveUser(ctx, &Identity{TenantID: ceremonyTenant})
	require.ErrorIs(t, err, lookupErr, "an admission lookup failure fails the refresh closed")
}

// TestTenantUserResolver_SystemAdmissionCoversDefaultTenant pins that a
// host whose default login tenant is an ordinary tenant refuses refresh of
// that tenant's sessions once it is suspended, through its name and
// through the empty tenant that selects it (docs/SPEC.md tenant-aware-login).
func TestTenantUserResolver_SystemAdmissionCoversDefaultTenant(t *testing.T) {
	ctx := context.Background()
	system := &fakeRefreshResolver{}
	suspended := false
	r := NewTenantUserResolver("acme", system, nil).WithTenantAdmission(func(_ context.Context, tenantID string) (bool, error) {
		return !(suspended && tenantID == "acme"), nil
	}).WithSystemAdmission(true)

	_, err := r.ResolveUser(ctx, &Identity{TenantID: "acme"})
	require.NoError(t, err)
	suspended = true
	for _, tenant := range []string{"acme", ""} {
		_, err = r.ResolveUser(ctx, &Identity{TenantID: tenant})
		require.ErrorIs(t, err, ErrRefreshSubjectNotFound, "tenant %q", tenant)
	}
	assert.Equal(t, 1, system.calls, "a suspended default tenant never reaches the user lookup")
}
