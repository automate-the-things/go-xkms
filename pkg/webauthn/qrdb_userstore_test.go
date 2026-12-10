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

package webauthn

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// errFakeUserNotFound is what the fake user client answers for a missing
// user: the typed not-found the real transports return (go-qrdb#286), not
// a bare message, because the store classifies by type since #183.
var errFakeUserNotFound error = &qrdbtransport.UserNotFoundError{ID: 0}

// ----- in-memory qrdbtransport.UserClient stub -----

type fakeUserClient struct {
	mu      sync.Mutex
	byID    map[uint64]*qrdbtransport.User
	byUname map[string]*qrdbtransport.User // tenantID|username -> user
	byEmail map[string]*qrdbtransport.User // tenantID|normalized-email -> user
	nextID  uint64
}

func newFakeUserClient() *fakeUserClient {
	return &fakeUserClient{
		byID:    make(map[uint64]*qrdbtransport.User),
		byUname: make(map[string]*qrdbtransport.User),
		byEmail: make(map[string]*qrdbtransport.User),
		nextID:  1,
	}
}

func (f *fakeUserClient) keyFor(tenantID, username string) string {
	return tenantID + "|" + username
}

// emailKeyFor mirrors the store: tenant-scoped and normalized. It is a SEPARATE
// index from byUname on purpose — resolving an email through the username map
// would make this double answer lookups the real store cannot, which is exactly
// the drift #185 exists to remove.
func (f *fakeUserClient) emailKeyFor(tenantID, email string) string {
	return tenantID + "|" + qrdbsdk.NormalizeEmail(email)
}

func (f *fakeUserClient) CreateUser(ctx context.Context, req *qrdbtransport.CreateUserRequest) (*qrdbtransport.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.keyFor(req.TenantID, req.Username)
	if _, ok := f.byUname[k]; ok {
		return nil, errors.New("already exists")
	}
	email := qrdbsdk.NormalizeEmail(req.Email)
	ek := f.emailKeyFor(req.TenantID, email)
	if email != "" {
		if _, ok := f.byEmail[ek]; ok {
			return nil, errors.New("already exists")
		}
	}
	lifecycle := qrdbsdk.LifecycleActive
	if req.Pending || req.Lifecycle == string(qrdbsdk.LifecyclePending) {
		lifecycle = qrdbsdk.LifecyclePending
	}
	u := &qrdbtransport.User{
		ID:        f.nextID,
		Username:  req.Username,
		Email:     email,
		Name:      req.Name,
		TenantID:  req.TenantID,
		Lifecycle: string(lifecycle),
	}
	f.nextID++
	f.byID[u.ID] = u
	f.byUname[k] = u
	if email != "" {
		f.byEmail[ek] = u
	}
	return u, nil
}

func (f *fakeUserClient) GetUser(ctx context.Context, id uint64) (*qrdbtransport.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.byID[id]
	if !ok {
		return nil, errFakeUserNotFound
	}
	return u, nil
}

func (f *fakeUserClient) GetUserByUsername(ctx context.Context, tenantID, username string) (*qrdbtransport.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.byUname[f.keyFor(tenantID, username)]
	if !ok {
		return nil, errFakeUserNotFound
	}
	return u, nil
}

func (f *fakeUserClient) GetUserByEmail(ctx context.Context, tenantID, email string) (*qrdbtransport.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if qrdbsdk.NormalizeEmail(email) == "" {
		return nil, errFakeUserNotFound
	}
	u, ok := f.byEmail[f.emailKeyFor(tenantID, email)]
	if !ok {
		return nil, errFakeUserNotFound
	}
	return u, nil
}

// setStanding rewrites the record's lifecycle and auth-method policy, the way
// an administrator's action on the qrdb account would.
func (f *fakeUserClient) setStanding(t *testing.T, tenantID, email string, state qrdbsdk.Lifecycle, methods []string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.byEmail[f.emailKeyFor(tenantID, email)]
	if !ok {
		t.Fatalf("setStanding: no account for %q", email)
	}
	u.Lifecycle = string(state)
	u.AuthMethods = methods
}

// setRoleIDs sets the go-qrdb role IDs on a stored account, as an operator
// assigning roles in go-qrdb would.
func (f *fakeUserClient) setRoleIDs(t *testing.T, tenantID, email string, ids []string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.byEmail[f.emailKeyFor(tenantID, email)]
	if !ok {
		t.Fatalf("setRoleIDs: no account for %q", email)
	}
	u.RoleIDs = ids
}

func (f *fakeUserClient) GetUserByCertThumbprint(ctx context.Context, thumbprint string) (*qrdbtransport.User, error) {
	return nil, errFakeUserNotFound
}

// UpdateUser models the real store: a non-empty field replaces, and a changed
// email moves its index rather than merely rewriting the record. It was an
// unimplemented stub until Save stopped writing a side key and started updating
// the record (#185) — a stub here would have made Save's new path untestable.
func (f *fakeUserClient) UpdateUser(ctx context.Context, req *qrdbtransport.UpdateUserRequest) (*qrdbtransport.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.byID[req.ID]
	if !ok {
		return nil, errFakeUserNotFound
	}
	if req.Name != "" {
		u.Name = req.Name
	}
	if req.Lifecycle != "" {
		u.Lifecycle = req.Lifecycle
	}
	if newEmail := qrdbsdk.NormalizeEmail(req.Email); newEmail != "" && newEmail != u.Email {
		nk := f.emailKeyFor(u.TenantID, newEmail)
		if _, taken := f.byEmail[nk]; taken {
			return nil, errors.New("already exists")
		}
		if u.Email != "" {
			delete(f.byEmail, f.emailKeyFor(u.TenantID, u.Email))
		}
		u.Email = newEmail
		f.byEmail[nk] = u
	}
	return u, nil
}

func (f *fakeUserClient) DeleteUser(ctx context.Context, id uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.byID[id]
	if !ok {
		return errFakeUserNotFound
	}
	delete(f.byID, id)
	delete(f.byUname, f.keyFor(u.TenantID, u.Username))
	return nil
}

func (f *fakeUserClient) ListUsers(ctx context.Context, req *qrdbtransport.ListUsersRequest) (*qrdbtransport.ListUsersResponse, error) {
	return nil, errors.New("not implemented in stub")
}

func (f *fakeUserClient) EnableUser(ctx context.Context, id uint64) error {
	return nil
}

func (f *fakeUserClient) DisableUser(ctx context.Context, id uint64) error {
	return nil
}

func (f *fakeUserClient) SuspendUser(ctx context.Context, id uint64) error {
	return nil
}

func (f *fakeUserClient) UnsuspendUser(ctx context.Context, id uint64) error {
	return nil
}

func (f *fakeUserClient) RemoveCertBinding(ctx context.Context, userID uint64, thumbprint string) (*qrdbtransport.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.byID[userID]
	if !ok {
		return nil, errFakeUserNotFound
	}
	return u, nil
}

func (f *fakeUserClient) AddCertBinding(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.byID[userID]
	if !ok {
		return nil, errFakeUserNotFound
	}
	return u, nil
}

// ActivateWithCertBinding implements transport.UserClient. No test here
// drives activation, so the mock refuses it rather than inventing a result.
func (*fakeUserClient) ActivateWithCertBinding(context.Context, uint64, string, int64) (*qrdbtransport.User, error) {
	return nil, &qrdbtransport.CapabilityUnsupportedError{Message: "fakeUserClient: ActivateWithCertBinding is not mocked"}
}

// ActivatePending implements transport.UserClient; refused as above.
func (*fakeUserClient) ActivatePending(context.Context, uint64) (*qrdbtransport.User, error) {
	return nil, &qrdbtransport.CapabilityUnsupportedError{Message: "fakeUserClient: ActivatePending is not mocked"}
}

// ----- adapter tests -----

// newTestDAOFactory returns a DAO factory over a fresh in-process go-qrdb
// KV store, which supports the atomic conditional writes and secondary
// indexes the credential store relies on.
func newTestDAOFactory() *qrdbsdk.DAOFactory {
	kv := qrdbsdk.NewMemoryKVStore()
	return qrdbsdk.NewDAOFactory(func(uint64) qrdbsdk.KVStore { return kv })
}

// newTestStores returns a user and credential store pair over a fake qrdb
// user client and a real in-process DAO.
func newTestStores(t testing.TB) (UserStore, CredentialStore) {
	t.Helper()
	us, cs, _ := newTestAdapterWith(t, newTestDAOFactory())
	return us, cs
}

func newTestAdapter(t testing.TB) (UserStore, CredentialStore, *fakeUserClient) {
	t.Helper()
	return newTestAdapterWith(t, newTestDAOFactory())
}

func newTestAdapterWith(t testing.TB, factory *qrdbsdk.DAOFactory) (UserStore, CredentialStore, *fakeUserClient) {
	t.Helper()
	u := newFakeUserClient()
	us, cs, err := NewQRDBUserStoreAdapter(QRDBUserStoreOptions{
		Users: u, DAOFactory: factory, TenantID: "system",
	})
	if err != nil {
		t.Fatalf("adapter: %v", err)
	}
	return us, cs, u
}

func TestQRDBAdapter_NewMissingFields(t *testing.T) {
	cases := []QRDBUserStoreOptions{
		{DAOFactory: newTestDAOFactory(), TenantID: "system"},
		{Users: newFakeUserClient(), TenantID: "system"},
		{Users: newFakeUserClient(), DAOFactory: newTestDAOFactory()},
	}
	for i, c := range cases {
		_, _, err := NewQRDBUserStoreAdapter(c)
		if err == nil {
			t.Fatalf("case %d: expected error", i)
		}
		var qae *QRDBAdapterConfigError
		if !errors.As(err, &qae) {
			t.Fatalf("case %d: expected *QRDBAdapterConfigError, got %T (%v)", i, err, err)
		}
	}
}

func TestQRDBAdapter_CreateAndGetByEmail(t *testing.T) {
	us, _, _ := newTestAdapter(t)
	ctx := context.Background()
	user, err := us.Create(ctx, "alice@example.com", "Alice")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if user.WebAuthnName() != "alice@example.com" {
		t.Fatalf("WebAuthnName: %q", user.WebAuthnName())
	}
	if user.WebAuthnDisplayName() != "Alice" {
		t.Fatalf("WebAuthnDisplayName: %q", user.WebAuthnDisplayName())
	}

	// GetByEmail should return same user
	got, err := us.GetByEmail(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("GetByEmail: %v", err)
	}
	if string(got.WebAuthnID()) != string(user.WebAuthnID()) {
		t.Fatalf("ID mismatch")
	}
}

func TestQRDBAdapter_GetByUsername(t *testing.T) {
	us, _, _ := newTestAdapter(t)
	ctx := context.Background()
	user, err := us.Create(ctx, "alice@example.com", "Alice")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	got, err := us.GetByUsername(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("GetByUsername: %v", err)
	}
	if string(got.WebAuthnID()) != string(user.WebAuthnID()) {
		t.Fatalf("ID mismatch")
	}

	for _, username := range []string{"", "nobody"} {
		if _, err := us.GetByUsername(ctx, username); !errors.Is(err, ErrUserNotFound) {
			t.Fatalf("GetByUsername(%q) = %v, want ErrUserNotFound", username, err)
		}
	}
}

func TestQRDBAdapter_GetByEmail_NotFound(t *testing.T) {
	us, _, _ := newTestAdapter(t)
	_, err := us.GetByEmail(context.Background(), "nobody@example.com")
	if !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

func TestQRDBAdapter_GetByID(t *testing.T) {
	us, _, _ := newTestAdapter(t)
	ctx := context.Background()
	user, err := us.Create(ctx, "bob@example.com", "Bob")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := us.GetByID(ctx, user.WebAuthnID())
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.WebAuthnName() != "bob@example.com" {
		t.Fatalf("name mismatch")
	}
}

// TestQRDBAdapter_GetByIDCarriesRoleIDs proves every read path hydrates the
// bound go-qrdb user's role IDs, as copies the caller cannot write back
// through.
func TestQRDBAdapter_GetByIDCarriesRoleIDs(t *testing.T) {
	us, _, accounts := newTestAdapter(t)
	ctx := context.Background()
	user, err := us.Create(ctx, "carol@example.com", "Carol")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	want := []string{"role-id-a", "role-id-b"}
	accounts.setRoleIDs(t, "system", "carol@example.com", want)

	type roleIDHolder interface{ RoleIDs() []string }
	byID, err := us.GetByID(ctx, user.WebAuthnID())
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	byEmail, err := us.GetByEmail(ctx, "carol@example.com")
	if err != nil {
		t.Fatalf("GetByEmail: %v", err)
	}
	for name, got := range map[string]User{"GetByID": byID, "GetByEmail": byEmail} {
		holder, ok := got.(roleIDHolder)
		if !ok {
			t.Fatalf("%s: user %T carries no role IDs", name, got)
		}
		if ids := holder.RoleIDs(); !reflect.DeepEqual(ids, want) {
			t.Fatalf("%s: RoleIDs = %v, want %v", name, ids, want)
		}
	}

	holder := byID.(roleIDHolder)
	first := holder.RoleIDs()
	first[0] = "tampered"
	if ids := holder.RoleIDs(); !reflect.DeepEqual(ids, want) {
		t.Fatalf("RoleIDs returned the stored slice: second read %v, want %v", ids, want)
	}
}

func TestQRDBAdapter_GetByID_Empty(t *testing.T) {
	us, _, _ := newTestAdapter(t)
	_, err := us.GetByID(context.Background(), nil)
	if !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

func TestQRDBAdapter_CredentialSaveAndGet(t *testing.T) {
	us, cs, _ := newTestAdapter(t)
	ctx := context.Background()
	user, err := us.Create(ctx, "carol@example.com", "Carol")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	cred := &Credential{
		ID:        []byte("cred-id-1"),
		UserID:    user.WebAuthnID(),
		PublicKey: []byte("pubkey-bytes"),
	}
	if err := cs.Save(ctx, cred); err != nil {
		t.Fatalf("cred Save: %v", err)
	}
	// GetByCredentialID
	got, err := cs.GetByCredentialID(ctx, []byte("cred-id-1"))
	if err != nil {
		t.Fatalf("GetByCredentialID: %v", err)
	}
	if string(got.ID) != "cred-id-1" {
		t.Fatalf("got ID %q", got.ID)
	}

	// GetByUserID returns the credential
	creds, err := cs.GetByUserID(ctx, user.WebAuthnID())
	if err != nil {
		t.Fatalf("GetByUserID: %v", err)
	}
	if len(creds) != 1 {
		t.Fatalf("expected 1 cred, got %d", len(creds))
	}
}

func TestQRDBAdapter_CredentialSaveDuplicate(t *testing.T) {
	us, cs, _ := newTestAdapter(t)
	ctx := context.Background()
	user, _ := us.Create(ctx, "dan@example.com", "Dan")
	cred := &Credential{
		ID:     []byte("c"),
		UserID: user.WebAuthnID(),
	}
	if err := cs.Save(ctx, cred); err != nil {
		t.Fatalf("first Save: %v", err)
	}
	// Saving the same id again is refused: Save creates, Update edits
	// (go-xkms#1295).
	if err := cs.Save(ctx, cred); !errors.Is(err, ErrCredentialAlreadyExists) {
		t.Fatalf("dup Save = %v, want ErrCredentialAlreadyExists", err)
	}
	creds, _ := cs.GetByUserID(ctx, user.WebAuthnID())
	if len(creds) != 1 {
		t.Fatalf("expected 1 cred after dup save, got %d", len(creds))
	}
}

func TestQRDBAdapter_CredentialUpdate(t *testing.T) {
	us, cs, _ := newTestAdapter(t)
	ctx := context.Background()
	user, _ := us.Create(ctx, "ed@example.com", "Ed")
	cred := &Credential{ID: []byte("c"), UserID: user.WebAuthnID(), PublicKey: []byte("v1")}
	if err := cs.Save(ctx, cred); err != nil {
		t.Fatalf("save: %v", err)
	}
	cred.PublicKey = []byte("v2")
	if err := cs.Update(ctx, cred); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, _ := cs.GetByCredentialID(ctx, []byte("c"))
	if string(got.PublicKey) != "v2" {
		t.Fatalf("expected v2, got %q", got.PublicKey)
	}
}

func TestQRDBAdapter_CredentialUpdate_NotFound(t *testing.T) {
	_, cs, _ := newTestAdapter(t)
	cred := &Credential{ID: []byte("missing"), UserID: []byte("1")}
	err := cs.Update(context.Background(), cred)
	if !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("expected ErrCredentialNotFound, got %v", err)
	}
}

func TestQRDBAdapter_CredentialDelete(t *testing.T) {
	us, cs, _ := newTestAdapter(t)
	ctx := context.Background()
	user, _ := us.Create(ctx, "fay@example.com", "Fay")
	cred := &Credential{ID: []byte("c"), UserID: user.WebAuthnID()}
	if err := cs.Save(ctx, cred); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := cs.Delete(ctx, []byte("c")); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := cs.GetByCredentialID(ctx, []byte("c")); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("expected ErrCredentialNotFound after delete, got %v", err)
	}
	// User cred set should be empty
	creds, _ := cs.GetByUserID(ctx, user.WebAuthnID())
	if len(creds) != 0 {
		t.Fatalf("expected 0 creds after delete, got %d", len(creds))
	}
}

func TestQRDBAdapter_CredentialDelete_NotFound(t *testing.T) {
	_, cs, _ := newTestAdapter(t)
	err := cs.Delete(context.Background(), []byte("nope"))
	if !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("expected ErrCredentialNotFound, got %v", err)
	}
}

func TestQRDBAdapter_DeleteByUserID(t *testing.T) {
	us, cs, _ := newTestAdapter(t)
	ctx := context.Background()
	user, _ := us.Create(ctx, "g@example.com", "G")
	for i := 0; i < 3; i++ {
		cred := &Credential{ID: []byte("c-" + strconv.Itoa(i)), UserID: user.WebAuthnID()}
		if err := cs.Save(ctx, cred); err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
	}
	if err := cs.DeleteByUserID(ctx, user.WebAuthnID()); err != nil {
		t.Fatalf("DeleteByUserID: %v", err)
	}
	creds, _ := cs.GetByUserID(ctx, user.WebAuthnID())
	if len(creds) != 0 {
		t.Fatalf("expected 0 creds, got %d", len(creds))
	}
}

func TestQRDBAdapter_UserDeleteCascadesCredentials(t *testing.T) {
	us, cs, _ := newTestAdapter(t)
	ctx := context.Background()
	user, _ := us.Create(ctx, "h@example.com", "H")
	cred := &Credential{ID: []byte("c"), UserID: user.WebAuthnID()}
	if err := cs.Save(ctx, cred); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := us.Delete(ctx, user.WebAuthnID()); err != nil {
		t.Fatalf("user Delete: %v", err)
	}
	// User gone
	if _, err := us.GetByID(ctx, user.WebAuthnID()); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
	// Credential gone
	if _, err := cs.GetByCredentialID(ctx, []byte("c")); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("expected ErrCredentialNotFound, got %v", err)
	}
}

func TestQRDBAdapter_SaveCredential_NilArg(t *testing.T) {
	_, cs, _ := newTestAdapter(t)
	if err := cs.Save(context.Background(), nil); err == nil {
		t.Fatalf("expected error for nil credential")
	}
}

func TestQRDBAdapter_SaveCredential_EmptyID(t *testing.T) {
	_, cs, _ := newTestAdapter(t)
	err := cs.Save(context.Background(), &Credential{UserID: []byte("1")})
	if !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("expected ErrInvalidCredential, got %v", err)
	}
}

func TestQRDBAdapter_SaveUser_NilArg(t *testing.T) {
	us, _, _ := newTestAdapter(t)
	if err := us.Save(context.Background(), nil); err == nil {
		t.Fatalf("expected error for nil user")
	}
}

// TestUserHandleRoundTrip proves a qrdb uint64 user id survives the
// WebAuthn handle encode/decode cycle for representative values, and
// that a malformed (non-8-byte) handle is rejected with a typed error.
func TestUserHandleRoundTrip(t *testing.T) {
	for _, n := range []uint64{0, 1, 42, 1 << 20, 1<<63 + 7, ^uint64(0)} {
		h := HandleFromUserID(n)
		if len(h) != 8 {
			t.Fatalf("id %d: expected 8-byte handle, got %d", n, len(h))
		}
		got, err := UserIDFromHandle(h)
		if err != nil {
			t.Fatalf("id %d: decode: %v", n, err)
		}
		if got != n {
			t.Fatalf("id %d: round-trip got %d", n, got)
		}
	}

	for _, bad := range [][]byte{nil, {}, []byte("1"), make([]byte, 7), make([]byte, 9)} {
		_, err := UserIDFromHandle(bad)
		var ihe *InvalidUserHandleError
		if !errors.As(err, &ihe) {
			t.Fatalf("handle %v: expected *InvalidUserHandleError, got %T (%v)", bad, err, err)
		}
		if ihe.Length != len(bad) {
			t.Fatalf("handle %v: reported length %d", bad, ihe.Length)
		}
	}
}
