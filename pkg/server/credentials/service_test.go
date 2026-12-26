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

package credentials

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// errGeneric is a sentinel error used in mock stores to simulate failures
// that are neither ErrNotFound nor ErrSecretNotFound.
var errGeneric = errors.New("mock: backend unavailable")

// newSealedBarrier creates a Barrier that is initialized but then re-sealed
// so that any Get/Put/Delete call returns ErrSealed, which is distinct from
// storage.ErrNotFound.
func newSealedBarrier(t *testing.T) *seal.Barrier {
	t.Helper()
	barrier := newTestBarrier(t)
	if err := barrier.Seal(); err != nil {
		t.Fatalf("barrier.Seal: %v", err)
	}
	return barrier
}

// mockErrorPlatformStore is a PlatformStore implementation whose Put, Get, and
// Delete methods always return errGeneric (not ErrSecretNotFound) to trigger
// the non-ErrNotFound error branches in the credential service.
type mockErrorPlatformStore struct{}

func (m *mockErrorPlatformStore) Put(_ context.Context, _ string, _ []byte) error {
	return errGeneric
}

func (m *mockErrorPlatformStore) Get(_ context.Context, _ string) ([]byte, error) {
	return nil, errGeneric
}

func (m *mockErrorPlatformStore) Delete(_ context.Context, _ string) error {
	return errGeneric
}

func (m *mockErrorPlatformStore) Exists(_ context.Context, _ string) (bool, error) {
	return false, errGeneric
}

func (m *mockErrorPlatformStore) List(_ context.Context) ([]string, error) {
	return nil, errGeneric
}

func (m *mockErrorPlatformStore) Reseal(_ context.Context, _ string) error {
	return errGeneric
}

// compile-time check
var _ seal.PlatformStore = (*mockErrorPlatformStore)(nil)

// testLogger returns a logger for test output.
func testLogger() *slog.Logger {
	return slog.Default()
}

// retrieveString retrieves a credential and copies it out of its protected
// buffer for comparison, destroying the buffer before it returns.
func retrieveString(ctx context.Context, svc *Service, name string) (string, error) {
	buf, err := svc.RetrieveCredentialBuffer(ctx, name)
	if err != nil {
		return "", err
	}
	defer buf.Destroy()
	var value string
	err = buf.WithBytes(func(b []byte) error {
		value = string(b)
		return nil
	})
	return value, err
}

// newTestBarrier creates a Barrier backed by in-memory storage with a
// SoftwareStrategy, initializes it, and returns it ready for use.
func newTestBarrier(t *testing.T) *seal.Barrier {
	t.Helper()

	base := storage.NewMemory()
	strategy := seal.NewSoftwareStrategy()

	barrier, err := seal.NewBarrier(
		testLogger(),
		base,
		seal.BarrierConfig{RootKeyPath: "test-root-key"},
		strategy,
	)
	if err != nil {
		t.Fatalf("NewBarrier: %v", err)
	}

	creds, err := seal.CredentialsFor(t.Context(), []byte("test-password"))
	if err != nil {
		t.Fatalf("CredentialsFor: %v", err)
	}
	defer creds.Secret.Destroy()
	if err := barrier.Initialize(context.Background(), creds); err != nil {
		t.Fatalf("barrier.Initialize: %v", err)
	}

	return barrier
}

// newTestPlatformStore creates a SealedPlatformStore backed by the given barrier.
func newTestPlatformStore(t *testing.T, barrier *seal.Barrier) seal.PlatformStore {
	t.Helper()

	store, err := seal.NewPlatformStore(seal.NewBarrierBackend(barrier), testLogger())
	if err != nil {
		t.Fatalf("NewPlatformStore: %v", err)
	}
	return store
}

// --- Constructor tests ---

func TestNewService_ManualStrategy(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if svc.Strategy() != StrategyManual {
		t.Errorf("Strategy() = %q, want %q", svc.Strategy(), StrategyManual)
	}
}

func TestNewService_ManualStrategy_DefaultsWhenEmpty(t *testing.T) {
	svc, err := New(&Config{Strategy: ""}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if svc.Strategy() != StrategyManual {
		t.Errorf("Strategy() = %q, want %q", svc.Strategy(), StrategyManual)
	}
}

func TestNewService_ManualStrategy_NilLogger(t *testing.T) {
	// go-qrdb's credential service refuses a nil logger; New substitutes the
	// default so a nil logger still yields a working service.
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := svc.StoreCredential(t.Context(), "pin", []byte("1234")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}
}

func TestNewService_BarrierStrategy(t *testing.T) {
	barrier := newTestBarrier(t)
	svc, err := New(&Config{Strategy: "barrier"}, nil, barrier, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if svc.Strategy() != "barrier" {
		t.Errorf("Strategy() = %q, want barrier", svc.Strategy())
	}
}

func TestNewService_BarrierStrategy_NilBarrier(t *testing.T) {
	_, err := New(&Config{Strategy: "barrier"}, nil, nil, testLogger())
	if !errors.Is(err, ErrNilBarrier) {
		t.Errorf("New: got %v, want %v", err, ErrNilBarrier)
	}
}

func TestNewService_PlatformStrategy_NilStore(t *testing.T) {
	strategies := []string{"tpm2", "pkcs11", "awskms", "gcpkms", "azurekv", "vault", "passphrase"}
	for _, strategy := range strategies {
		t.Run(strategy, func(t *testing.T) {
			_, err := New(&Config{Strategy: strategy}, nil, nil, testLogger())
			if !errors.Is(err, ErrNilPlatformStore) {
				t.Errorf("New(%s): got %v, want %v", strategy, err, ErrNilPlatformStore)
			}
		})
	}
}

func TestNewService_InvalidStrategy(t *testing.T) {
	_, err := New(&Config{Strategy: "nonexistent"}, nil, nil, testLogger())
	if !errors.Is(err, ErrInvalidStrategy) {
		t.Errorf("New: got %v, want %v", err, ErrInvalidStrategy)
	}
}

// --- StoreCredential tests ---

func TestStoreCredential_Manual(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := svc.StoreCredential(ctx, "pkcs11-pin", []byte("1234")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	val, err := retrieveString(ctx, svc, "pkcs11-pin")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	if string(val) != "1234" {
		t.Errorf("stored value = %q, want %q", string(val), "1234")
	}
}

func TestStoreCredential_EmptyName(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.StoreCredential(context.Background(), "", []byte("value"))
	if !errors.Is(err, ErrEmptyCredentialName) {
		t.Errorf("StoreCredential: got %v, want %v", err, ErrEmptyCredentialName)
	}
}

func TestStoreCredential_WhitespaceName(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.StoreCredential(context.Background(), "   ", []byte("value"))
	if !errors.Is(err, ErrEmptyCredentialName) {
		t.Errorf("StoreCredential: got %v, want %v", err, ErrEmptyCredentialName)
	}
}

func TestStoreCredential_EmptyValue(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.StoreCredential(context.Background(), "name", []byte{})
	if !errors.Is(err, ErrEmptyCredentialValue) {
		t.Errorf("StoreCredential: got %v, want %v", err, ErrEmptyCredentialValue)
	}
}

func TestStoreCredential_NilValue(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.StoreCredential(context.Background(), "name", nil)
	if !errors.Is(err, ErrEmptyCredentialValue) {
		t.Errorf("StoreCredential: got %v, want %v", err, ErrEmptyCredentialValue)
	}
}

// --- RetrieveCredentialBuffer tests ---

func TestRetrieveCredential_Manual_AlreadySubmitted(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := svc.StoreCredential(ctx, "my-pin", []byte("secret")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	val, err := retrieveString(ctx, svc, "my-pin")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	if string(val) != "secret" {
		t.Errorf("RetrieveCredentialBuffer = %q, want %q", string(val), "secret")
	}
}

func TestRetrieveCredential_Manual_NotSubmitted_ContextCancelled(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, err = retrieveString(ctx, svc, "nonexistent")
	if err == nil {
		t.Fatal("RetrieveCredentialBuffer: expected error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("RetrieveCredentialBuffer: got %v, want %v", err, context.DeadlineExceeded)
	}
}

func TestRetrieveCredential_EmptyName(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = retrieveString(context.Background(), svc, "")
	if !errors.Is(err, ErrEmptyCredentialName) {
		t.Errorf("RetrieveCredentialBuffer: got %v, want %v", err, ErrEmptyCredentialName)
	}
}

// --- SubmitCredential tests ---

func TestSubmitCredential_Manual(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := svc.SubmitCredential(ctx, "tpm2-auth", []byte("auth-value")); err != nil {
		t.Fatalf("SubmitCredential: %v", err)
	}

	// Verify retrievable.
	val, err := retrieveString(ctx, svc, "tpm2-auth")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	if string(val) != "auth-value" {
		t.Errorf("RetrieveCredentialBuffer = %q, want %q", string(val), "auth-value")
	}
}

func TestSubmitCredential_AlreadySubmitted(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := svc.SubmitCredential(ctx, "pin", []byte("1234")); err != nil {
		t.Fatalf("first SubmitCredential: %v", err)
	}

	err = svc.SubmitCredential(ctx, "pin", []byte("5678"))
	if !errors.Is(err, ErrCredentialAlreadySubmitted) {
		t.Errorf("second SubmitCredential: got %v, want %v", err, ErrCredentialAlreadySubmitted)
	}
}

func TestSubmitCredential_EmptyName(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.SubmitCredential(context.Background(), "", []byte("value"))
	if !errors.Is(err, ErrEmptyCredentialName) {
		t.Errorf("SubmitCredential: got %v, want %v", err, ErrEmptyCredentialName)
	}
}

func TestSubmitCredential_EmptyValue(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.SubmitCredential(context.Background(), "name", []byte{})
	if !errors.Is(err, ErrEmptyCredentialValue) {
		t.Errorf("SubmitCredential: got %v, want %v", err, ErrEmptyCredentialValue)
	}
}

func TestSubmitCredential_NonManual_DelegatesToStore(t *testing.T) {
	barrier := newTestBarrier(t)
	svc, err := New(&Config{Strategy: "barrier"}, nil, barrier, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := svc.SubmitCredential(ctx, "my-cred", []byte("my-value")); err != nil {
		t.Fatalf("SubmitCredential: %v", err)
	}

	// Verify it was stored in barrier.
	val, err := retrieveString(ctx, svc, "my-cred")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	if string(val) != "my-value" {
		t.Errorf("RetrieveCredentialBuffer = %q, want %q", string(val), "my-value")
	}
}

// TestSubmitCredential_RefusesInternalNamespace proves operators cannot
// submit a credential into the server's reserved xkms-internal. namespace.
func TestSubmitCredential_RefusesInternalNamespace(t *testing.T) {
	const reserved = "xkms-internal.backend-pin-custody.pkcs11-pin"
	for _, tc := range []struct {
		name string
		svc  func(t *testing.T) *Service
	}{
		{name: "manual", svc: func(t *testing.T) *Service {
			svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			return svc
		}},
		{name: "barrier", svc: func(t *testing.T) *Service {
			svc, err := New(&Config{Strategy: "barrier"}, nil, newTestBarrier(t), testLogger())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			return svc
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := tc.svc(t)
			ctx := context.Background()
			err := svc.SubmitCredential(ctx, reserved, []byte("value"))
			if err == nil {
				t.Fatalf("SubmitCredential(%q) succeeded, want a refusal", reserved)
			}
			if !errors.Is(err, ErrReservedCredentialName) {
				t.Fatalf("SubmitCredential(%q) = %v, want ErrReservedCredentialName", reserved, err)
			}
			names, err := svc.ListCredentials(ctx)
			if err != nil {
				t.Fatalf("ListCredentials: %v", err)
			}
			for _, n := range names {
				if n == reserved {
					t.Fatalf("ListCredentials contains the reserved name %q", reserved)
				}
			}
		})
	}
}

// --- DeleteCredential tests ---

func TestDeleteCredential_Manual(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := svc.StoreCredential(ctx, "to-delete", []byte("value")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	if err := svc.DeleteCredential(ctx, "to-delete"); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}

	// Verify it's gone.
	names, err := svc.ListCredentials(ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if slices.Contains(names, "to-delete") {
		t.Error("credential still exists after delete")
	}
}

func TestDeleteCredential_Manual_NotFound(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.DeleteCredential(context.Background(), "nonexistent")
	if !errors.Is(err, ErrCredentialNotFound) {
		t.Errorf("DeleteCredential: got %v, want %v", err, ErrCredentialNotFound)
	}
}

func TestDeleteCredential_EmptyName(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.DeleteCredential(context.Background(), "")
	if !errors.Is(err, ErrEmptyCredentialName) {
		t.Errorf("DeleteCredential: got %v, want %v", err, ErrEmptyCredentialName)
	}
}

// --- AutoUnsealAvailable tests ---

func TestAutoUnsealAvailable_Manual(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if svc.AutoUnsealAvailable() {
		t.Error("AutoUnsealAvailable() = true, want false for manual strategy")
	}
}

func TestAutoUnsealAvailable_Barrier(t *testing.T) {
	barrier := newTestBarrier(t)
	svc, err := New(&Config{Strategy: "barrier"}, nil, barrier, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if !svc.AutoUnsealAvailable() {
		t.Error("AutoUnsealAvailable() = false, want true for barrier strategy")
	}
}

func TestAutoUnsealAvailable_TPM2(t *testing.T) {
	barrier := newTestBarrier(t)
	store := newTestPlatformStore(t, barrier)

	svc, err := New(&Config{Strategy: "tpm2"}, store, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if !svc.AutoUnsealAvailable() {
		t.Error("AutoUnsealAvailable() = false, want true for tpm2 strategy")
	}
}

// --- Strategy tests ---

func TestStrategy(t *testing.T) {
	tests := []struct {
		name          string
		strategy      string
		wantStrategy  string
		needBarrier   bool
		needPlatStore bool
	}{
		{"manual", StrategyManual, StrategyManual, false, false},
		{"barrier", "barrier", "barrier", true, false},
		{"passphrase", "passphrase", "passphrase", false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var barrier *seal.Barrier
			var store seal.PlatformStore
			if tt.needBarrier || tt.needPlatStore {
				barrier = newTestBarrier(t)
			}
			if tt.needPlatStore {
				store = newTestPlatformStore(t, barrier)
			}

			svc, err := New(&Config{Strategy: tt.strategy}, store, barrier, testLogger())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if svc.Strategy() != tt.wantStrategy {
				t.Errorf("Strategy() = %q, want %q", svc.Strategy(), tt.wantStrategy)
			}
		})
	}
}

// --- Barrier round-trip tests ---

func TestStoreRetrieveCredential_Barrier(t *testing.T) {
	barrier := newTestBarrier(t)
	svc, err := New(&Config{Strategy: "barrier"}, nil, barrier, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	cred := []byte("super-secret-pin-1234")

	if err := svc.StoreCredential(ctx, "pkcs11-user-pin", cred); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	retrieved, err := retrieveString(ctx, svc, "pkcs11-user-pin")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	if string(retrieved) != string(cred) {
		t.Errorf("RetrieveCredentialBuffer = %q, want %q", string(retrieved), string(cred))
	}
}

func TestRetrieveCredential_Barrier_NotFound(t *testing.T) {
	barrier := newTestBarrier(t)
	svc, err := New(&Config{Strategy: "barrier"}, nil, barrier, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = retrieveString(context.Background(), svc, "nonexistent")
	if !errors.Is(err, ErrCredentialNotFound) {
		t.Errorf("RetrieveCredentialBuffer: got %v, want %v", err, ErrCredentialNotFound)
	}
}

// --- PlatformStore round-trip tests ---

func TestStoreRetrieveCredential_PlatformStore(t *testing.T) {
	barrier := newTestBarrier(t)
	store := newTestPlatformStore(t, barrier)
	svc, err := New(&Config{Strategy: "passphrase"}, store, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	cred := []byte("platform-secret")

	if err := svc.StoreCredential(ctx, "test-platform-cred", cred); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	retrieved, err := retrieveString(ctx, svc, "test-platform-cred")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	if string(retrieved) != string(cred) {
		t.Errorf("RetrieveCredentialBuffer = %q, want %q", string(retrieved), string(cred))
	}
}

func TestDeleteCredential_PlatformStore(t *testing.T) {
	barrier := newTestBarrier(t)
	store := newTestPlatformStore(t, barrier)
	svc, err := New(&Config{Strategy: "passphrase"}, store, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := svc.StoreCredential(ctx, "to-delete", []byte("val")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	if err := svc.DeleteCredential(ctx, "to-delete"); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}

	_, err = retrieveString(ctx, svc, "to-delete")
	if !errors.Is(err, ErrCredentialNotFound) {
		t.Errorf("RetrieveCredentialBuffer after delete: got %v, want %v", err, ErrCredentialNotFound)
	}
}

func TestDeleteCredential_PlatformStore_NotFound(t *testing.T) {
	barrier := newTestBarrier(t)
	store := newTestPlatformStore(t, barrier)
	svc, err := New(&Config{Strategy: "passphrase"}, store, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.DeleteCredential(context.Background(), "nonexistent")
	if !errors.Is(err, ErrCredentialNotFound) {
		t.Errorf("DeleteCredential: got %v, want %v", err, ErrCredentialNotFound)
	}
}

func TestRetrieveCredential_PlatformStore_NotFound(t *testing.T) {
	barrier := newTestBarrier(t)
	store := newTestPlatformStore(t, barrier)
	svc, err := New(&Config{Strategy: "passphrase"}, store, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = retrieveString(context.Background(), svc, "nonexistent")
	if !errors.Is(err, ErrCredentialNotFound) {
		t.Errorf("RetrieveCredentialBuffer: got %v, want %v", err, ErrCredentialNotFound)
	}
}

// --- StoreCredential overwrites existing value ---

func TestStoreCredential_Manual_Overwrite(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := svc.StoreCredential(ctx, "cred", []byte("old")); err != nil {
		t.Fatalf("StoreCredential (1): %v", err)
	}
	if err := svc.StoreCredential(ctx, "cred", []byte("new")); err != nil {
		t.Fatalf("StoreCredential (2): %v", err)
	}

	val, err := retrieveString(ctx, svc, "cred")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	if string(val) != "new" {
		t.Errorf("value = %q, want %q", string(val), "new")
	}
}

func TestStoreCredential_Barrier_Overwrite(t *testing.T) {
	barrier := newTestBarrier(t)
	svc, err := New(&Config{Strategy: "barrier"}, nil, barrier, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := svc.StoreCredential(ctx, "cred", []byte("old")); err != nil {
		t.Fatalf("StoreCredential (1): %v", err)
	}
	if err := svc.StoreCredential(ctx, "cred", []byte("new")); err != nil {
		t.Fatalf("StoreCredential (2): %v", err)
	}

	val, err := retrieveString(ctx, svc, "cred")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	if string(val) != "new" {
		t.Errorf("value = %q, want %q", string(val), "new")
	}
}

// A store over an existing value is the credential's next version, and the
// replaced version number no longer reads, so one number never names two
// values (go-qrdb#2577).
func TestStoreCredential_OverwriteTakesTheNextVersion(t *testing.T) {
	for _, strategy := range []string{StrategyManual, StrategyBarrier} {
		t.Run(strategy, func(t *testing.T) {
			var barrier *seal.Barrier
			if strategy == StrategyBarrier {
				barrier = newTestBarrier(t)
			}
			svc, err := New(&Config{Strategy: strategy}, nil, barrier, testLogger())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			store, ok := svc.store.(*qrdbsdk.VersionedCredentialService)
			if !ok {
				t.Fatalf("store is %T, want *VersionedCredentialService", svc.store)
			}

			ctx := context.Background()
			for i, value := range []string{"old", "new"} {
				if err := svc.StoreCredential(ctx, "cred", []byte(value)); err != nil {
					t.Fatalf("StoreCredential(%s): %v", value, err)
				}
				versions, err := store.ListCredentialVersions(ctx, "cred")
				if err != nil {
					t.Fatalf("ListCredentialVersions after %s: %v", value, err)
				}
				current := slices.IndexFunc(versions, func(v qrdbsdk.CredentialVersion) bool { return v.IsCurrent })
				if current < 0 {
					t.Fatalf("no current version after %s: %+v", value, versions)
				}
				if got, want := versions[current].Version, uint64(i+1); got != want {
					t.Errorf("current version after %s = %d, want %d", value, got, want)
				}
			}

			replaced, err := store.RetrieveCredentialVersionBuffer(ctx, "cred", 1)
			if err == nil {
				replaced.Destroy()
				t.Fatal("the replaced version 1 still reads")
			}
		})
	}
}

// --- isPlatformStrategy test ---

func TestIsPlatformStrategy(t *testing.T) {
	tests := []struct {
		strategy string
		want     bool
	}{
		{StrategyManual, false},
		{"barrier", false},
		{"tpm2", true},
		{"pkcs11", true},
		{"awskms", true},
		{"gcpkms", true},
		{"azurekv", true},
		{"vault", true},
		{"passphrase", true},
	}

	for _, tt := range tests {
		t.Run(tt.strategy, func(t *testing.T) {
			if got := isPlatformStrategy(tt.strategy); got != tt.want {
				t.Errorf("isPlatformStrategy(%q) = %v, want %v", tt.strategy, got, tt.want)
			}
		})
	}
}

// --- validateInput test ---

func TestValidateInput(t *testing.T) {
	tests := []struct {
		name    string
		credNm  string
		value   []byte
		wantErr error
	}{
		{"valid", "name", []byte("val"), nil},
		{"empty name", "", []byte("val"), ErrEmptyCredentialName},
		{"whitespace name", "  \t ", []byte("val"), ErrEmptyCredentialName},
		{"nil value", "name", nil, ErrEmptyCredentialValue},
		{"empty value", "name", []byte{}, ErrEmptyCredentialValue},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateInput(tt.credNm, tt.value)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("validateInput(%q, %v) = %v, want %v", tt.credNm, tt.value, err, tt.wantErr)
			}
		})
	}
}

// --- Value isolation tests ---

func TestStoreCredential_Manual_ValueIsolation(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	original := []byte("sensitive")
	if err := svc.StoreCredential(ctx, "iso-test", original); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	// Mutate the original slice -- should not affect stored value.
	original[0] = 'X'

	val, err := retrieveString(ctx, svc, "iso-test")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer: %v", err)
	}
	if string(val) != "sensitive" {
		t.Errorf("stored value was mutated: got %q, want %q", string(val), "sensitive")
	}
}

func TestRetrieveCredential_Manual_ReturnIsolation(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	if err := svc.StoreCredential(ctx, "iso-test2", []byte("original")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	buf, err := svc.RetrieveCredentialBuffer(ctx, "iso-test2")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer (1): %v", err)
	}
	defer buf.Destroy()

	// Mutate the returned buffer.
	if err := buf.WithBytes(func(b []byte) error {
		b[0] = 'X'
		return nil
	}); err != nil {
		t.Fatalf("WithBytes: %v", err)
	}

	val2, err := retrieveString(ctx, svc, "iso-test2")
	if err != nil {
		t.Fatalf("RetrieveCredentialBuffer (2): %v", err)
	}
	if val2 != "original" {
		t.Errorf("stored value was mutated via return: got %q, want %q", val2, "original")
	}
}

// --- Barrier non-ErrNotFound error branch tests ---

// TestStoreCredential_Barrier_BackendError exercises the storeBarrier error
// branch when the barrier's Put returns an error that is not storage.ErrNotFound.
// Using a sealed (not-yet-unsealed) barrier guarantees ErrSealed is returned.
func TestStoreCredential_Barrier_BackendError(t *testing.T) {
	barrier := newSealedBarrier(t)
	svc, err := New(&Config{Strategy: "barrier"}, nil, barrier, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.StoreCredential(context.Background(), "cred", []byte("val"))
	if err == nil {
		t.Fatal("StoreCredential: expected error, got nil")
	}
	// The error must NOT be ErrCredentialNotFound (that would mean it was a
	// NotFound error, which the sealed barrier does not produce on Put).
	if errors.Is(err, ErrCredentialNotFound) {
		t.Errorf("StoreCredential: got ErrCredentialNotFound, want backend error")
	}
}

// TestRetrieveCredential_Barrier_BackendError exercises the retrieveBarrier
// error branch when barrier.Get returns a non-ErrNotFound error.
// TestDeleteCredential_Barrier_BackendError exercises the deleteBarrier error
// branch when barrier.Delete returns a non-ErrNotFound error.
func TestDeleteCredential_Barrier_BackendError(t *testing.T) {
	barrier := newSealedBarrier(t)
	svc, err := New(&Config{Strategy: "barrier"}, nil, barrier, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.DeleteCredential(context.Background(), "cred")
	if err == nil {
		t.Fatal("DeleteCredential: expected error, got nil")
	}
	if errors.Is(err, ErrCredentialNotFound) {
		t.Errorf("DeleteCredential: got ErrCredentialNotFound, want backend error")
	}
}

// metaGetFailBackend fails the failOn-th Get of a credential metadata
// sidecar once armed is set; every other call reaches the memory backend.
type metaGetFailBackend struct {
	storage.Backend
	armed  atomic.Bool
	calls  atomic.Int32
	failOn int32
}

// PutAllIfAllUnchanged forwards the wrapped backend's guarded batch: the
// embedded storage.Backend interface hides it, and the barrier refuses a
// backend without one.
func (b *metaGetFailBackend) PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	gb, ok := b.Backend.(storage.GuardedBatcher)
	if !ok {
		return false, fmt.Errorf("wrapped backend %T has no guarded batch", b.Backend)
	}
	return gb.PutAllIfAllUnchanged(ctx, guards, writes)
}

func (b *metaGetFailBackend) Get(ctx context.Context, key string) ([]byte, error) {
	if b.armed.Load() && strings.HasPrefix(key, "__sys:credential-meta/") && b.calls.Add(1) == b.failOn {
		return nil, errors.New("transient metadata read failure")
	}
	return b.Backend.Get(ctx, key)
}

// TestDeleteCredential_Barrier_MetadataReadErrorLeavesNoHistory: a
// transient metadata read failure during delete either fails the delete
// or still removes every historical version; it never reports success
// while an earlier value stays in the barrier.
func TestDeleteCredential_Barrier_MetadataReadErrorLeavesNoHistory(t *testing.T) {
	for _, failOn := range []int32{1, 2} {
		t.Run(fmt.Sprintf("meta-get-%d", failOn), func(t *testing.T) {
			ctx := context.Background()
			base := &metaGetFailBackend{Backend: storage.NewMemory(), failOn: failOn}
			barrier, err := seal.NewBarrier(testLogger(), base, seal.BarrierConfig{RootKeyPath: "test-root-key"}, seal.NewSoftwareStrategy())
			if err != nil {
				t.Fatalf("NewBarrier: %v", err)
			}
			creds, err := seal.CredentialsFor(t.Context(), []byte("test-password"))
			if err != nil {
				t.Fatalf("CredentialsFor: %v", err)
			}
			defer creds.Secret.Destroy()
			if err := barrier.Initialize(ctx, creds); err != nil {
				t.Fatalf("barrier.Initialize: %v", err)
			}
			svc, err := New(&Config{Strategy: "barrier"}, nil, barrier, testLogger())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if err := svc.StoreCredential(ctx, "pin", []byte("old-pin")); err != nil {
				t.Fatalf("StoreCredential: %v", err)
			}
			versioned, ok := svc.store.(*qrdbsdk.VersionedCredentialService)
			if !ok {
				t.Fatalf("store is %T, want the versioned credential service", svc.store)
			}
			if _, err := versioned.RotateCredential(ctx, "pin", qrdbsdk.RotateOptions{NewValue: []byte("new-pin"), GracePeriod: time.Hour}); err != nil {
				t.Fatalf("RotateCredential: %v", err)
			}
			versions, err := barrier.List(ctx, "__sys:credential-versions/"+base64.RawURLEncoding.EncodeToString([]byte("pin"))+"/")
			if err != nil || len(versions) == 0 {
				t.Fatalf("expected a historical version before delete: %v %v", versions, err)
			}

			base.armed.Store(true)
			delErr := svc.DeleteCredential(ctx, "pin")
			base.armed.Store(false)
			if delErr != nil {
				// Failed closed: a healthy retry removes everything.
				if err := svc.DeleteCredential(ctx, "pin"); err != nil {
					t.Fatalf("DeleteCredential retry: %v", err)
				}
			}
			left, err := barrier.List(ctx, "credentials/pin")
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if len(left) != 0 {
				t.Fatalf("delete reported success (first err %v) but barrier keys remain: %v", delErr, left)
			}
		})
	}
}

// --- PlatformStore non-ErrSecretNotFound error branch tests ---

// TestStoreCredential_PlatformStore_BackendError exercises the storePlatform
// error branch when platformStore.Put returns a non-ErrSecretNotFound error.
func TestStoreCredential_PlatformStore_BackendError(t *testing.T) {
	svc, err := New(&Config{Strategy: "passphrase"}, &mockErrorPlatformStore{}, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.StoreCredential(context.Background(), "cred", []byte("val"))
	if err == nil {
		t.Fatal("StoreCredential: expected error, got nil")
	}
	if !errors.Is(err, errGeneric) {
		t.Errorf("StoreCredential: got %v, want errGeneric", err)
	}
}

// TestRetrieveCredential_PlatformStore_BackendError exercises the
// retrievePlatform error branch when platformStore.Get returns a
// non-ErrSecretNotFound error.
func TestRetrieveCredential_PlatformStore_BackendError(t *testing.T) {
	svc, err := New(&Config{Strategy: "passphrase"}, &mockErrorPlatformStore{}, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = retrieveString(context.Background(), svc, "cred")
	if err == nil {
		t.Fatal("RetrieveCredentialBuffer: expected error, got nil")
	}
	if !errors.Is(err, errGeneric) {
		t.Errorf("RetrieveCredentialBuffer: got %v, want errGeneric", err)
	}
}

// TestDeleteCredential_PlatformStore_BackendError exercises the deletePlatform
// error branch when platformStore.Delete returns a non-ErrSecretNotFound error.
func TestDeleteCredential_PlatformStore_BackendError(t *testing.T) {
	svc, err := New(&Config{Strategy: "passphrase"}, &mockErrorPlatformStore{}, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = svc.DeleteCredential(context.Background(), "cred")
	if err == nil {
		t.Fatal("DeleteCredential: expected error, got nil")
	}
	if !errors.Is(err, errGeneric) {
		t.Errorf("DeleteCredential: got %v, want errGeneric", err)
	}
}

// --- ListCredentials tests ---

// TestListCredentials_Manual walks the manual strategy: an empty store, then
// submitted names, reported sorted.
func TestListCredentials_Manual(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	names, err := svc.ListCredentials(ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(names) != 0 {
		t.Fatalf("expected no credentials, got %v", names)
	}

	// Submitted out of alphabetical order so the sort is actually proven.
	for _, name := range []string{"pkcs11-user-pin", "aws-kms-key", "vault-token"} {
		if err := svc.SubmitCredential(ctx, name, []byte("secret-value")); err != nil {
			t.Fatalf("SubmitCredential(%s): %v", name, err)
		}
	}

	names, err = svc.ListCredentials(ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}

	want := []string{"aws-kms-key", "pkcs11-user-pin", "vault-token"}
	if len(names) != len(want) {
		t.Fatalf("expected %d credentials, got %v", len(want), names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Errorf("names[%d] = %q, want %q (result must be sorted)", i, names[i], want[i])
		}
	}
}

// TestListCredentials_NeverReturnsValues is the security property: the
// listing reports names only. A value crossing this boundary would create a
// read path for sealed material that no other API offers.
func TestListCredentials_NeverReturnsValues(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	const secret = "TOP-SECRET-PIN-VALUE"
	if err := svc.SubmitCredential(ctx, "pkcs11-user-pin", []byte(secret)); err != nil {
		t.Fatalf("SubmitCredential: %v", err)
	}

	names, err := svc.ListCredentials(ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	for _, name := range names {
		if strings.Contains(name, secret) {
			t.Fatal("credential value must never appear in a listing")
		}
	}
}

// TestListCredentials_Barrier proves the barrier strategy lists what it
// stored, with the storage namespace stripped back off.
func TestListCredentials_Barrier(t *testing.T) {
	barrier := newTestBarrier(t)
	svc, err := New(&Config{Strategy: "barrier"}, nil, barrier, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	if err := svc.StoreCredential(ctx, "tpm-owner-auth", []byte("secret-value")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	names, err := svc.ListCredentials(ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(names) != 1 || names[0] != "tpm-owner-auth" {
		t.Fatalf("expected [tpm-owner-auth] with the namespace stripped, got %v", names)
	}
}

// TestListCredentials_Platform proves the platform strategy round-trips a
// stored credential through the listing.
func TestListCredentials_Platform(t *testing.T) {
	barrier := newTestBarrier(t)
	store := newTestPlatformStore(t, barrier)
	svc, err := New(&Config{Strategy: "tpm2"}, store, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	if err := svc.StoreCredential(ctx, "pkcs11-user-pin", []byte("secret-value")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	names, err := svc.ListCredentials(ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(names) != 1 || names[0] != "pkcs11-user-pin" {
		t.Fatalf("expected [pkcs11-user-pin], got %v", names)
	}
}

// TestListCredentials_PlatformIgnoresForeignKeys proves the listing reports
// only the credential namespace. The PlatformStore holds other secrets, and
// reporting them as credentials would misinform an operator deciding whether
// a ceremony is complete.
func TestListCredentials_PlatformIgnoresForeignKeys(t *testing.T) {
	barrier := newTestBarrier(t)
	store := newTestPlatformStore(t, barrier)
	ctx := context.Background()

	// A secret written outside the credential namespace.
	if err := store.Put(ctx, "some-other-secret", []byte("unrelated")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	svc, err := New(&Config{Strategy: "tpm2"}, store, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := svc.StoreCredential(ctx, "pkcs11-user-pin", []byte("secret-value")); err != nil {
		t.Fatalf("StoreCredential: %v", err)
	}

	names, err := svc.ListCredentials(ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(names) != 1 || names[0] != "pkcs11-user-pin" {
		t.Fatalf("expected only the credential-namespaced entry, got %v", names)
	}
}

// TestListCredentials_PlatformError proves a store failure surfaces rather
// than being reported as an empty credential set — "none submitted" and "we
// could not tell" must not look the same to an operator.
func TestListCredentials_PlatformError(t *testing.T) {
	svc, err := New(&Config{Strategy: "tpm2"}, &mockErrorPlatformStore{}, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err := svc.ListCredentials(context.Background()); err == nil {
		t.Fatal("expected an error when the platform store fails")
	}
}

// TestListCredentials_DeleteRemovesName proves a deleted credential drops out
// of the listing.
func TestListCredentials_DeleteRemovesName(t *testing.T) {
	svc, err := New(&Config{Strategy: StrategyManual}, nil, nil, testLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	if err := svc.SubmitCredential(ctx, "pkcs11-user-pin", []byte("secret-value")); err != nil {
		t.Fatalf("SubmitCredential: %v", err)
	}
	if err := svc.DeleteCredential(ctx, "pkcs11-user-pin"); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}

	names, err := svc.ListCredentials(ctx)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(names) != 0 {
		t.Fatalf("expected the deleted credential to be gone, got %v", names)
	}
}

func TestInNamespace_CredentialKeys(t *testing.T) {
	for _, name := range []string{"credentials/db", "/credentials/db", "x/../credentials/db", "credentials//db"} {
		if !InNamespace(name) {
			t.Errorf("InNamespace(%q) = false, want true", name)
		}
	}
}

func TestInNamespace_OtherKeys(t *testing.T) {
	for _, name := range []string{"", "credentials", "vault-token", "my-credentials/db", "credentialsdb", "credentials/../db"} {
		if InNamespace(name) {
			t.Errorf("InNamespace(%q) = true, want false", name)
		}
	}
}
