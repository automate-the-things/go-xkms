//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package ca

import (
	"context"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failingScanStore fails the revocation listing while failScan is set, as
// a revocation store that is briefly unreachable does.
type failingScanStore struct {
	storage.Backend
	failScan error
}

func (f *failingScanStore) Scan(ctx context.Context, prefix string, fn func(string, []byte) error) error {
	if f.failScan != nil {
		return f.failScan
	}
	return f.Backend.Scan(ctx, prefix, fn)
}

// Resuming the hierarchy under an offline root keys each waiting child on
// every read of the stored state. With a password-protected child key, each
// lookup allocates the key's locked password: the resume releases it, so
// repeated reads leave the process allocator's locked bytes where they were.
func TestOfflineRoot_ResumeReleasesKeyPasswords(t *testing.T) {
	f := newOfflineRootFixture(t)
	f.config.Identity[1] = passwordProtectedIdentity(t, f.config.Identity[1], "offline-child-password")
	ca, _ := f.initWaiting(t)

	alloc, err := enclave.ProcessAllocator()
	require.NoError(t, err)
	awaitingIssued(t, ca)

	before := alloc.InUse()
	const n = 50
	for i := 0; i < n; i++ {
		assert.Len(t, awaitingIssued(t, ca), 2)
	}
	after := alloc.InUse()
	require.LessOrEqual(t, after, before,
		"%d resumes grew locked bytes from %d to %d", n, before, after)
}

// The last import stores its certificate and then activates the CA. When
// the activation fails on a transient revocation-store error, the stored
// hierarchy still finishes it: a retry of the same import succeeds and
// leaves the CA working, where the in-process list once had nothing left
// to import.
func TestOfflineRoot_LastImportActivationIsRetryable(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NoError(t, err)
	last := f.root.sign(t, requests[offlineEKCN], nil)

	revocations := ca.revocationStore
	failing := &failingScanStore{Backend: revocations, failScan: assert.AnError}
	ca.revocationStore = failing
	_, err = ca.ImportIssuedCA(ctx, last)
	require.ErrorIs(t, err, assert.AnError)
	require.False(t, ca.IsInitialized())

	failing.failScan = nil
	cn, err := ca.ImportIssuedCA(ctx, last)
	require.NoError(t, err, "the retry completes the activation")
	assert.Equal(t, offlineEKCN, cn)
	assert.True(t, ca.IsInitialized())
	assert.Empty(t, awaitingIssued(t, ca))

	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.ErrorIs(t, err, ErrIssuedCARefused, "another certificate is still refused")
}
