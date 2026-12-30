//go:build codec_json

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

package handlers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
)

// interleavingFactory hands out a binding store whose first Get, once it has
// read the binding, runs between first before returning the value read: a
// second service sharing the store acts between this service's read and its
// write.
type interleavingFactory struct {
	storage.Factory
	once    sync.Once
	between func()
}

func (f *interleavingFactory) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	dao, err := f.Factory.ExternalAccountBindingDAO()
	if err != nil {
		return nil, err
	}
	return &interleavingBindingDAO{GenericDAO: dao, f: f}, nil
}

type interleavingBindingDAO struct {
	qrdbsdk.GenericDAO[*entities.ExternalAccountBinding]
	f *interleavingFactory
}

func (d *interleavingBindingDAO) Get(ctx context.Context, id uint64) (*entities.ExternalAccountBinding, error) {
	b, err := d.GenericDAO.Get(ctx, id)
	if err == nil {
		d.f.once.Do(d.f.between)
	}
	return b, err
}

func saveActiveBinding(t *testing.T, factory storage.Factory, kid string) *entities.ExternalAccountBinding {
	t.Helper()
	dao, err := factory.ExternalAccountBindingDAO()
	require.NoError(t, err)
	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusActive,
	}
	require.NoError(t, dao.Save(context.Background(), binding))
	return binding
}

func storedBinding(t *testing.T, factory storage.Factory, kid string) *entities.ExternalAccountBinding {
	t.Helper()
	dao, err := factory.ExternalAccountBindingDAO()
	require.NoError(t, err)
	b, err := dao.Get(context.Background(), entities.StringToEntityID(kid))
	require.NoError(t, err)
	return b
}

// TestClaimBinding_TwoServicesSharingAStoreAdmitOneAccount: two services
// sharing one binding store each read the binding as active; only the one
// whose claim the store takes first binds it, the other is refused, and the
// stored claim names the first.
func TestClaimBinding_TwoServicesSharingAStoreAdmitOneAccount(t *testing.T) {
	ctx := context.Background()
	shared := setupTestStorage(t)
	saveActiveBinding(t, shared, "shared-kid")

	other := &RestService{storageFactory: shared, logger: slog.New(slog.DiscardHandler)}
	const accountA, accountB = uint64(1001), uint64(2002)
	var otherErr error
	racing := &interleavingFactory{Factory: shared, between: func() {
		_, unlock, err := other.claimBinding(ctx, "shared-kid", accountB)
		otherErr = err
		if unlock != nil {
			unlock()
		}
	}}
	first := &RestService{storageFactory: racing, logger: slog.New(slog.DiscardHandler)}

	_, unlock, err := first.claimBinding(ctx, "shared-kid", accountA)
	if unlock != nil {
		unlock()
	}
	require.NoError(t, otherErr, "the service that wrote first holds the claim")
	require.ErrorIs(t, err, errBindingAlreadyUsed, "a claim over a binding another service took is refused")
	assert.Equal(t, accountB, storedBinding(t, shared, "shared-kid").AccountID)
}

// TestClaimBinding_PendingClaimIsResumedByItsOwnKey: a binding claimed for an
// account that was never saved (the process stopped between the claim and
// the account write) is not lost. The same account key verifies and claims
// it again; any other key is still refused.
func TestClaimBinding_PendingClaimIsResumedByItsOwnKey(t *testing.T) {
	ctx := context.Background()
	factory := setupTestStorage(t)
	saveActiveBinding(t, factory, "crash-kid")
	svc := &RestService{storageFactory: factory, logger: slog.New(slog.DiscardHandler)}

	ownKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ownJWK := &jose.JSONWebKey{Key: &ownKey.PublicKey}
	ownID, err := AccountIDFromPublicKey(&ownKey.PublicKey)
	require.NoError(t, err)

	// The claim is stored; the account save never runs.
	_, unlock, err := svc.claimBinding(ctx, "crash-kid", ownID)
	require.NoError(t, err)
	unlock()

	const url = "https://acme.test/acme/new-account"
	macKey := []byte("0123456789abcdef0123456789abcdef")
	verifier := newBindingVerifier(newBindingLookup(factory), url)
	binding, err := verifier.Verify(ctx, createCoverageEABJWS(t, macKey, "crash-kid", url, ownJWK), ownJWK)
	require.NoError(t, err, "the key that made the pending claim verifies again")
	claimed, unlock, err := svc.claimBinding(ctx, binding.ID, ownID)
	require.NoError(t, err, "the pending claim is resumed")
	unlock()
	assert.Equal(t, ownID, claimed.AccountID)

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherJWK := &jose.JSONWebKey{Key: &otherKey.PublicKey}
	otherID, err := AccountIDFromPublicKey(&otherKey.PublicKey)
	require.NoError(t, err)
	_, err = verifier.Verify(ctx, createCoverageEABJWS(t, macKey, "crash-kid", url, otherJWK), otherJWK)
	require.ErrorIs(t, err, storage.ErrExternalAccountBindingUsed, "another key cannot take the claim")
	_, _, err = svc.claimBinding(ctx, "crash-kid", otherID)
	require.ErrorIs(t, err, errBindingAlreadyUsed)
}

// TestClaimBinding_ExpiredPendingClaimIsNotResumed: once the binding has
// expired, not even the account key that claimed it can resume the claim.
func TestClaimBinding_ExpiredPendingClaimIsNotResumed(t *testing.T) {
	ctx := context.Background()
	factory := setupTestStorage(t)
	saveActiveBinding(t, factory, "expired-kid")
	svc := &RestService{storageFactory: factory, logger: slog.New(slog.DiscardHandler)}
	const account = uint64(1001)
	_, unlock, err := svc.claimBinding(ctx, "expired-kid", account)
	require.NoError(t, err)
	unlock()

	stored := storedBinding(t, factory, "expired-kid")
	past := time.Now().Add(-time.Hour)
	stored.ExpiresAt = &past
	bindings, err := factory.ExternalAccountBindingDAO()
	require.NoError(t, err)
	require.NoError(t, bindings.Save(ctx, stored))
	_, _, err = svc.claimBinding(ctx, "expired-kid", account)
	require.ErrorIs(t, err, errBindingAlreadyUsed)
}

// TestReturnClaim_ResumedClaimStaysUsed: a service claims a binding, and a
// second service sharing the store resumes that pending claim and saves the
// account. Neither the first service's failed account save nor a failed save
// of the second gives the binding back: another key could then use it again.
func TestReturnClaim_ResumedClaimStaysUsed(t *testing.T) {
	ctx := context.Background()
	shared := setupTestStorage(t)
	saveActiveBinding(t, shared, "resume-kid")
	const account, stranger = uint64(1001), uint64(2002)
	first := &RestService{storageFactory: shared, logger: slog.New(slog.DiscardHandler)}
	second := &RestService{storageFactory: shared, logger: slog.New(slog.DiscardHandler)}
	accounts, err := shared.AccountDAO()
	require.NoError(t, err)

	firstClaim, unlock, err := first.claimBinding(ctx, "resume-kid", account)
	require.NoError(t, err)
	unlock()
	secondClaim, unlock, err := second.claimBinding(ctx, "resume-kid", account)
	require.NoError(t, err)
	unlock()

	first.returnClaim(ctx, firstClaim, accounts)
	require.Equal(t, entities.EABStatusUsed, storedBinding(t, shared, "resume-kid").Status,
		"the first claim was taken over and is no longer the first service's to undo")
	second.returnClaim(ctx, secondClaim, accounts)
	require.Equal(t, entities.EABStatusUsed, storedBinding(t, shared, "resume-kid").Status,
		"the first request may have saved the account of a resumed claim")
	_, _, err = second.claimBinding(ctx, "resume-kid", stranger)
	require.ErrorIs(t, err, errBindingAlreadyUsed)
}

// TestReturnClaim_ReopensOnlyAnUnsavedClaim: a claim is undone when its
// account was not saved, and kept when the failed save stored it after all.
func TestReturnClaim_ReopensOnlyAnUnsavedClaim(t *testing.T) {
	ctx := context.Background()
	factory := setupTestStorage(t)
	svc := &RestService{storageFactory: factory, logger: slog.New(slog.DiscardHandler)}
	accounts, err := factory.AccountDAO()
	require.NoError(t, err)
	for _, tc := range []struct {
		kid   string
		saved bool
		want  string
	}{
		{"unsaved-kid", false, entities.EABStatusActive},
		{"saved-kid", true, entities.EABStatusUsed},
	} {
		saveActiveBinding(t, factory, tc.kid)
		claim, unlock, err := svc.claimBinding(ctx, tc.kid, 77)
		require.NoError(t, err)
		unlock()
		if tc.saved {
			require.NoError(t, accounts.Save(ctx, &entities.ACMEAccount{ID: 77}))
		}
		svc.returnClaim(ctx, claim, accounts)
		assert.Equal(t, tc.want, storedBinding(t, factory, tc.kid).Status, tc.kid)
	}
}

// TestClaimBinding_ResumeLosingTheStoreIsRetryable: a pending claim that
// changes while it is resumed is an error the client may retry, not a
// binding another account used.
func TestClaimBinding_ResumeLosingTheStoreIsRetryable(t *testing.T) {
	ctx := context.Background()
	shared := setupTestStorage(t)
	saveActiveBinding(t, shared, "raced-kid")
	const account = uint64(1001)
	other := &RestService{storageFactory: shared, logger: slog.New(slog.DiscardHandler)}
	_, unlock, err := other.claimBinding(ctx, "raced-kid", account)
	require.NoError(t, err)
	unlock()
	racing := &interleavingFactory{Factory: shared, between: func() {
		_, unlock, err := other.claimBinding(ctx, "raced-kid", account)
		assert.NoError(t, err)
		if unlock != nil {
			unlock()
		}
	}}
	svc := &RestService{storageFactory: racing, logger: slog.New(slog.DiscardHandler)}
	_, _, err = svc.claimBinding(ctx, "raced-kid", account)
	require.ErrorIs(t, err, errBindingClaimRaced)
	require.NotErrorIs(t, err, errBindingAlreadyUsed)
}
