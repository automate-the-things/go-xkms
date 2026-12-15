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

package xkms

import (
	"context"
	"errors"
	"fmt"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lookupTenantServicer answers GetTenant with a fixed result.
type lookupTenantServicer struct {
	qrdbsdk.ServiceTenantServicer
	info *qrdbsdk.ServiceTenantInfo
	err  error
}

func (f *lookupTenantServicer) GetTenant(context.Context, string) (*qrdbsdk.ServiceTenantInfo, error) {
	return f.info, f.err
}

// activeTenant is go-qrdb's directory entry of an active tenant acme.
func activeTenant() *qrdbsdk.ServiceTenantInfo {
	return &qrdbsdk.ServiceTenantInfo{ID: "acme", Status: qrdbsdk.TenantStatusActive}
}

// go-qrdb's operational status is what an administrator changes
// (UpdateTenantStatus): a directory entry that is not active refuses login
// and refresh even when the local CA record is absent or active, and an
// empty status (a record older than the field) fails closed.
func TestWebAuthnTenantExists_DirectoryStatusNotActiveIsNotFound(t *testing.T) {
	for name, status := range map[string]qrdbsdk.TenantStatus{
		"suspended": qrdbsdk.TenantStatusSuspended,
		"disabled":  qrdbsdk.TenantStatusDisabled,
		"empty":     "",
	} {
		for recName, records := range map[string]TenantRecords{
			"no record":     nil,
			"active record": &recordsFake{record: &transport.TenantRecord{Status: transport.TenantStatusActive}},
		} {
			t.Run(name+"/"+recName, func(t *testing.T) {
				svc := &XKMSService{}
				svc.SetTenantService(&lookupTenantServicer{info: &qrdbsdk.ServiceTenantInfo{ID: "acme", Status: status}})
				if records != nil {
					svc.SetTenantRecords(records)
				}
				ok, err := svc.WebAuthnTenantExists(context.Background(), "acme")
				require.NoError(t, err)
				assert.False(t, ok)
			})
		}
	}
}

// A directory answer naming another tenant is not a match.
func TestWebAuthnTenantExists_DirectoryEntryForAnotherTenantIsNotFound(t *testing.T) {
	svc := &XKMSService{}
	svc.SetTenantService(&lookupTenantServicer{info: &qrdbsdk.ServiceTenantInfo{ID: "other", Status: qrdbsdk.TenantStatusActive}})

	ok, err := svc.WebAuthnTenantExists(context.Background(), "acme")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestWebAuthnTenantExists_FoundTenant(t *testing.T) {
	svc := &XKMSService{}
	svc.SetTenantService(&lookupTenantServicer{info: activeTenant()})

	ok, err := svc.WebAuthnTenantExists(context.Background(), "acme")
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestWebAuthnTenantExists_MissingTenantIsUnknown(t *testing.T) {
	for name, missing := range map[string]error{
		"sentinel": qrdbsdk.ErrTenantMissing,
		"wrapped":  fmt.Errorf("lookup: %w", qrdbsdk.ErrTenantMissing),
		"deleted":  &TenantDeletedError{},
	} {
		t.Run(name, func(t *testing.T) {
			svc := &XKMSService{}
			svc.SetTenantService(&lookupTenantServicer{err: missing})

			ok, err := svc.WebAuthnTenantExists(context.Background(), "ghost")
			require.NoError(t, err)
			assert.False(t, ok)
		})
	}
}

func TestWebAuthnTenantExists_PropagatesLookupFailure(t *testing.T) {
	storage := errors.New("storage unavailable")
	for name, failure := range map[string]error{
		"storage":  storage,
		"canceled": context.Canceled,
	} {
		t.Run(name, func(t *testing.T) {
			svc := &XKMSService{}
			svc.SetTenantService(&lookupTenantServicer{err: failure})

			ok, err := svc.WebAuthnTenantExists(context.Background(), "acme")
			require.ErrorIs(t, err, failure)
			assert.False(t, ok)
		})
	}
}

// recordsFake answers TenantRecord with a fixed record or error.
type recordsFake struct {
	TenantRecords
	record *transport.TenantRecord
	err    error
}

func (f *recordsFake) TenantRecord(context.Context, string) (*transport.TenantRecord, error) {
	return f.record, f.err
}

// A tenant still present in go-qrdb whose local record is marked deleted
// must read as unknown, as GetTenantDetail does, so login falls to a decoy.
func TestWebAuthnTenantExists_DeletedRecordIsUnknown(t *testing.T) {
	svc := &XKMSService{}
	svc.SetTenantService(&lookupTenantServicer{info: activeTenant()})
	svc.SetTenantRecords(&recordsFake{record: &transport.TenantRecord{Status: transport.TenantStatusDeleted}})

	ok, err := svc.WebAuthnTenantExists(context.Background(), "acme")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestWebAuthnTenantExists_ActiveRecordIsFound(t *testing.T) {
	svc := &XKMSService{}
	svc.SetTenantService(&lookupTenantServicer{info: activeTenant()})
	svc.SetTenantRecords(&recordsFake{record: &transport.TenantRecord{Status: transport.TenantStatusActive}})

	ok, err := svc.WebAuthnTenantExists(context.Background(), "acme")
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestWebAuthnTenantExists_SuspendedRecordIsNotFound(t *testing.T) {
	svc := &XKMSService{}
	svc.SetTenantService(&lookupTenantServicer{info: activeTenant()})
	svc.SetTenantRecords(&recordsFake{record: &transport.TenantRecord{Status: transport.TenantStatusSuspended}})

	ok, err := svc.WebAuthnTenantExists(context.Background(), "acme")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestWebAuthnTenantExists_RecordReadFailurePropagates(t *testing.T) {
	failure := errors.New("records unavailable")
	svc := &XKMSService{}
	svc.SetTenantService(&lookupTenantServicer{info: activeTenant()})
	svc.SetTenantRecords(&recordsFake{err: failure})

	ok, err := svc.WebAuthnTenantExists(context.Background(), "acme")
	require.ErrorIs(t, err, failure)
	assert.False(t, ok)
}

// With no tenant directory wired, existence cannot be answered: reading it
// as "unknown" would decoy every real tenant's login, so it is a
// configuration error the router surfaces.
func TestWebAuthnTenantExists_NoTenantServiceIsAnError(t *testing.T) {
	svc := &XKMSService{}

	ok, err := svc.WebAuthnTenantExists(context.Background(), "acme")
	require.ErrorIs(t, err, ErrTenantServiceNotConfigured)
	assert.False(t, ok)
}
