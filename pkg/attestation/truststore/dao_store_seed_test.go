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

package truststore

import (
	"context"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/stretchr/testify/require"
)

// legacyTrustCertEntity is the stored shape of a trust root written before
// the config_seeded and removed fields existed.
type legacyTrustCertEntity struct {
	ID          uint64    `json:"id"`
	Fingerprint string    `json:"fingerprint" index:"unique"`
	Purpose     string    `json:"purpose" index:"true"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	Algorithm   string    `json:"algorithm"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	PEM         string    `json:"pem"`
	Source      string    `json:"source"`
	AddedAt     time.Time `json:"added_at"`
}

func (e *legacyTrustCertEntity) EntityID() uint64      { return e.ID }
func (e *legacyTrustCertEntity) SetEntityID(id uint64) { e.ID = id }

// runBounded runs fn and fails the test if it has not returned within d:
// a hang is reported as a failure, not a stuck test binary.
func runBounded(t *testing.T, d time.Duration, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		t.Fatalf("call did not return within %s", d)
		return nil
	}
}

// TestDAOStore_ConfigSeed_LegacyRecordIsSeeded: a root stored without the
// config_seeded and removed fields (written before they existed) is adopted
// by the config import; startup does not spin on a swap that cannot match.
func TestDAOStore_ConfigSeed_LegacyRecordIsSeeded(t *testing.T) {
	backend := storage.NewMemory()
	t.Cleanup(func() { backend.Close() })
	kvStore, err := kvadapter.New(backend)
	require.NoError(t, err)
	store, err := NewDAOStore(dao.NewStoreFactory(kvStore))
	require.NoError(t, err)
	legacyDAO, err := dao.New(dao.NewStoreFactory(kvStore), DatabaseName, trustCertEntityType,
		func() *legacyTrustCertEntity { return &legacyTrustCertEntity{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewFieldHashGenerator("Fingerprint")),
	)
	require.NoError(t, err)
	ctx := context.Background()

	cert := generateTestCert(t, "Legacy CA")
	fp := Fingerprint(cert)
	legacy := &legacyTrustCertEntity{
		Fingerprint: fp,
		Purpose:     string(PurposeIDevIDIssuer),
		Subject:     cert.Subject.String(),
		Issuer:      cert.Issuer.String(),
		Algorithm:   algorithmName(cert.PublicKeyAlgorithm),
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		PEM:         string(pem.EncodeToMemory(&pem.Block{Type: pemBlockType, Bytes: cert.Raw})),
		Source:      "operator",
		AddedAt:     time.Now().UTC(),
	}
	legacy.SetEntityID(store.computeID(fp))
	require.NoError(t, legacyDAO.Save(ctx, legacy))

	err = runBounded(t, 10*time.Second, func() error {
		return store.Add(ctx, cert, &AddCertificateOptions{Purpose: PurposeIDevIDIssuer, Source: SourceConfig})
	})
	require.ErrorIs(t, err, ErrCertificateExists)

	stored, err := store.dao.Get(ctx, store.computeID(fp))
	require.NoError(t, err)
	require.True(t, stored.ConfigSeeded, "the legacy root is recorded as a config root")
	require.False(t, stored.Removed)
	require.Equal(t, string(PurposeIDevIDIssuer), stored.Purpose)
}

// neverSwapDAO reports every swap as lost and every re-read as the same
// unseeded record: a swap that can never succeed.
type neverSwapDAO struct {
	qrdbsdk.GenericDAO[*TrustCertEntity]
	record *TrustCertEntity
	swaps  int
}

func (n *neverSwapDAO) CompareAndSwap(_ context.Context, _, _ *TrustCertEntity) (bool, error) {
	n.swaps++
	return false, nil
}

func (n *neverSwapDAO) Get(_ context.Context, _ uint64) (*TrustCertEntity, error) {
	e := *n.record
	return &e, nil
}

// TestDAOStore_MarkConfigSeeded_NeverSwapsReturnsError: a swap that never
// succeeds ends with an error after a bounded number of attempts.
func TestDAOStore_MarkConfigSeeded_NeverSwapsReturnsError(t *testing.T) {
	store := newTestDAOTrustStore(t)
	record := &TrustCertEntity{ID: 7, Fingerprint: "ab", Purpose: string(PurposeIDevIDIssuer)}
	never := &neverSwapDAO{GenericDAO: store.dao, record: record}
	store.dao = never

	err := runBounded(t, 10*time.Second, func() error {
		return store.markConfigSeeded(context.Background(), record)
	})
	require.ErrorIs(t, err, ErrConfigSeedConflict)
	require.Equal(t, maxConfigSeedAttempts, never.swaps)
}

// TestDAOStore_MarkConfigSeeded_HonoursContext: a cancelled context stops
// the retry loop with the context's error.
func TestDAOStore_MarkConfigSeeded_HonoursContext(t *testing.T) {
	store := newTestDAOTrustStore(t)
	record := &TrustCertEntity{ID: 7, Fingerprint: "ab", Purpose: string(PurposeIDevIDIssuer)}
	store.dao = &neverSwapDAO{GenericDAO: store.dao, record: record}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := runBounded(t, 10*time.Second, func() error {
		return store.markConfigSeeded(ctx, record)
	})
	require.True(t, errors.Is(err, context.Canceled), "got %v", err)
}
