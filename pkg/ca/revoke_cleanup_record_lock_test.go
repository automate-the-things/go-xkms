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

package ca

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// pausingRecordStore pauses the next write of an issued-key record: it
// sends on writing, then waits on release before writing.
type pausingRecordStore struct {
	storage.Backend
	pause   atomic.Bool
	writing chan struct{}
	release chan struct{}
}

func (p *pausingRecordStore) Put(ctx context.Context, key string, value []byte) error {
	if strings.HasPrefix(key, issuedKeyPrefix) && p.pause.CompareAndSwap(true, false) {
		p.writing <- struct{}{}
		<-p.release
	}
	return p.Backend.Put(ctx, key, value)
}

// TestRevokeCert_ReadsIssuedKeyRecordAfterIssuanceFinishes: an issuance
// that has published its certificate but not yet written its issued-key
// record is revoked with DeleteKeys meanwhile. The cleanup waits for the
// issuance, reads the record it wrote and deletes the key; it never reports
// success while the key it recorded stays behind.
func TestRevokeCert_ReadsIssuedKeyRecordAfterIssuanceFinishes(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "record-race.example.com"

	store := &pausingRecordStore{
		Backend: ca.revocationStore,
		writing: make(chan struct{}),
		release: make(chan struct{}),
	}
	ca.revocationStore = store
	store.pause.Store(true)

	attrs := sharedKeyAttrs(cn)
	issued := make(chan error, 1)
	go func() {
		_, err := ca.IssueCertificate(context.Background(), &CertificateRequest{
			TenantID:      testTenant,
			Subject:       Subject{CommonName: cn},
			Valid:         365,
			KeyAttributes: attrs,
		})
		issued <- err
	}()

	// The certificate is published; its issued-key record is not written.
	<-store.writing
	cert, err := ca.certStore.GetCertificate(cn)
	require.NoError(t, err)

	revoked := make(chan error, 1)
	go func() {
		revoked <- ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true})
	}()
	select {
	case <-revoked:
		t.Fatal("the cleanup finished while the issuance still held its name")
	case <-time.After(300 * time.Millisecond):
	}
	close(store.release)

	require.NoError(t, <-issued)
	require.NoError(t, <-revoked)

	_, err = ca.keyStore.Signer(ctx, sharedKeyAttrs(cn))
	require.Error(t, err, "the key the issuance recorded is deleted")
	_, err = ca.certStore.GetCertificate(cn)
	require.Error(t, err, "the certificate is deleted")
}
