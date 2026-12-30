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

// TestIssueCertificate_RecordsIssuedKeyBeforePublication: an issuance
// writes its issued-key record before its certificate becomes visible under
// its name, so a revocation of the newly visible certificate always reads
// the record and deletes the key.
func TestIssueCertificate_RecordsIssuedKeyBeforePublication(t *testing.T) {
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

	issued := make(chan error, 1)
	go func() {
		_, err := ca.IssueCertificate(context.Background(), &CertificateRequest{
			TenantID:      testTenant,
			Subject:       Subject{CommonName: cn},
			Valid:         365,
			KeyAttributes: sharedKeyAttrs(cn),
		})
		issued <- err
	}()

	<-store.writing
	_, err := ca.certStore.GetCertificate(cn)
	visible := err == nil
	close(store.release)
	require.NoError(t, <-issued)
	require.False(t, visible, "the certificate is not visible before its issued-key record is written")

	cert, err := ca.certStore.GetCertificate(cn)
	require.NoError(t, err)
	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}))
	_, err = ca.keyStore.Signer(ctx, sharedKeyAttrs(cn))
	require.Error(t, err, "the key the issuance recorded is deleted")
	_, err = ca.certStore.GetCertificate(cn)
	require.Error(t, err, "the certificate is deleted")
}

// TestSignCSR_BoundKeyRecordsBeforePublication: SignCSR for a bound key
// writes the key-user record before the certificate becomes visible under
// its name.
func TestSignCSR_BoundKeyRecordsBeforePublication(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	_, attrs := issueServerKeyedCert(t, ca, "bound-record-owner.example.com")
	const cn = "bound-record-user.example.com"
	csrPEM := boundKeyCSR(t, ca, attrs, cn)

	store := &pausingRecordStore{
		Backend: ca.revocationStore,
		writing: make(chan struct{}),
		release: make(chan struct{}),
	}
	ca.revocationStore = store
	store.pause.Store(true)

	signed := make(chan error, 1)
	go func() {
		_, err := ca.SignCSR(ctx, csrPEM, &SignOptions{TenantID: testTenant, BoundKey: attrs})
		signed <- err
	}()

	<-store.writing
	_, err := ca.certStore.GetCertificate(cn)
	visible := err == nil
	close(store.release)
	require.NoError(t, <-signed)
	require.False(t, visible, "the certificate is not visible before its key record is written")
}
