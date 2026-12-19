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
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// failingPrefixStore fails every write under prefix.
type failingPrefixStore struct {
	storage.Backend
	prefix string
}

var errInjectedWrite = errors.New("injected write failure")

func (f *failingPrefixStore) Put(ctx context.Context, key string, value []byte) error {
	if strings.HasPrefix(key, f.prefix) {
		return errInjectedWrite
	}
	return f.Backend.Put(ctx, key, value)
}

// TestSignCSR_BoundKeyRecordFailurePublishesNothing: when the bound key's
// record cannot be written, SignCSR fails and no certificate is published,
// so none exists without its tenant.
func TestSignCSR_BoundKeyRecordFailurePublishesNothing(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	_, attrs := issueServerKeyedCert(t, ca, "record-fail-owner.example.com")
	const cn = "record-fail-user.example.com"
	csrPEM := boundKeyCSR(t, ca, attrs, cn)
	ca.revocationStore = &failingPrefixStore{Backend: ca.revocationStore, prefix: issuedKeyPrefix}

	_, err := ca.SignCSR(ctx, csrPEM, &SignOptions{TenantID: testTenant, BoundKey: attrs})
	require.ErrorIs(t, err, errInjectedWrite)
	_, err = ca.certStore.GetCertificate(cn)
	require.Error(t, err, "no certificate is published")
}

// TestSignCSR_TenantRecordFailurePublishesNothing: when the issuing tenant
// cannot be recorded, SignCSR fails and no certificate is published, so
// none is visible that the system scope, not its tenant, could revoke.
func TestSignCSR_TenantRecordFailurePublishesNothing(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	_, attrs := issueServerKeyedCert(t, ca, "tenant-fail-owner.example.com")
	const cn = "tenant-fail-user.example.com"
	csrPEM := boundKeyCSR(t, ca, attrs, cn)
	ca.revocationStore = &failingPrefixStore{Backend: ca.revocationStore, prefix: certTenantPrefix}

	_, err := ca.SignCSR(ctx, csrPEM, &SignOptions{TenantID: testTenant, BoundKey: attrs})
	require.ErrorIs(t, err, errInjectedWrite)
	_, err = ca.certStore.GetCertificate(cn)
	require.Error(t, err, "no certificate is published")
}
