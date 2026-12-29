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
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// TestRevokeCert_EndedLockWaitCleansNothing: a revocation cleanup whose wait
// for the name lock ends with its context holds no lock, so it returns the
// context's error without deleting the certificate or the key.
func TestRevokeCert_EndedLockWaitCleansNothing(t *testing.T) {
	ca := setupTestCA(t)
	const cn = "lock-wait.example.com"
	cert, attrs := issueServerKeyedCert(t, ca, cn)

	_, release, err := ca.issuanceGuard().lock(context.Background(), nameLockKey(certstore.CertificateKey(cert)))
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err = ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true})
	release()
	require.ErrorIs(t, err, context.DeadlineExceeded)

	requireReplacementIntact(t, ca, cert, attrs)
}
