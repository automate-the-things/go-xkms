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

// Tests for the certified keys the rotation scheduler skips (#3383).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
)

// certChainPEM returns a one-certificate PEM chain for cn.
func certChainPEM(t *testing.T, cn string) []string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := selfSignedCertForKey(t, key, cn, 1)
	return []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))}
}

// A due key whose certificate was saved only in a chain
// (SaveCertificateChain), which ListCerts leaves out, is certified: the
// scheduler skips it and keeps its version.
func TestRotateDueKeys_SkipsAKeyCertifiedOnlyByAChain(t *testing.T) {
	svc, _ := policyKVService(t)
	genKey(t, svc, "", "chained", "ecdsa", 0)
	require.NoError(t, svc.SaveCertificateChain(ctxFor(""), &transport.SaveCertificateChainRequest{
		Backend: "software", KeyID: "chained", ChainPEM: certChainPEM(t, "chained"),
	}))
	b, err := svc.LookupBackend("software")
	require.NoError(t, err)
	certs, err := b.ListCerts(context.Background())
	require.NoError(t, err)
	require.NotContains(t, certs, "chained", "the chain is the key's only certificate")
	setRetainedRotation(t, svc, "chained", 1, time.Now().Add(-time.Minute))

	rotated, overdue, err := svc.rotateDueKeys(context.Background(), "", time.Now())
	require.NoError(t, err)
	assert.Empty(t, rotated)
	assert.Zero(t, overdue)
	assert.Equal(t, uint32(1), currentVersion(t, svc, "chained"))
	assert.NotZero(t, rotationOf(t, svc, "chained").SkippedUntil)
}

// A skip whose audit fails is still a skip: the key is no longer due, so
// the tick returns the audit failure and does not count the key overdue.
func TestRotateDueKeys_AFailedSkipAuditIsNotOverdue(t *testing.T) {
	svc, _ := policyKVService(t)
	genKey(t, svc, "", "tls", "ecdsa", 0)
	saveCert(t, svc, "tls")
	setRetainedRotation(t, svc, "tls", 1, time.Now().Add(-time.Minute))
	svc.SetAuditLogger(&audittest.Failing{Err: errors.New("injected audit failure")})

	rotated, overdue, err := svc.rotateDueKeys(context.Background(), "", time.Now())
	require.ErrorContains(t, err, "injected audit failure")
	assert.Empty(t, rotated)
	assert.Zero(t, overdue, "the skipped key is not due")
	assert.NotZero(t, rotationOf(t, svc, "tls").SkippedUntil)
}

// A tenant's certificate for a key that has the name of a system key does
// not certify the system key: the system tenant's backend lists every
// tenant's certificates, and the scheduler rotates the uncertified system
// key. The tenant's own key of that name stays certified.
func TestRotateDueKeys_ATenantsCertificateDoesNotCertifyASystemKey(t *testing.T) {
	svc, _ := policyKVService(t)
	genKey(t, svc, "acme", "aead", "aes-256-gcm", 0)
	base, err := svc.LookupBackend("software")
	require.NoError(t, err)
	acme, err := ScopeBackendToTenant(base, "acme")
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	require.NoError(t, acme.SaveCert(context.Background(), "aead", selfSignedCertForKey(t, key, "aead", 1)))
	require.NoError(t, svc.SaveCertificateChain(ctxFor("acme"), &transport.SaveCertificateChainRequest{
		Backend: "software", KeyID: "software:::aead", ChainPEM: certChainPEM(t, "aead"), TenantID: "acme",
	}))

	certified, err := certifiedKeys(context.Background(), base)
	require.NoError(t, err)
	assert.NotContains(t, certified, "aead", "the system tenant's listing holds acme's certificates")
	certified, err = certifiedKeys(context.Background(), acme)
	require.NoError(t, err)
	assert.Contains(t, certified, "aead")

	setRetainedRotation(t, svc, "aead", 0, time.Now().Add(-time.Minute))
	rotated, err := svc.RotateDueKeys(context.Background(), "", time.Now())
	require.NoError(t, err)
	assert.Equal(t, []string{"aead"}, rotated, "the system key has no certificate")
}
