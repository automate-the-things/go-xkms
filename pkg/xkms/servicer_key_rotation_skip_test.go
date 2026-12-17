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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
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
