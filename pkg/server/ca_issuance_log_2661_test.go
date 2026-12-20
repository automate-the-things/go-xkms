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

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// memoryIssuanceLog is the CA's issuance log for test servers without a
// go-qrdb node (openInMemoryDatastore installs it).
type memoryIssuanceLog struct {
	mu      sync.Mutex
	entries []ca.IssuedEntry
}

func (l *memoryIssuanceLog) AppendIssued(_ context.Context, e *ca.IssuedEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, *e)
	return nil
}

func (l *memoryIssuanceLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// TestInitializeCA_WritesIssuanceLogEntries (#2661): a node's CA writes the
// cert-issued entry of the certificate it hands out to the system tenant's
// ca-issuance log in go-qrdb's verifiable log, exactly once.
func TestInitializeCA_WritesIssuanceLogEntries(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	s, err := New(reproCA793Config(t, t.TempDir()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Shutdown() })
	require.NotNil(t, s.ca)
	caCert, err := s.ca.CACertificate()
	require.NoError(t, err)

	client, err := s.qrdbClient.DatabaseScoped(certstore.DatabaseName)
	require.NoError(t, err)
	ctx, err := s.qrdbNode.ServiceContext(qrdbsdk.ContextWithTenant(context.Background(), tlog.SystemTenant))
	require.NoError(t, err)
	res, err := client.Vlog().VlogGet(ctx, &vlogwire.GetRequest{Log: tlog.IssuanceLogName})
	require.NoError(t, err, "the CA's issuance log must exist once the CA is up")
	require.NotEmpty(t, res.Entries, "the CA's issuance log holds no entry")

	want := sha256.Sum256(caCert.Raw)
	found := 0
	for _, e := range res.Entries {
		var got map[string]string
		require.NoError(t, json.Unmarshal(e.Body, &got))
		require.Equal(t, string(ca.EntryKindCertIssued), got["kind"])
		if got["certificate_sha256"] == hex.EncodeToString(want[:]) {
			require.Equal(t, caCert.SerialNumber.Text(16), got["serial"])
			found++
		}
	}
	require.Equal(t, 1, found, "the CA certificate must have exactly one cert-issued entry")
}

// TestInitializeCA_RefusesWithoutIssuanceLog (#2661): a server with no
// go-qrdb node has no verifiable log, and its CA refuses to come up rather
// than issue certificates without their log entries.
func TestInitializeCA_RefusesWithoutIssuanceLog(t *testing.T) {
	s := newMinimalServer(t, &config.Config{
		CA: &ca.MultiIdentityCAConfig{
			SelectedCA: 0,
			Identity: []ca.Identity{{
				IsRoot:  true,
				Valid:   1,
				Subject: ca.Subject{CommonName: "Unlogged Root CA"},
				Keys: []*types.KeyConfig{{
					KeyAlgorithm: types.AlgorithmECDSA,
					ECCConfig:    &types.ECCConfig{Curve: types.CurveP256},
				}},
			}},
		},
	})
	s.ctx = context.Background()
	openInMemoryDatastore(t, s)
	s.caIssuanceLogOverride = nil

	err := s.initializeCA()
	require.Error(t, err)
	require.True(t, errors.Is(err, ErrCAIssuanceLogUnavailable), "got %v", err)
	require.Nil(t, s.ca, "no CA may come up without its issuance log")
}
