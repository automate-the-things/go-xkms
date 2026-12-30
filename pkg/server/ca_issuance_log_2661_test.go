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
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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
