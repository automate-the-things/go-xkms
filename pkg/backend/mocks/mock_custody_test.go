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

package mocks

import (
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestMockBackend_KeyCustody: the mock reports a key it holds as an
// exportable software key, reports nothing for a key it lacks or once closed,
// and gives a test's own report when one is set.
func TestMockBackend_KeyCustody(t *testing.T) {
	m := NewMockBackend()
	attrs := &types.KeyAttributes{CN: "custody", KeyAlgorithm: x509.RSA}

	report, err := m.KeyCustody(t.Context(), attrs)
	require.Error(t, err, "a key the mock does not hold")
	require.Zero(t, report)

	_, err = m.GenerateKey(t.Context(), attrs)
	require.NoError(t, err)
	report, err = m.KeyCustody(t.Context(), attrs)
	require.NoError(t, err)
	require.NoError(t, report.Validate())
	require.Equal(t, types.StorageSoftware, report.StorageClass)
	require.Equal(t, types.KeyExportable, report.Exportability)
	require.Len(t, m.KeyCustodyCalls, 2)

	errReport := errors.New("no report")
	want := types.KeyCustodyReport{StorageClass: types.StorageLocalHardware}
	m.KeyCustodyFunc = func(*types.KeyAttributes) (types.KeyCustodyReport, error) { return want, errReport }
	report, err = m.KeyCustody(t.Context(), attrs)
	require.ErrorIs(t, err, errReport)
	require.Equal(t, want, report)

	m.Reset()
	require.Empty(t, m.KeyCustodyCalls)

	m = NewMockBackend()
	_, err = m.GenerateKey(t.Context(), attrs)
	require.NoError(t, err)
	require.NoError(t, m.Close())
	report, err = m.KeyCustody(t.Context(), attrs)
	require.Error(t, err, "a closed mock")
	require.Zero(t, report)
}
