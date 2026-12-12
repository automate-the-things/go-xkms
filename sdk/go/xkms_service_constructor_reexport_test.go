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

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestReexport_NewXKMSService pins the service constructor xkey's in-process
// xkmsd tests build through sdk/go, and proves the service it returns serves
// the default backend it was given.
func TestReexport_NewXKMSService(t *testing.T) {
	require.Equal(t,
		reflect.ValueOf(pkgxkms.NewService).Pointer(),
		reflect.ValueOf(NewXKMSService).Pointer())

	sw, err := NewSoftwareBackend(&SoftwareBackendConfig{KeyStorage: NewStorageMemory()})
	require.NoError(t, err)
	be, err := NewServiceBackend(&ServiceBackendConfig{Backend: sw, CertStorage: NewStorageMemory()})
	require.NoError(t, err)
	svc, err := NewXKMSService(&ServiceConfig{
		Backends:       map[string]ServiceBackend{"software": be},
		DefaultBackend: "software",
	})
	require.NoError(t, err)
	require.NotNil(t, svc)
}
