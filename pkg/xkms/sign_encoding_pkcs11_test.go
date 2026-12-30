// Copyright (c) 2026 Jeremy Hahn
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

//go:build pkcs11

package xkms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	SignEncodingCases = append(SignEncodingCases, SignEncodingCase{
		Backend: "pkcs11",
		Provider: func(t *testing.T) types.KeyProvider {
			tok := softhsmtest.Provision(t, "sign-encoding")
			b, err := pkcs11.NewBackend(&pkcs11.Config{
				Library:     tok.Library,
				TokenLabel:  tok.Label,
				PIN:         secrettest.Literal(t, []byte(tok.UserPIN)),
				SOPIN:       secrettest.Literal(t, []byte(tok.SOPIN)),
				KeyStorage:  storage.New(),
				CertStorage: storage.New(),
			})
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, b.Close()) })
			require.NoError(t, b.Login())
			return b
		},
	})
}
