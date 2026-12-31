//go:build codec_json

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

package handlers

import (
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMapDAONotFound_AllEntityTypes(t *testing.T) {
	notFoundErr := qrdbsdk.DAONotFoundError{EntityType: "test", ID: 1}

	tests := []struct {
		name       string
		entityType string
		wantType   string
	}{
		{"account", "account", "accountDoesNotExist"},
		{"order", "order", "malformed"},
		{"authorization", "authorization", "malformed"},
		{"challenge", "challenge", "malformed"},
		{"certificate", "certificate", "malformed"},
		{"nonce", "nonce", "badNonce"},
		{"eab", "eab", "unauthorized"},
		{"tenant", "tenant", "serverInternal"},
		{"unknown", "unknown-entity", "serverInternal"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := MapDAONotFound(notFoundErr, tt.entityType)
			require.NotNil(t, result, "expected non-nil error for entity type %s", tt.entityType)
			assert.Contains(t, result.Type, tt.wantType)
		})
	}
}

func TestMapDAONotFound_NonDAOError(t *testing.T) {
	result := MapDAONotFound(&errs.Message{Msg: "some other error"}, "account")
	assert.Nil(t, result, "non-DAO errors should return nil")
}
