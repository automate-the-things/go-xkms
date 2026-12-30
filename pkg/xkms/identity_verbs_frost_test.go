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

//go:build frost

package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestFrostSignRound_NoIdentityRefusedBeforeAnyRead proves a signing round
// asked for by a caller with no identity never reaches a backend.
func TestFrostSignRound_NoIdentityRefusedBeforeAnyRead(t *testing.T) {
	svc := &XKMSService{
		backends:       map[string]Backend{"frost": untouchedBackend{}},
		defaultBackend: "frost",
	}
	for caller, ctx := range identityFreeContexts() {
		err := recoverCall(ctx, func(ctx context.Context) error {
			_, err := svc.FrostSignRound(ctx, &FrostSignRoundRequest{KeyID: "k1", Message: []byte("m"), SessionID: "s1"})
			return err
		})
		assert.ErrorIs(t, err, auth.ErrUnauthenticated, caller)
	}
}
