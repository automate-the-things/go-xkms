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

package server

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestConvertAdminErrorToGRPC_Unauthenticated proves an admin call refused
// for want of a caller identity answers codes.Unauthenticated on gRPC, never
// PermissionDenied or Internal, even when the refusal is wrapped.
func TestConvertAdminErrorToGRPC_Unauthenticated(t *testing.T) {
	for name, err := range map[string]error{
		"bare":    auth.ErrUnauthenticated,
		"wrapped": fmt.Errorf("list certificates: %w", auth.ErrUnauthenticated),
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, codes.Unauthenticated, status.Code(convertAdminErrorToGRPC(err)))
		})
	}
}
