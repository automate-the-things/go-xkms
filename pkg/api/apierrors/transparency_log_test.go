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

package apierrors

import (
	"errors"
	"fmt"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestTransparencyLogClientError pins the class of every refusal of the
// transparency log verbs, wrapped as the service returns it.
func TestTransparencyLogClientError(t *testing.T) {
	cases := map[string]struct {
		err  error
		want Class
	}{
		"another tenant's log": {&xkms.TenantBindingError{}, ClassNotFound},
		"missing log":          {&tlog.LogNotFoundError{}, ClassNotFound},
		"reserved kind":        {&tlog.ReservedKindError{Kind: tlog.KindRevoked}, ClassInvalidArgument},
		"unknown kind":         {&tlog.UnknownKindError{Kind: "x"}, ClassInvalidArgument},
		"invalid entry":        {&tlog.InvalidEntryError{Err: tlog.ErrDigestInvalid}, ClassInvalidArgument},
		"log of another kind":  {&xkms.LogOfKindError{Kind: "external", Log: "x"}, ClassInvalidArgument},
		"invalid log name":     {&tlog.InvalidLogNameError{Field: "log", Name: "a/b"}, ClassInvalidArgument},
		"index past the tree":  {&tlog.IndexOutOfRangeError{Index: 2, Size: 1}, ClassInvalidArgument},
		"size past the log":    {&tlog.SizeOutOfRangeError{Size: 2, Limit: 1}, ClassInvalidArgument},
		"unsupported log key":  {&tlog.UnsupportedKeyError{}, ClassFailedPrecondition},
		"not configured":       {xkms.ErrNotConfigured, ClassUnavailable},
		"nil request":          {xkms.ErrNilRequest, ClassInvalidArgument},
		"no delegation":        {xkms.ErrNoDelegation, ClassPermissionDenied},
		"unauthenticated":      {auth.ErrUnauthenticated, ClassUnauthenticated},
		"permission denied":    {&qrdbsdk.PermissionDeniedError{}, ClassPermissionDenied},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			class, shown, withheld := TransparencyLogClientError(fmt.Errorf("transparency log: %w", c.err))
			assert.Equal(t, c.want, class)
			assert.NotEmpty(t, shown.Error())
			assert.False(t, withheld)
		})
	}
}

// TestTransparencyLogClientError_HidesServerText proves neither an
// authorizer's reason nor an unclassified failure reaches the client.
func TestTransparencyLogClientError_HidesServerText(t *testing.T) {
	const secret = "grant of role secret-detail"
	_, shown, withheld := TransparencyLogClientError(&qrdbsdk.PermissionDeniedError{Reason: secret})
	assert.NotContains(t, shown.Error(), secret)
	assert.False(t, withheld)

	_, shown, _ = TransparencyLogClientError(fmt.Errorf("%s: %w", secret, auth.ErrUnauthenticated))
	assert.NotContains(t, shown.Error(), secret)

	class, shown, withheld := TransparencyLogClientError(errors.New(secret))
	assert.Equal(t, ClassInternal, class)
	assert.NotContains(t, shown.Error(), secret)
	assert.True(t, withheld)
}
