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

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestAsPlatform_BindsThePlatformCaller proves the issuer policy ACME
// finalization asks is called as the platform with the order's tenant and
// issuer, and that its refusal reaches ACME.
func TestAsPlatform_BindsThePlatformCaller(t *testing.T) {
	refusal := errors.New("issuer refused")
	issuer := &x509.Certificate{}
	called := false
	policy := asPlatform(func(ctx context.Context, tenant string, got *x509.Certificate) error {
		called = true
		id := auth.GetIdentity(ctx)
		require.NotNil(t, id)
		require.Equal(t, acmeCallerSubject, id.Subject)
		require.True(t, qrdbsdk.IdentityIsSystemTenant(id))
		require.Equal(t, "tenant-a", tenant)
		require.Same(t, issuer, got)
		return refusal
	})
	require.ErrorIs(t, policy(context.Background(), "tenant-a", issuer), refusal)
	require.True(t, called)
}
