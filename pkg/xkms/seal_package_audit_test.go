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

package xkms

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestPackageSeal_KeyedUsesGoThroughTheKeyGate pins that the package-level
// keyed seal and unseal functions (the SDK's ServiceSeal, ServiceUnseal and
// their WithBackend variants) are key uses like XKMSService.Seal/Unseal:
// each is audited, and one whose event cannot be written fails rather than
// returning its result.
func TestPackageSeal_KeyedUsesGoThroughTheKeyGate(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	defaults := defaultSealingKeyAttributes(b.KeyProvider().Type())
	require.NoError(t, ensureSealingKey(ctx, b, defaults))
	cn := defaults.CN
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	data := []byte("package secret")
	sealOpts := func() *types.SealOptions { return &types.SealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}} }
	unsealOpts := func() *types.UnsealOptions {
		return &types.UnsealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}}
	}

	sealed, err := SealWithBackend(ctx, "software", data, sealOpts())
	require.NoError(t, err)
	viaDefault, err := Seal(ctx, data, sealOpts())
	require.NoError(t, err)
	plain, err := UnsealWithBackend(ctx, "software", sealed, unsealOpts())
	require.NoError(t, err)
	assert.Equal(t, data, plain)
	plain, err = Unseal(ctx, viaDefault, unsealOpts())
	require.NoError(t, err)
	assert.Equal(t, data, plain)
	assert.Len(t, keyUseEvents(rec, cn), 4, "each package-level seal and unseal is an audited key use")

	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: errors.New("audit chain unavailable")})
	_, err = SealWithBackend(ctx, "software", data, sealOpts())
	assert.Error(t, err, "a seal whose use cannot be recorded fails")
	_, err = Seal(ctx, data, sealOpts())
	assert.Error(t, err, "a default-backend seal whose use cannot be recorded fails")
	plain, err = UnsealWithBackend(ctx, "software", sealed, unsealOpts())
	assert.Error(t, err, "an unseal whose use cannot be recorded fails")
	assert.Nil(t, plain)
	plain, err = Unseal(ctx, sealed, unsealOpts())
	assert.Error(t, err, "a backend-matched unseal whose use cannot be recorded fails")
	assert.Nil(t, plain)
}

// TestPackageSeal_UsesAreRecordedForTheLocalCaller pins that a package-level
// seal or unseal is an in-process use: its event names the local service as
// the subject, as every other package helper's does, never an empty one.
func TestPackageSeal_UsesAreRecordedForTheLocalCaller(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	defaults := defaultSealingKeyAttributes(b.KeyProvider().Type())
	require.NoError(t, ensureSealingKey(ctx, b, defaults))
	cn := defaults.CN
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	data := []byte("package secret")
	sealed, err := SealWithBackend(ctx, "software", data, &types.SealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}})
	require.NoError(t, err)
	viaDefault, err := Seal(ctx, data, &types.SealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}})
	require.NoError(t, err)
	_, err = UnsealWithBackend(ctx, "software", sealed, &types.UnsealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}})
	require.NoError(t, err)
	_, err = Unseal(ctx, viaDefault, &types.UnsealOptions{KeyAttributes: &types.KeyAttributes{CN: cn}})
	require.NoError(t, err)

	events := keyUseEvents(rec, cn)
	require.Len(t, events, 4)
	for _, e := range events {
		assert.Equal(t, auth.LocalServiceSubject, e.Subject, e.Details["operation"])
	}
}

// TestPackageSeal_UnsealOfNilSealedDataIsRefused pins that an unseal naming a
// backend refuses nil sealed data with the error Unseal returns for it.
func TestPackageSeal_UnsealOfNilSealedDataIsRefused(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	defaults := defaultSealingKeyAttributes(b.KeyProvider().Type())
	require.NoError(t, ensureSealingKey(ctx, b, defaults))
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	plain, err := UnsealWithBackend(ctx, "software", nil, &types.UnsealOptions{KeyAttributes: &types.KeyAttributes{CN: defaults.CN}})
	require.ErrorIs(t, err, ErrInvalidSealedData)
	require.Nil(t, plain)
}

// TestPackageSeal_PasswordProtectedSealingKey pins that a package seal and
// unseal keep the caller's key password on the version they resolve: the
// stored record carries none, so the version alone cannot open the key.
func TestPackageSeal_PasswordProtectedSealingKey(t *testing.T) {
	ctx := context.Background()
	svc := admissionService(t)
	b, err := svc.resolveTenantBackend("software", "")
	require.NoError(t, err)
	password, err := types.NewPasswordFromString("sealing-key-password")
	require.NoError(t, err)
	attrs := defaultSealingKeyAttributes(b.KeyProvider().Type())
	attrs.CN = "password-sealing-key"
	attrs.Password = password
	_, err = b.GenerateECDSA(ctx, attrs)
	require.NoError(t, err)
	keyAttrs := func() *types.KeyAttributes {
		return &types.KeyAttributes{CN: attrs.CN, Password: password}
	}

	data := []byte("package secret")
	sealed, err := SealWithBackend(ctx, "software", data, &types.SealOptions{KeyAttributes: keyAttrs()})
	require.NoError(t, err)
	plain, err := UnsealWithBackend(ctx, "software", sealed, &types.UnsealOptions{KeyAttributes: keyAttrs()})
	require.NoError(t, err)
	assert.Equal(t, data, plain)
}
