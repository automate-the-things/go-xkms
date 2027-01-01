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

//go:build tpm_simulator

package xkms_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/localtpm"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/localtpmtest"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// A TPM policy's branch update through the service enforces the stored
// reference-value policies on the CoRIM it reads, and refuses when they
// cannot be read. A refused update leaves the branch as it was.
func TestTPMPolicyUpdate_EnforcesTheReferenceValuePolicy(t *testing.T) {
	const pcr = 16
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	device, err := localtpm.OpenDevice(localtpm.DeviceParams{DataDir: dir, UseSimulator: true, Logger: logger})
	require.NoError(t, err)
	cfg := pkgtpm2.DefaultConfig
	cfg.UseSimulator = true
	require.NoError(t, pkgtpm2.ProvisionFresh(device.TPM(), &cfg))
	policies, err := localtpm.Open(localtpm.Params{
		TPM: device.TPM(), Keys: device.Keys(), DataDir: dir, OpenStore: localtpmtest.MemoryStores, Logger: logger,
		ReferenceSigner: &refvalue.VerifyOptions{PublicKey: &key.PublicKey},
	})
	require.NoError(t, err)
	host := &localtpm.Host{Policies: policies, Device: device}
	t.Cleanup(func() { require.NoError(t, host.Close()) })

	svc := &xkms.XKMSService{}
	svc.SetTPMPolicyService(host.Service())
	ctx := context.Background()
	_, err = svc.TPMPolicyCreate(ctx, &transport.TPMPolicyCreateRequest{
		Name:     "boot",
		Branches: []transport.TPMPolicyBranch{transport.TPMPolicyPCRBranch("sha256", []uint{pcr})},
	})
	require.NoError(t, err)
	next := sha256.Sum256([]byte("bootloader-v2"))
	corim, err := appraisaltest.SignCoRIM(map[uint32][]byte{pcr: next[:]}, key, nil)
	require.NoError(t, err)
	req := &transport.TPMPolicyUpdateRequest{Name: "boot", Branch: "branch-1", ReferenceValues: corim}

	allow := func(name cryptoagility.Name) {
		store, err := policystore.New(testutil.NewMemoryDAOFactory())
		require.NoError(t, err)
		_, err = store.PutOperator(ctx, 0, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{
			Use: cryptoagility.UseReferenceValue, Allowed: []cryptoagility.Name{name},
		}}})
		require.NoError(t, err)
		svc.SetCryptoPolicyStore(store)
	}
	before, err := svc.TPMPolicyGet(ctx, &transport.TPMPolicyRequest{Name: "boot"})
	require.NoError(t, err)

	allow("ECDSA-SHA384")
	_, err = svc.TPMPolicyUpdate(ctx, req)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)

	svc.SetCryptoPolicyStoreFailed(errors.New("policy store down"))
	_, err = svc.TPMPolicyUpdate(ctx, req)
	require.ErrorIs(t, err, xkms.ErrNotConfigured, "a policy that cannot be read refuses")

	after, err := svc.TPMPolicyGet(ctx, &transport.TPMPolicyRequest{Name: "boot"})
	require.NoError(t, err)
	require.Equal(t, before, after)

	allow("ECDSA-SHA256")
	updated, err := svc.TPMPolicyUpdate(ctx, req)
	require.NoError(t, err)
	require.NotNil(t, updated.Branches[0].Reference)
}
