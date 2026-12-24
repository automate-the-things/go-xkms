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

// Package tpmpolicytest builds TPM policy services for tests that exercise
// the API layers above pkg/tpmpolicy without a TPM.
package tpmpolicytest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	"github.com/veraison/go-cose"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmblobtest"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Option adjusts the configuration NewOffline builds its service from.
type Option func(*tpmpolicy.Config)

// WithReferenceSigner returns an option that configures a reference-value
// signer (a fresh P-256 key), and a CoRIM signed with that key: a signed branch
// update sending it passes the service's signer check and reaches the tenant's
// scope, as it does on a server configured with one. The CoRIM is checked with
// refvalue.VerifySigned under the options the service is configured with.
func WithReferenceSigner(t *testing.T) (Option, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	opts := refvalue.VerifyOptions{PublicKey: &key.PublicKey}
	signed := signedCoRIM(t, key)
	_, err = refvalue.VerifySigned(signed, opts)
	require.NoError(t, err)
	return func(c *tpmpolicy.Config) { c.ReferenceSigner = &opts }, signed
}

// signedCoRIM is a COSE_Sign1 CoRIM signed by key that states a SHA-256 final
// value of PCR 7.
func signedCoRIM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	measurement, err := comid.NewMeasurement(uint64(7), comid.UintType)
	require.NoError(t, err)
	value := sha256.Sum256([]byte("bootloader-v2"))
	measurement.AddDigest(swid.Sha256, value[:])
	c := comid.NewComid().SetTagIdentity("boot-image", 0).AddReferenceValue(comid.ReferenceValue{
		Environment:  comid.Environment{Class: comid.NewClassOID("1.3.6.1.4.1.29377.200.1")},
		Measurements: *comid.NewMeasurements().AddMeasurement(measurement),
	})
	require.NotNil(t, c)
	unsigned := corim.NewUnsignedCorim().SetID("boot-image-v2").AddComid(*c)
	require.NotNil(t, unsigned)
	payload, err := unsigned.ToCBOR()
	require.NoError(t, err)
	meta, err := corim.NewMeta().SetSigner("Example Reference Value Provider", nil).ToCBOR()
	require.NoError(t, err)

	msg := cose.NewSign1Message()
	msg.Payload = payload
	msg.Headers.Protected.SetAlgorithm(cose.AlgorithmES256)
	msg.Headers.Protected[cose.HeaderLabelContentType] = corim.ContentType
	msg.Headers.Protected[corim.HeaderLabelCorimMeta] = meta
	signer, err := cose.NewSigner(cose.AlgorithmES256, key)
	require.NoError(t, err)
	require.NoError(t, msg.Sign(rand.Reader, nil, signer))
	signed, err := msg.MarshalCBOR()
	require.NoError(t, err)
	return signed
}

// NewOffline returns a real tpmpolicy.Service over in-memory stores and an
// unopened TPM, and its registry. Every operation that reads or writes only
// the registry works -- tenant modes none and vtpm (refused without a vTPM
// supervisor), listing, object assignments -- while one that reaches the TPM
// must not be called. It exercises the transports, tenant binding and error
// mapping above the service without a TPM; the service's TPM behaviour is
// tested over the simulator. The service is closed when the test ends.
// Each opt adjusts the service's configuration before it is built.
func NewOffline(t *testing.T, opts ...Option) (*tpmpolicy.Service, *tpmpolicy.Registry) {
	t.Helper()
	registry, err := tpmpolicy.NewRegistry(testutil.NewMemoryDAOFactory(), 0)
	require.NoError(t, err)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tpm := &pkgtpm2.TPM2{}
	cfg := tpmpolicy.Config{
		Registry:    registry,
		TPM:         tpm,
		PlatformSRK: &types.KeyAttributes{TPMAttributes: &types.TPMAttributes{}},
		Keys:        tpmblobtest.New(t),
		TenantKeys:  tpmblobtest.New(t),
		Sealer:      tpm,
		Logger:      logger,
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	svc, err := tpmpolicy.NewService(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, svc.Close()) })
	return svc, registry
}

// Calls returns one call of every transport.TPMPolicyService method on svc,
// keyed by method name, each with a minimal well-formed request naming the
// caller's own scope: policy "boot", key "signer", and tenant "acme" for the
// tenant methods. A test runs them to prove a property of the whole method
// set, such as refusing before a transport is connected.
func Calls(ctx context.Context, svc transport.TPMPolicyService) map[string]func() error {
	return map[string]func() error{
		"TPMPolicyCreate": func() error {
			_, err := svc.TPMPolicyCreate(ctx, &transport.TPMPolicyCreateRequest{
				Name: "boot", Branches: []transport.TPMPolicyBranch{transport.TPMPolicyPCRBranch("sha256", []uint{7})},
			})
			return err
		},
		"TPMPolicyGet":  func() error { _, err := svc.TPMPolicyGet(ctx, &transport.TPMPolicyRequest{Name: "boot"}); return err },
		"TPMPolicyList": func() error { _, err := svc.TPMPolicyList(ctx, &transport.TPMPolicyListRequest{}); return err },
		"TPMPolicyUpdate": func() error {
			_, err := svc.TPMPolicyUpdate(ctx, &transport.TPMPolicyUpdateRequest{Name: "boot"})
			return err
		},
		"TPMPolicyRevoke": func() error {
			_, err := svc.TPMPolicyRevoke(ctx, &transport.TPMPolicyRequest{Name: "boot"})
			return err
		},
		"TPMPolicyVerify": func() error {
			_, err := svc.TPMPolicyVerify(ctx, &transport.TPMPolicyRequest{Name: "boot"})
			return err
		},
		"TPMPolicyDelete": func() error { return svc.TPMPolicyDelete(ctx, &transport.TPMPolicyDeleteRequest{Name: "boot"}) },
		"TPMPolicyObjects": func() error {
			_, err := svc.TPMPolicyObjects(ctx, &transport.TPMPolicyRequest{Name: "boot"})
			return err
		},
		"TPMPolicySetAutoUnseal": func() error {
			_, err := svc.TPMPolicySetAutoUnseal(ctx, &transport.TPMPolicyAutoUnsealRequest{Name: "boot", Enabled: true})
			return err
		},
		"TPMPolicySetDescription": func() error {
			_, err := svc.TPMPolicySetDescription(ctx, &transport.TPMPolicyDescriptionRequest{Name: "boot", Description: "boot chain"})
			return err
		},
		"TPMObjectPolicy": func() error {
			_, err := svc.TPMObjectPolicy(ctx, &transport.TPMObjectPolicyRequest{KeyID: "signer"})
			return err
		},
		"TPMPolicyRotateAuthority": func() error {
			_, err := svc.TPMPolicyRotateAuthority(ctx, &transport.TPMAuthorityRotateRequest{})
			return err
		},
		"GetTenantTPMMode": func() error { _, err := svc.GetTenantTPMMode(ctx, "acme"); return err },
		"SetTenantTPMMode": func() error {
			_, err := svc.SetTenantTPMMode(ctx, &transport.SetTenantTPMModeRequest{TenantID: "acme", Mode: "none"})
			return err
		},
		"TenantVTPMStatus": func() error { _, err := svc.TenantVTPMStatus(ctx, "acme"); return err },
		"TenantVTPMStart":  func() error { _, err := svc.TenantVTPMStart(ctx, "acme"); return err },
		"TenantVTPMStop":   func() error { _, err := svc.TenantVTPMStop(ctx, "acme"); return err },
	}
}
