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
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// untouchedBackend panics on every method: a verb that asks it anything has
// read or written before it refused the caller.
type untouchedBackend struct{ Backend }

// untouchedCA is a CA under an offline root that panics on every method.
type untouchedCA struct{ provider.CA }

func (untouchedCA) AwaitingIssuedCA(context.Context) ([]string, error) { panic("CA asked") }

func (untouchedCA) OfflineSigningRequests(context.Context) ([]provider.OfflineSigningRequest, error) {
	panic("CA asked")
}

func (untouchedCA) ImportIssuedCA(context.Context, []byte) (string, error) { panic("CA asked") }

var _ provider.OfflineRootCA = untouchedCA{}

// identityFreeContexts are the contexts that name no caller. The in-process
// mark is an audit note, never an identity.
func identityFreeContexts() map[string]context.Context {
	return map[string]context.Context{
		"no identity": context.Background(),
		"local mark":  auth.WithLocalCaller(context.Background()),
	}
}

// recoverCall runs call and reports a panic as an error.
func recoverCall(ctx context.Context, call func(context.Context) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panicked: %v", r)
		}
	}()
	return call(ctx)
}

// TestServiceVerbs_NoIdentityRefusedBeforeAnyRead gives each verb a complete
// request naming a configured backend and CA that panic when asked anything.
// A caller with no identity is refused before either is.
func TestServiceVerbs_NoIdentityRefusedBeforeAnyRead(t *testing.T) {
	const be, key = "software", "k1"
	data := []byte("0123456789abcdef")
	svc := &XKMSService{
		backends:       map[string]Backend{be: untouchedBackend{}},
		defaultBackend: be,
	}
	svc.SetCA(untouchedCA{})

	verbs := map[string]func(context.Context) error{
		"CopyKey": func(ctx context.Context) error {
			_, err := svc.CopyKey(ctx, &transport.CopyKeyRequest{SourceBackend: be, SourceKeyID: key, DestBackend: be, DestKeyID: "k2"})
			return err
		},
		"CryptoPolicies": func(ctx context.Context) error {
			_, _, err := svc.CryptoPolicies(ctx)
			return err
		},
		"CryptoPolicySet": func(ctx context.Context) error {
			_, err := svc.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{Scope: "operator", Policy: &transport.CryptoPolicyDocument{}})
			return err
		},
		"Decrypt": func(ctx context.Context) error {
			_, err := svc.Decrypt(ctx, &transport.DecryptRequest{Backend: be, KeyID: key, Ciphertext: data})
			return err
		},
		"DecryptBatch": func(ctx context.Context) error {
			_, err := svc.DecryptBatch(ctx, &transport.DecryptBatchRequest{Backend: be, KeyID: key, Items: make([]transport.DecryptBatchItem, 1)})
			return err
		},
		"DeriveKeyECDH": func(ctx context.Context) error {
			_, err := svc.DeriveKeyECDH(ctx, &transport.DeriveKeyECDHRequest{Backend: be, KeyID: key, PeerPublicKey: data, KeyLength: 32})
			return err
		},
		"Encrypt": func(ctx context.Context) error {
			_, err := svc.Encrypt(ctx, &transport.EncryptRequest{Backend: be, KeyID: key, Plaintext: data})
			return err
		},
		"EncryptBatch": func(ctx context.Context) error {
			_, err := svc.EncryptBatch(ctx, &transport.EncryptBatchRequest{Backend: be, KeyID: key, Items: make([]transport.EncryptBatchItem, 1)})
			return err
		},
		"ExportKey": func(ctx context.Context) error {
			_, err := svc.ExportKey(ctx, &transport.ExportKeyRequest{Backend: be, KeyID: key})
			return err
		},
		"ExportKeyMaterial": func(ctx context.Context) error {
			_, err := svc.ExportKeyMaterial(ctx, &transport.ExportKeyMaterialRequest{Backend: be, KeyID: key})
			return err
		},
		"GenerateKey": func(ctx context.Context) error {
			_, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{Backend: be, KeyID: key, KeyType: "ecdsa", Curve: "P-256"})
			return err
		},
		"ImportIssuedCA": func(ctx context.Context) error {
			_, err := svc.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: data})
			return err
		},
		"IssueCertificate": func(ctx context.Context) error {
			_, err := svc.IssueCertificate(ctx, &transport.IssueCertificateRequest{Profile: "server", CommonName: "a.example.com"})
			return err
		},
		"OfflineSigningRequests": func(ctx context.Context) error {
			_, err := svc.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
			return err
		},
		"PermitIssuerSignature": func(ctx context.Context) error {
			return svc.PermitIssuerSignature(ctx, "tenant-a", &x509.Certificate{})
		},
		"RevokeCertificate": func(ctx context.Context) error {
			_, err := svc.RevokeCertificate(ctx, &transport.RevokeCertificateRequest{SerialNumber: "01"})
			return err
		},
		"RotateKey": func(ctx context.Context) error {
			_, err := svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: be, KeyID: key})
			return err
		},
		"SetKeySafety": func(ctx context.Context) error {
			_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: be, KeyID: key, MaxOperations: 1})
			return err
		},
		"Sign": func(ctx context.Context) error {
			_, err := svc.Sign(ctx, &transport.SignRequest{Backend: be, KeyID: key, Data: data})
			return err
		},
		"SignCSR": func(ctx context.Context) error {
			_, err := svc.SignCSR(ctx, &transport.SignCSRRequest{CSRPEM: data, Profile: "server"})
			return err
		},
		"Unseal": func(ctx context.Context) error {
			_, err := svc.Unseal(ctx, &transport.UnsealRequest{Backend: be, KeyID: key, Ciphertext: data})
			return err
		},
		"UnwrapKey": func(ctx context.Context) error {
			_, err := svc.UnwrapKey(ctx, &transport.UnwrapKeyRequest{Backend: be, WrappedKeyMaterial: data, Algorithm: "RSAES_OAEP_SHA_256"})
			return err
		},
		"UnwrapKeyByID": func(ctx context.Context) error {
			_, err := svc.UnwrapKeyByID(ctx, &transport.UnwrapKeyByIDRequest{UnwrappingKeyBackend: be, UnwrappingKeyID: key, WrappedKey: data, TargetKeyBackend: be, TargetKeyID: "k2"})
			return err
		},
		"Verify": func(ctx context.Context) error {
			_, err := svc.Verify(ctx, &transport.VerifyRequest{Backend: be, KeyID: key, Data: data, Signature: data})
			return err
		},
		"VerifyHMAC": func(ctx context.Context) error {
			_, err := svc.VerifyHMAC(ctx, &transport.VerifyHMACRequest{Backend: be, KeyID: key, Data: data, MAC: data})
			return err
		},
		"WrapKey": func(ctx context.Context) error {
			_, err := svc.WrapKey(ctx, &transport.WrapKeyRequest{Backend: be, KeyMaterial: data, Algorithm: "RSAES_OAEP_SHA_256"})
			return err
		},
		"WrapKeyByID": func(ctx context.Context) error {
			_, err := svc.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{WrappingKeyBackend: be, WrappingKeyID: key, TargetKeyBackend: be, TargetKeyID: "k2"})
			return err
		},
	}
	for name, call := range verbs {
		t.Run(name, func(t *testing.T) {
			for caller, ctx := range identityFreeContexts() {
				assert.ErrorIs(t, recoverCall(ctx, call), auth.ErrUnauthenticated, caller)
			}
		})
	}
}

// TestPermitIssuerSignature_BindsTheCallersTenant proves the issuer policy
// answers a tenant caller for its own tenant only, the platform for every
// tenant, and a context with no identity for none.
func TestPermitIssuerSignature_BindsTheCallersTenant(t *testing.T) {
	svc, caCert := newIssuanceService(t)
	// "" and the reserved name both name the system tenant.
	foreign := []string{"tenant-b", "", qrdbsdk.SystemTenantID}

	require.NoError(t, svc.PermitIssuerSignature(tenantCtx("tenant-a"), "tenant-a", caCert), "own tenant")
	for _, target := range foreign {
		requireBindingRefusal(t, svc.PermitIssuerSignature(tenantCtx("tenant-a"), target, caCert), target)
	}
	for _, target := range append(foreign, "tenant-a") {
		assert.NoError(t, svc.PermitIssuerSignature(systemCtx(), target, caCert), "platform caller for %q", target)
		for caller, ctx := range identityFreeContexts() {
			requireUnauthenticated(t, svc.PermitIssuerSignature(ctx, target, caCert), caller+" for "+target)
		}
	}
}

// TestPermitIssuerSignature_OwnTenantPolicyForbidsTheIssuer proves a tenant
// caller whose tenant's policy retires the issuer's signature is told so, and
// is not answered as if it had asked about another tenant.
func TestPermitIssuerSignature_OwnTenantPolicyForbidsTheIssuer(t *testing.T) {
	svc, caCert := newIssuanceService(t)
	ctx := tenantCtx("tenant-a")
	_, err := setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 0, retireIssuerSignature(types.SigECDSAWithSHA256))
	require.NoError(t, err)

	err = svc.PermitIssuerSignature(ctx, "tenant-a", caCert)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	var refused *TenantBindingError
	assert.False(t, errors.As(err, &refused), "not a binding refusal")

	assert.NoError(t, svc.PermitIssuerSignature(tenantCtx("tenant-b"), "tenant-b", caCert), "another tenant's own policy")
}

// recordingTenantServicer records the name of each call it receives. A
// method it does not implement panics, which the tests read as a call.
type recordingTenantServicer struct {
	fakeTenantServicer
	calls []string
}

func (r *recordingTenantServicer) CheckBarrierMode(ctx context.Context, id string, mode qrdbsdk.StrategyID) error {
	r.calls = append(r.calls, "CheckBarrierMode")
	return r.fakeTenantServicer.CheckBarrierMode(ctx, id, mode)
}

func (r *recordingTenantServicer) CreateTenant(ctx context.Context, id, name string, iso qrdbsdk.TenantIsolationType, opts ...qrdbsdk.CreateTenantOption) (*qrdbsdk.ServiceTenantInfo, error) {
	r.calls = append(r.calls, "CreateTenant")
	return r.fakeTenantServicer.CreateTenant(ctx, id, name, iso, opts...)
}

func (r *recordingTenantServicer) GetTenant(ctx context.Context, id string) (*qrdbsdk.ServiceTenantInfo, error) {
	r.calls = append(r.calls, "GetTenant")
	return r.fakeTenantServicer.GetTenant(ctx, id)
}

func (r *recordingTenantServicer) ListTenants(ctx context.Context) ([]qrdbsdk.ServiceTenantInfo, error) {
	r.calls = append(r.calls, "ListTenants")
	return r.fakeTenantServicer.ListTenants(ctx)
}

func (r *recordingTenantServicer) DeleteTenant(ctx context.Context, id string) error {
	r.calls = append(r.calls, "DeleteTenant")
	return r.fakeTenantServicer.DeleteTenant(ctx, id)
}

func (r *recordingTenantServicer) UpdateEntitlements(ctx context.Context, id string, ents *qrdbsdk.Entitlements) (*qrdbsdk.ServiceTenantInfo, error) {
	r.calls = append(r.calls, "UpdateEntitlements")
	return r.fakeTenantServicer.UpdateEntitlements(ctx, id, ents)
}

func (r *recordingTenantServicer) UpdateQuotas(ctx context.Context, id string, q *qrdbsdk.Quotas) (*qrdbsdk.ServiceTenantInfo, error) {
	r.calls = append(r.calls, "UpdateQuotas")
	return r.fakeTenantServicer.UpdateQuotas(ctx, id, q)
}

// TestTenantVerbs_NoIdentityNeverReachesTheTenantService proves each tenant
// verb refuses a caller with no identity before go-qrdb's tenant service is
// asked anything. The same call from the platform does reach it, so an empty
// record means the refusal came first.
func TestTenantVerbs_NoIdentityNeverReachesTheTenantService(t *testing.T) {
	create := func() *transport.CreateTenantRequest {
		return &transport.CreateTenantRequest{
			ID: "tenant-a", Name: "Tenant A", IsolationType: "prefix",
			AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		}
	}
	verbs := map[string]func(context.Context, *XKMSService) error{
		"CreateTenant": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.CreateTenant(ctx, create())
			return err
		},
		"CreateTenantDetail": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.CreateTenantDetail(ctx, create(), nil)
			return err
		},
		"CreateTenantWithAdmin": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.CreateTenantWithAdmin(ctx, create(), TenantFirstAdmin{
				Username: testutil.FirstBootTenantAdmin, KeyFingerprint: testutil.FirstAdminKeyFingerprint(),
			}, nil)
			return err
		},
		"GetTenant": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.GetTenant(ctx, "tenant-a")
			return err
		},
		"GetTenantDetail": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.GetTenantDetail(ctx, "tenant-a")
			return err
		},
		"ListTenants": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.ListTenants(ctx)
			return err
		},
		"ListTenantDetails": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.ListTenantDetails(ctx, "")
			return err
		},
		"DeleteTenant": func(ctx context.Context, svc *XKMSService) error {
			return svc.DeleteTenant(ctx, "tenant-a")
		},
		"UpdateTenantEntitlements": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.UpdateTenantEntitlements(ctx, &transport.UpdateTenantEntitlementsRequest{TenantID: "tenant-a"})
			return err
		},
		"UpdateTenantQuotas": func(ctx context.Context, svc *XKMSService) error {
			_, err := svc.UpdateTenantQuotas(ctx, &transport.UpdateTenantQuotasRequest{TenantID: "tenant-a"})
			return err
		},
	}
	for name, call := range verbs {
		t.Run(name, func(t *testing.T) {
			for caller, ctx := range identityFreeContexts() {
				tenants := &recordingTenantServicer{}
				svc := &XKMSService{}
				svc.SetTenantService(tenants)
				err := recoverCall(ctx, func(ctx context.Context) error { return call(ctx, svc) })
				require.ErrorIs(t, err, auth.ErrUnauthenticated, caller)
				require.Empty(t, tenants.calls, caller)
			}

			tenants := &recordingTenantServicer{}
			svc := &XKMSService{}
			svc.SetTenantService(tenants)
			err := recoverCall(systemCtx(), func(ctx context.Context) error { return call(ctx, svc) })
			require.NotErrorIs(t, err, auth.ErrUnauthenticated)
			require.NotEmpty(t, tenants.calls, "the platform's call reaches the tenant service: %v", err)
		})
	}
}
