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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// tenantVlog is a node log service that keeps each tenant's entries apart by
// the identity on the call, and records who made each call.
type tenantVlog struct {
	qrdbtransport.VlogClient
	entries map[string][][]byte // "<tenant>/<log>"
	callers map[string]*auth.Identity
	origin  string
	head    *vlogwire.Head
	signErr error
	onSign  func()
	signed  int
}

func (v *tenantVlog) Vlog() qrdbtransport.VlogClient { return v }

// CallerScopedListing declares that the fake acts as the caller on the context.
func (v *tenantVlog) CallerScopedListing() bool { return true }

func (v *tenantVlog) call(ctx context.Context, op, log string) string {
	id := auth.GetIdentity(ctx)
	v.callers[op] = id
	return id.TenantID + "/" + log
}

func (v *tenantVlog) VlogCreate(ctx context.Context, req *vlogwire.CreateRequest) (*vlogwire.CreateResult, error) {
	v.entries[v.call(ctx, "create", req.Log)] = [][]byte{}
	v.origin = req.Origin
	return &vlogwire.CreateResult{}, nil
}

func (v *tenantVlog) VlogAppend(ctx context.Context, req *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	key := v.call(ctx, "append", req.Log)
	have, ok := v.entries[key]
	if !ok {
		return nil, &tlog.LogNotFoundError{}
	}
	v.entries[key] = append(have, req.Entries...)
	return &vlogwire.AppendResult{FirstIndex: uint64(len(have)), Count: 1}, nil
}

func (v *tenantVlog) VlogHead(ctx context.Context, req *vlogwire.LogRequest) (*vlogwire.Head, error) {
	v.call(ctx, "head", req.Log)
	h := *v.head
	return &h, nil
}

func (v *tenantVlog) VlogSignHead(ctx context.Context, req *vlogwire.LogRequest) (*vlogwire.SignHeadResult, error) {
	v.call(ctx, "sign", req.Log)
	v.signed++
	if v.onSign != nil {
		v.onSign()
	}
	if v.signErr != nil {
		return nil, v.signErr
	}
	res := &vlogwire.SignHeadResult{Checkpoint: []byte("signed now")}
	res.Head.Size, res.Head.Root = v.head.Size, v.head.Root
	return res, nil
}

func (v *tenantVlog) VlogProveInclusion(ctx context.Context, req *vlogwire.InclusionRequest) (*vlogwire.InclusionProof, error) {
	v.call(ctx, "inclusion", req.Log)
	return &vlogwire.InclusionProof{Index: req.Index, Size: req.Size, Hashes: [][]byte{{1}}}, nil
}

func (v *tenantVlog) VlogProveConsistency(ctx context.Context, req *vlogwire.ConsistencyRequest) (*vlogwire.ConsistencyProof, error) {
	v.call(ctx, "consistency", req.Log)
	return &vlogwire.ConsistencyProof{Size1: req.Size1, Size2: req.Size2, Hashes: [][]byte{{2}}}, nil
}

type p256Keys struct{}

func (p256Keys) KeyType(context.Context) (qrdbsdk.HeadSignatureType, error) {
	return qrdbsdk.HeadSignatureECDSAP256SHA256, nil
}

var tlogTestSum = strings.Repeat("ab", 32)

// tlogService returns a service over a fake node whose Authorizer grants
// exactly the named transparency_log actions, and a tenant-a user's context.
func tlogService(t *testing.T, actions ...string) (*XKMSService, *tenantVlog, context.Context) {
	t.Helper()
	granted := grantedRBAC{recordingRBAC: &recordingRBAC{}, grants: map[string]bool{}}
	for _, a := range actions {
		granted.grants[auth.ResourceTransparencyLog+":"+a] = true
	}
	v := &tenantVlog{
		entries: map[string][][]byte{}, callers: map[string]*auth.Identity{},
		head: &vlogwire.Head{Size: 3, Root: []byte("root"), Checkpoint: []byte("stored"), CheckpointSize: 3},
	}
	serviceprincipal.Option() // registers the principal's grant
	svc := &XKMSService{}
	svc.SetAuthorizer(auth.NewAuthorizer(granted))
	svc.SetTransparencyLog(&TransparencyLogConfig{Logs: v, Keys: p256Keys{}, Principal: "xkms"})
	return svc, v, auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "cert-7", UserID: 7, Username: "alice", TenantID: "tenant-a",
	})
}

func externalEntry() *transport.TransparencyLogAppendRequest {
	return &transport.TransparencyLogAppendRequest{Kind: tlog.KindExternal, Event: "deploy", SHA256: tlogTestSum}
}

func TestAppend_RefusesReservedKinds(t *testing.T) {
	svc, v, ctx := tlogService(t, auth.ActionGet, auth.ActionAppendExternal)
	for _, kind := range []string{"cert-issued", "image-signed", "revoked", "ca-ceremony"} {
		_, err := svc.TransparencyLogAppend(ctx, &transport.TransparencyLogAppendRequest{Kind: kind, SHA256: tlogTestSum})
		var reserved *tlog.ReservedKindError
		require.ErrorAs(t, err, &reserved, kind)
		require.Equal(t, kind, reserved.Kind)
	}
	_, err := svc.TransparencyLogAppend(ctx, &transport.TransparencyLogAppendRequest{Kind: "other", SHA256: tlogTestSum})
	var unknown *tlog.UnknownKindError
	require.ErrorAs(t, err, &unknown)
	require.Empty(t, v.callers, "a refused kind must not reach the node")
}

func TestAppend_UsesTheCallersIdentity(t *testing.T) {
	svc, v, ctx := tlogService(t, auth.ActionGet, auth.ActionAppendExternal)
	workload := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "builder", TenantID: "tenant-a"})
	for _, c := range []context.Context{ctx, workload} {
		_, err := svc.TransparencyLogAppend(c, externalEntry())
		require.NoError(t, err)
	}
	require.Equal(t, "builder", v.callers["append"].Subject, "the node must see the caller, not the service")
	require.Equal(t, "tenant-a/external", v.origin)

	// Creating the log is the service's own work, inside the tenant and with
	// nothing but the permission to create.
	creator := v.callers["create"]
	require.True(t, qrdbsdk.IsServicePrincipal(creator))
	require.Equal(t, "tenant-a", creator.TenantID)
	require.Equal(t, []string{"vlog:create"}, creator.ScopePermissions)

	entries := v.entries["tenant-a/external"]
	require.Len(t, entries, 2)
	for i, want := range []string{"spiffe://tenant-a/user/alice", "spiffe://tenant-a/svc/builder"} {
		var got map[string]string
		require.NoError(t, json.Unmarshal(entries[i], &got))
		require.Equal(t, want, got["spiffe_id"])
	}

	_, err := svc.TransparencyLogAppend(context.Background(), externalEntry())
	require.ErrorIs(t, err, auth.ErrUnauthenticated)
	unnamed := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "CN=a b", TenantID: "tenant-a"})
	_, err = svc.TransparencyLogAppend(unnamed, externalEntry())
	var invalid *tlog.InvalidEntryError
	require.ErrorAs(t, err, &invalid)
	require.Equal(t, "spiffe_id", invalid.Field)
}

// boundUser is a user store that binds every certificate to one account.
type boundUser auth.MTLSUser

func (u boundUser) GetByCertFingerprint(context.Context, string) (auth.MTLSUser, error) {
	return auth.MTLSUser(u), nil
}

// certificateLogin returns the identity of alice signed in by certificate.
func certificateLogin(t *testing.T) *auth.Identity {
	t.Helper()
	ca, err := testutil.GenerateTestCA()
	require.NoError(t, err)
	client, err := testutil.GenerateTestClientCert(ca, "cert-cn-is-not-the-username")
	require.NoError(t, err)
	authn := auth.NewMTLSAuthenticator(&auth.MTLSConfig{
		UserStore: boundUser{Username: "alice", TenantID: "tenant-a", Enabled: true},
	})
	identity, err := authn.AuthenticateHTTP(&http.Request{
		TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{client.Cert}},
	})
	require.NoError(t, err)
	return identity
}

// sessionLogin returns the identity of the session token minted for alice,
// whose sign-in method gives the token subject.
func sessionLogin(t *testing.T, subject string) *auth.Identity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuer, err := token.NewIssuer(&token.Config{
		Signer:        key,
		KeyAttributes: &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, SignatureAlgorithm: x509.ECDSAWithSHA256, Hash: crypto.SHA256},
		RefreshStore:  token.NewMemoryRefreshStore(),
	})
	require.NoError(t, err)
	pair, err := issuer.Mint(context.Background(), &auth.Identity{
		Subject: subject, TenantID: "tenant-a", Metadata: map[string]string{"username": "alice"},
	})
	require.NoError(t, err)
	authn, err := auth.NewJWTAuthenticator(&auth.JWTConfig{
		PublicKey: issuer.PublicKey(), Issuer: issuer.IssuerName(), Audience: issuer.Audience(),
	})
	require.NoError(t, err)
	identity, err := authn.AuthenticateHTTP(&http.Request{Header: http.Header{"Authorization": {"Bearer " + pair.AccessToken}}})
	require.NoError(t, err)
	return identity
}

// TestAppend_RecordsASignedInUserAsTheUser proves an entry names the account,
// whichever way it signed in.
func TestAppend_RecordsASignedInUserAsTheUser(t *testing.T) {
	for name, identity := range map[string]*auth.Identity{
		"certificate":                 certificateLogin(t),
		"session of a username":       sessionLogin(t, "alice"),
		"session of a passkey handle": sessionLogin(t, "Zm9vYmFy"),
	} {
		t.Run(name, func(t *testing.T) {
			svc, v, _ := tlogService(t, auth.ActionGet, auth.ActionAppendExternal)
			_, err := svc.TransparencyLogAppend(auth.WithIdentity(context.Background(), identity), externalEntry())
			require.NoError(t, err)
			require.Len(t, v.entries["tenant-a/external"], 1)
			require.Contains(t, string(v.entries["tenant-a/external"][0]), `"spiffe://tenant-a/user/alice"`)
		})
	}
}

func TestAppend_ManifestAndRegistryKindsNeedTheirPermission(t *testing.T) {
	actions := map[string]string{
		tlog.KindExternal:                   "append_external",
		tlog.KindManifestHead:               "append_manifest_head",
		tlog.KindManifestHeadRevoked:        "revoke_manifest_head",
		tlog.KindManifestDeclaration:        "append_manifest_declaration",
		tlog.KindManifestDeclarationRevoked: "revoke_manifest_declaration",
		tlog.KindRegistryRevision:           "append_registry_revision",
	}
	for kind, action := range actions {
		t.Run(kind, func(t *testing.T) {
			req := &transport.TransparencyLogAppendRequest{Kind: kind, SHA256: tlogTestSum}
			switch kind {
			case tlog.KindExternal:
				req.Event = "deploy"
			case tlog.KindManifestHeadRevoked, tlog.KindManifestDeclarationRevoked:
				req.Reason = "withdrawn"
			}
			others := []string{auth.ActionGet}
			for _, a := range actions {
				if a != action {
					others = append(others, a)
				}
			}
			svc, v, ctx := tlogService(t, others...)
			_, err := svc.TransparencyLogAppend(ctx, req)
			require.ErrorIs(t, err, errGrantMissing)
			require.Empty(t, v.callers)

			// The kind's permission alone does not reach the log either.
			svc, v, ctx = tlogService(t, action)
			_, err = svc.TransparencyLogAppend(ctx, req)
			require.ErrorIs(t, err, errGrantMissing)
			require.Empty(t, v.callers)

			svc, _, ctx = tlogService(t, auth.ActionGet, action)
			_, err = svc.TransparencyLogAppend(ctx, req)
			require.NoError(t, err)
		})
	}
}

func TestAppend_AnswersLogAndIndex(t *testing.T) {
	svc, v, ctx := tlogService(t, auth.ActionGet, auth.ActionAppendExternal, auth.ActionAppendManifestHead)
	for want := uint64(0); want < 3; want++ {
		got, err := svc.TransparencyLogAppend(ctx, externalEntry())
		require.NoError(t, err)
		require.Equal(t, &transport.TransparencyLogAppendResponse{Log: "external", Index: want}, got)
	}
	head := &transport.TransparencyLogAppendRequest{Log: "manifest", Kind: tlog.KindManifestHead, SHA256: tlogTestSum}
	got, err := svc.TransparencyLogAppend(ctx, head)
	require.NoError(t, err)
	require.Equal(t, &transport.TransparencyLogAppendResponse{Log: "manifest"}, got)

	head.Log = "external"
	_, err = svc.TransparencyLogAppend(ctx, head)
	var other *LogOfKindError
	require.ErrorAs(t, err, &other)
	require.Equal(t, "manifest", other.Want)
	require.Len(t, v.entries["tenant-a/external"], 3)
}

func TestAppend_EmbedderUnderATenantsDelegation(t *testing.T) {
	svc, v, _ := tlogService(t, auth.ActionGet, auth.ActionAppendExternal)
	id := qrdbsdk.NewServicePrincipal("quicbaas", "tenant-b", []string{"transparency_log:append_external", "vlog:append"})
	id.Metadata[delegationSerialKey] = "1f"
	req := externalEntry()
	req.TenantID = "tenant-b"
	_, err := svc.TransparencyLogAppend(auth.WithIdentity(context.Background(), id), req)
	require.NoError(t, err)
	require.Len(t, v.entries["tenant-b/external"], 1)
	require.Contains(t, string(v.entries["tenant-b/external"][0]), "spiffe://tenant-b/svc/quicbaas")
}

func TestAppend_EmbedderWithoutADelegationRefused(t *testing.T) {
	svc, v, _ := tlogService(t, auth.ActionAppendExternal, auth.ActionGet)
	undelegated := auth.WithIdentity(context.Background(), qrdbsdk.NewServicePrincipal("quicbaas", "tenant-b", []string{"vlog:append"}))
	_, err := svc.TransparencyLogAppend(undelegated, externalEntry())
	require.ErrorIs(t, err, ErrNoDelegation)
	_, err = svc.TransparencyLogHead(undelegated, &transport.TransparencyLogHeadRequest{Log: "external"})
	require.ErrorIs(t, err, ErrNoDelegation)

	// The node's own service context is the system tenant's.
	system := auth.WithIdentity(context.Background(), qrdbsdk.NewServicePrincipal("quicbaas", qrdbsdk.SystemTenantID, []string{"vlog:append"}))
	req := externalEntry()
	req.TenantID = "tenant-b"
	_, err = svc.TransparencyLogAppend(system, req)
	require.ErrorIs(t, err, qrdbsdk.ErrTenantMissing)
	require.Empty(t, v.callers)
}

// tlogReads calls each reading verb for tenant's external log.
func tlogReads(svc *XKMSService, ctx context.Context, tenant string) map[string]error {
	return tlogReadsOf(svc, ctx, tenant, "external")
}

func tlogReadsOf(svc *XKMSService, ctx context.Context, tenant, log string) map[string]error {
	_, head := svc.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{TenantID: tenant, Log: log})
	_, incl := svc.TransparencyLogInclusionProof(ctx, &transport.TransparencyLogInclusionProofRequest{TenantID: tenant, Log: log, Size: 1})
	_, cons := svc.TransparencyLogConsistencyProof(ctx, &transport.TransparencyLogConsistencyProofRequest{TenantID: tenant, Log: log, Size1: 1, Size2: 2})
	return map[string]error{"head": head, "inclusion": incl, "consistency": cons}
}

func TestTransparencyLog_AnotherTenantsLogRefused(t *testing.T) {
	svc, v, ctx := tlogService(t, auth.ActionGet, auth.ActionAppendExternal)
	system := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "root", TenantID: qrdbsdk.SystemTenantID})
	for _, c := range []context.Context{ctx, system} {
		for verb, err := range tlogReads(svc, c, "tenant-b") {
			require.ErrorIs(t, err, qrdbsdk.ErrTenantMissing, verb)
		}
		req := externalEntry()
		req.TenantID = "tenant-b"
		_, err := svc.TransparencyLogAppend(c, req)
		require.ErrorIs(t, err, qrdbsdk.ErrTenantMissing)
	}
	require.Empty(t, v.callers)

	for verb, err := range tlogReads(svc, ctx, "tenant-a") {
		require.NoError(t, err, verb)
		require.Equal(t, "tenant-a", v.callers[verb].TenantID)
	}
}

func TestTransparencyLog_ReadsNeedGet(t *testing.T) {
	svc, v, ctx := tlogService(t, auth.ActionAppendExternal)
	for verb, err := range tlogReads(svc, ctx, "") {
		require.ErrorIs(t, err, errGrantMissing, verb)
	}
	require.Empty(t, v.callers)
}

// With auth.enable_rbac off the server still wires the log. Nobody may then
// use it: no authorizer means no permission, not every permission.
func TestTransparencyLog_NeedsAnEnabledAuthorizer(t *testing.T) {
	granted := []string{auth.ActionGet, auth.ActionAppendExternal}
	for name, tc := range map[string]struct {
		actions []string
		wire    func(*XKMSService)
		allowed bool
	}{
		"none":     {granted, func(s *XKMSService) { s.SetAuthorizer(nil) }, false},
		"disabled": {granted, func(s *XKMSService) { s.SetAuthorizer(auth.NewAuthorizer(nil)) }, false},
		"denies":   {nil, func(*XKMSService) {}, false},
		"allows":   {granted, func(*XKMSService) {}, true},
	} {
		t.Run(name, func(t *testing.T) {
			svc, v, ctx := tlogService(t, tc.actions...)
			tc.wire(svc)
			errs := tlogReads(svc, ctx, "")
			_, errs["append"] = svc.TransparencyLogAppend(ctx, externalEntry())
			for verb, err := range errs {
				switch {
				case tc.allowed:
					require.NoError(t, err, verb)
				case name == "denies":
					require.ErrorIs(t, err, errGrantMissing, verb)
				default:
					var denied *qrdbsdk.PermissionDeniedError
					require.ErrorAs(t, err, &denied, verb)
					require.Equal(t, auth.ResourceTransparencyLog, denied.Resource, verb)
					require.Equal(t, auth.ActionGet, denied.Action, verb)
					require.Equal(t, "cert-7", denied.Subject, verb)
				}
			}
			if !tc.allowed {
				require.Empty(t, v.callers, "a refused call must not reach the node")
			}
		})
	}
}

func TestTransparencyLog_OnlyManagedLogsAreRead(t *testing.T) {
	svc, v, ctx := tlogService(t, auth.ActionGet)
	v.head = &vlogwire.Head{Size: 4, Root: []byte("r4")} // a read would sign it
	for _, name := range []string{"", "other", "External", "tenant-b/external", tlog.IssuanceLogName} {
		for verb, err := range tlogReadsOf(svc, ctx, "", name) {
			var invalid *tlog.InvalidLogNameError
			require.ErrorAs(t, err, &invalid, "%s of %q", verb, name)
			require.Equal(t, tlog.InvalidLogNameError{Field: "log", Name: name}, *invalid)
		}
	}
	require.Empty(t, v.callers, "a refused name must not reach the node")

	for _, name := range []string{"issuance", "image-signing", "revocation", "ceremony", "external", "manifest", "validation-registry"} {
		for verb, err := range tlogReadsOf(svc, ctx, "", name) {
			require.NoError(t, err, "%s of %q", verb, name)
		}
	}
}

func TestTransparencyLog_NotConfigured(t *testing.T) {
	svc := &XKMSService{}
	_, err := svc.TransparencyLogAppend(context.Background(), externalEntry())
	require.ErrorIs(t, err, ErrNotConfigured)
	for verb, err := range tlogReads(svc, context.Background(), "") {
		require.ErrorIs(t, err, ErrNotConfigured, verb)
	}
}

// dialedLogs declares that it does not act as the caller on the context.
type dialedLogs struct{ *tenantVlog }

func (dialedLogs) CallerScopedListing() bool { return false }

// undeclaredLogs says nothing about whom it acts as.
type undeclaredLogs struct{ v *tenantVlog }

func (u undeclaredLogs) Vlog() qrdbtransport.VlogClient { return u.v }

// clientLogs is known by its RBAC client alone, as *qrdbsdk.Client is.
type clientLogs struct {
	undeclaredLogs
	rbac qrdbtransport.RBACClient
}

func (c clientLogs) RBAC() qrdbtransport.RBACClient { return c.rbac }

// A client that acts as its connection's principal would append and read in
// that principal's tenant, whoever calls.
func TestTransparencyLog_ClientNotCallerScopedRefused(t *testing.T) {
	svc, v, ctx := tlogService(t, auth.ActionGet, auth.ActionAppendExternal)
	undeclared := undeclaredLogs{v}
	for name, logs := range map[string]tlog.VlogSource{
		"none":       nil,
		"undeclared": undeclared,
		"dialed":     clientLogs{undeclared, qrdbtransport.NewRemoteRBACClient(nil)},
		"declares":   dialedLogs{v},
	} {
		t.Run(name, func(t *testing.T) {
			svc.SetTransparencyLog(&TransparencyLogConfig{Logs: logs, Keys: p256Keys{}, Principal: "xkms"})
			errs := tlogReads(svc, ctx, "")
			_, errs["append"] = svc.TransparencyLogAppend(ctx, externalEntry())
			for verb, err := range errs {
				require.ErrorIs(t, err, ErrNotConfigured, verb)
				require.ErrorContains(t, err, "not caller scoped", verb)
			}
			require.Empty(t, v.callers)
		})
	}

	// The embedded node's client is the one the server passes.
	node, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)
	svc.SetTransparencyLog(&TransparencyLogConfig{Logs: node.Client(), Keys: p256Keys{}, Principal: "xkms"})
	_, err = svc.transparencyLog()
	require.NoError(t, err)
}

// The service principal acts with what its grant holds and nothing else.
func TestTransparencyLog_PrincipalWithoutTheGrantRefused(t *testing.T) {
	svc, v, ctx := tlogService(t, auth.ActionGet, auth.ActionAppendExternal)
	svc.SetTransparencyLog(&TransparencyLogConfig{Logs: v, Keys: p256Keys{}, Principal: "ungranted"})
	v.head = &vlogwire.Head{Size: 4, Root: []byte("r4")}
	_, headErr := svc.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{Log: "external"})
	_, appendErr := svc.TransparencyLogAppend(ctx, externalEntry())
	for action, err := range map[string]error{"sign_head": headErr, "create": appendErr} {
		var denied *qrdbsdk.PermissionDeniedError
		require.ErrorAs(t, err, &denied, action)
		require.Equal(t, "vlog", denied.Resource)
		require.Equal(t, action, denied.Action)
	}
	require.NotContains(t, v.callers, "sign")
	require.NotContains(t, v.callers, "create")
}

func TestTransparencyLogHead_SignsTheCurrentTree(t *testing.T) {
	head := &transport.TransparencyLogHeadRequest{Log: "external"}

	svc, v, ctx := tlogService(t, auth.ActionGet)
	got, err := svc.TransparencyLogHead(ctx, head)
	require.NoError(t, err)
	require.Equal(t, "stored", string(got.Checkpoint))
	require.Zero(t, v.signed, "a current checkpoint is answered as it is")

	for name, stale := range map[string]*vlogwire.Head{
		"missing": {Size: 4, Root: []byte("r4")},
		"older":   {Size: 4, Root: []byte("r4"), Checkpoint: []byte("stored"), CheckpointSize: 3},
	} {
		t.Run(name, func(t *testing.T) {
			svc, v, ctx := tlogService(t, auth.ActionGet)
			v.head = stale
			got, err := svc.TransparencyLogHead(ctx, head)
			require.NoError(t, err)
			require.Equal(t, &transport.TransparencyLogHeadResponse{
				Log: "external", Size: 4, Root: []byte("r4"), Checkpoint: []byte("signed now"),
			}, got)
			require.Equal(t, []string{"vlog:sign_head"}, v.callers["sign"].ScopePermissions)
			require.Equal(t, "tenant-a", v.callers["sign"].TenantID)

			v.signErr = errors.New("CA key is offline")
			got, err = svc.TransparencyLogHead(ctx, head)
			require.ErrorIs(t, err, v.signErr)
			require.Nil(t, got, "a head that cannot be signed is never answered")

			// Another reader signed the same tree first.
			v.onSign = func() {
				v.head = &vlogwire.Head{Size: 4, Root: []byte("r4"), Checkpoint: []byte("theirs"), CheckpointSize: 4}
			}
			got, err = svc.TransparencyLogHead(ctx, head)
			require.NoError(t, err)
			require.Equal(t, "theirs", string(got.Checkpoint))
		})
	}
}
