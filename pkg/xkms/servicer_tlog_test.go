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
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/checkpoint"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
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
	fresh   []byte // the checkpoint of VlogSignHead, "signed now" if nil
	onSign  func()
	signed  int
}

func (v *tenantVlog) Vlog() qrdbtransport.VlogClient { return v }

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
	if v.fresh != nil {
		res.Checkpoint = v.fresh
	}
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
	svc, v, ctx := tlogService(t, auth.ActionAppendExternal)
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
	svc, v, ctx := tlogService(t, auth.ActionAppendExternal)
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

			svc, _, ctx = tlogService(t, action)
			_, err = svc.TransparencyLogAppend(ctx, req)
			require.NoError(t, err)
		})
	}
}

func TestAppend_AnswersLogAndIndex(t *testing.T) {
	svc, v, ctx := tlogService(t, auth.ActionAppendExternal, auth.ActionAppendManifestHead)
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
	svc, v, _ := tlogService(t, auth.ActionAppendExternal)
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
	_, head := svc.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{TenantID: tenant, Log: "external"})
	_, incl := svc.TransparencyLogInclusionProof(ctx, &transport.TransparencyLogInclusionProofRequest{TenantID: tenant, Log: "external", Size: 1})
	_, cons := svc.TransparencyLogConsistencyProof(ctx, &transport.TransparencyLogConsistencyProofRequest{TenantID: tenant, Log: "external", Size1: 1, Size2: 2})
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

func TestTransparencyLog_NotConfigured(t *testing.T) {
	svc := &XKMSService{}
	_, err := svc.TransparencyLogAppend(context.Background(), externalEntry())
	require.ErrorIs(t, err, ErrNotConfigured)
	for verb, err := range tlogReads(svc, context.Background(), "") {
		require.ErrorIs(t, err, ErrNotConfigured, verb)
	}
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

// logKeys answers the one head key of tenant-a's external log.
type logKeys struct{ own *checkpoint.Verifier }

func (k logKeys) HeadVerifiers(_ context.Context, log qrdbsdk.HeadSignerRequest) ([]*checkpoint.Verifier, error) {
	if log.TenantID != "tenant-a" || log.Log != "external" {
		return nil, errors.New("keys of another log were asked for")
	}
	return []*checkpoint.Verifier{k.own}, nil
}

// failingKey is a key whose signing fails while err is set.
type failingKey struct {
	crypto.Signer
	err error
}

func (k *failingKey) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if k.err != nil {
		return nil, k.err
	}
	return k.Signer.Sign(r, msg, opts)
}

func TestTransparencyLogHead_ExtraSignatures(t *testing.T) {
	_, logKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	own, err := checkpoint.NewSigner("tenant-a/system/external", logKey)
	require.NoError(t, err)
	pqKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	root := bytes.Repeat([]byte{4}, checkpoint.HashSize)
	note, err := checkpoint.SignCheckpoint(&checkpoint.Checkpoint{Origin: "tenant-a/external", Size: 4, Hash: root}, own)
	require.NoError(t, err)
	current := &vlogwire.Head{Size: 4, Root: root, Checkpoint: note, CheckpointSize: 4}

	for name, place := range map[string]struct {
		set    func(v *tenantVlog)
		signed int
	}{
		"stored": {func(v *tenantVlog) { v.head = current }, 0},
		"freshly signed": {func(v *tenantVlog) {
			v.head, v.fresh = &vlogwire.Head{Size: 4, Root: root}, note
		}, 1},
		"signed by another reader": {func(v *tenantVlog) {
			v.head, v.signErr = &vlogwire.Head{Size: 4, Root: root}, errors.New("lost the race")
			v.onSign = func() { v.head = current }
		}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			extraKey := &failingKey{Signer: pqKey}
			extra, err := checkpoint.NewSigner("tenant-a/pq", extraKey)
			require.NoError(t, err)
			svc, v, ctx := tlogService(t, auth.ActionGet)
			svc.SetTransparencyLog(&TransparencyLogConfig{
				Logs: v, Keys: p256Keys{}, Principal: "xkms",
				Cosigner: &tlog.Cosigner{Heads: logKeys{own.Verifier()}, Signers: []*checkpoint.Signer{extra}},
			})
			head := &transport.TransparencyLogHeadRequest{Log: "external"}

			place.set(v)
			got, err := svc.TransparencyLogHead(ctx, head)
			require.NoError(t, err)
			require.Equal(t, place.signed, v.signed)
			require.Equal(t, uint64(4), got.Size)
			require.Equal(t, root, got.Root)
			require.True(t, bytes.HasPrefix(got.Checkpoint, note), "the text and the log's own line stay as they are")
			_, opened, err := checkpoint.OpenCheckpointSignedBy(got.Checkpoint, []*checkpoint.Verifier{own.Verifier()}, extra.Verifier())
			require.NoError(t, err)
			require.Len(t, opened.Verified, 2)

			place.set(v)
			extraKey.err = errors.New("extra key is offline")
			got, err = svc.TransparencyLogHead(ctx, head)
			require.ErrorIs(t, err, extraKey.err)
			require.Nil(t, got, "a line that cannot be added is never left out silently")
		})
	}
}
