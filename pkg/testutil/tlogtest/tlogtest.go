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

// Package tlogtest holds the fixture the transports share to test the
// transparency log verbs: a service over an in-memory node log, an authorizer
// granting only the named actions, and the round trip every transport serves.
package tlogtest

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const (
	// Tenant is the caller's tenant.
	Tenant = "tenant-a"
	// ForeignTenant is another tenant.
	ForeignTenant = "tenant-b"
	// DenialReason is the authorizer's text no client may be shown.
	DenialReason = "no grant in the test role"
)

// SHA256 is a well-formed document digest.
var SHA256 = strings.Repeat("ab", 32)

// Caller returns the identity the fixture's calls are made under.
func Caller() *auth.Identity {
	return &auth.Identity{Subject: "cert-7", UserID: 7, Username: "alice", TenantID: Tenant}
}

// Append returns a request for a well-formed external entry.
func Append() *transport.TransparencyLogAppendRequest {
	return &transport.TransparencyLogAppendRequest{Kind: tlog.KindExternal, Event: "deploy", SHA256: SHA256}
}

// NewService returns a service over an empty node log and the authorizer it
// uses, which grants exactly the named transparency_log actions.
func NewService(t *testing.T, actions ...string) (*xkms.XKMSService, *auth.Authorizer) {
	t.Helper()
	granted := grants{}
	for _, action := range actions {
		granted[auth.ResourceTransparencyLog+":"+action] = true
	}
	authorizer := auth.NewAuthorizer(granted)
	serviceprincipal.Option() // registers the principal's grant
	svc := &xkms.XKMSService{}
	svc.SetAuthorizer(authorizer)
	svc.SetTransparencyLog(&xkms.TransparencyLogConfig{
		Logs: &node{logs: map[string]*log{}}, Keys: keyType{}, Principal: "xkms",
	})
	return svc, authorizer
}

// RoundTrip appends two entries through client and reads back the head, an
// inclusion proof and a consistency proof. The caller holds append_external
// and get.
func RoundTrip(ctx context.Context, t *testing.T, client transport.TransparencyLogService) {
	t.Helper()
	first, err := client.TransparencyLogAppend(ctx, Append())
	require.NoError(t, err)
	assert.Equal(t, uint64(0), first.Index)
	second := Append()
	second.TenantID, second.Log = Tenant, first.Log
	appended, err := client.TransparencyLogAppend(ctx, second)
	require.NoError(t, err)
	assert.Equal(t, &transport.TransparencyLogAppendResponse{Log: first.Log, Index: 1}, appended)

	head, err := client.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{TenantID: Tenant, Log: first.Log})
	require.NoError(t, err)
	assert.Equal(t, &transport.TransparencyLogHeadResponse{
		Log: first.Log, Size: 2, Root: []byte("root of 2"), Checkpoint: []byte("signed 2"),
	}, head)

	inclusion, err := client.TransparencyLogInclusionProof(ctx, &transport.TransparencyLogInclusionProofRequest{
		TenantID: Tenant, Log: first.Log, Index: 1, Size: 2,
	})
	require.NoError(t, err)
	assert.Equal(t, &transport.TransparencyLogInclusionProofResponse{
		Log: first.Log, Index: 1, Size: 2, Hashes: [][]byte{[]byte("leaf 1"), []byte("tree 2")},
	}, inclusion)

	consistency, err := client.TransparencyLogConsistencyProof(ctx, &transport.TransparencyLogConsistencyProofRequest{
		TenantID: Tenant, Log: first.Log, Size1: 1, Size2: 2,
	})
	require.NoError(t, err)
	assert.Equal(t, &transport.TransparencyLogConsistencyProofResponse{
		Log: first.Log, Size1: 1, Size2: 2, Hashes: [][]byte{[]byte("from 1"), []byte("to 2")},
	}, consistency)
}

// Calls returns every verb of client, each naming tenant.
func Calls(ctx context.Context, client transport.TransparencyLogService, tenant string) map[string]func() error {
	const name = "external"
	return map[string]func() error{
		"append": func() error {
			req := Append()
			req.TenantID = tenant
			_, err := client.TransparencyLogAppend(ctx, req)
			return err
		},
		"head": func() error {
			_, err := client.TransparencyLogHead(ctx, &transport.TransparencyLogHeadRequest{TenantID: tenant, Log: name})
			return err
		},
		"inclusion proof": func() error {
			_, err := client.TransparencyLogInclusionProof(ctx, &transport.TransparencyLogInclusionProofRequest{TenantID: tenant, Log: name, Size: 1})
			return err
		},
		"consistency proof": func() error {
			_, err := client.TransparencyLogConsistencyProof(ctx, &transport.TransparencyLogConsistencyProofRequest{TenantID: tenant, Log: name, Size1: 1, Size2: 1})
			return err
		},
	}
}

// NilCalls returns every verb of client with a nil request.
func NilCalls(ctx context.Context, client transport.TransparencyLogService) map[string]func() error {
	return map[string]func() error{
		"append":            func() error { _, err := client.TransparencyLogAppend(ctx, nil); return err },
		"head":              func() error { _, err := client.TransparencyLogHead(ctx, nil); return err },
		"inclusion proof":   func() error { _, err := client.TransparencyLogInclusionProof(ctx, nil); return err },
		"consistency proof": func() error { _, err := client.TransparencyLogConsistencyProof(ctx, nil); return err },
	}
}

// grants is an RBAC client that admits the permissions it holds.
type grants map[string]bool

func (g grants) Authorize(_ context.Context, _ *qrdbtransport.Identity, resource, action string) error {
	if g[resource+":"+action] {
		return nil
	}
	return &qrdbsdk.PermissionDeniedError{Resource: resource, Action: action, Reason: DenialReason}
}

func (g grants) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (g grants) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

type keyType struct{}

func (keyType) KeyType(context.Context) (qrdbsdk.HeadSignatureType, error) {
	return qrdbsdk.HeadSignatureECDSAP256SHA256, nil
}

type log struct {
	size, signed uint64
}

// node keeps each tenant's logs apart by the identity on the call. Its heads
// and proofs spell what was asked, so a swapped field shows.
type node struct {
	qrdbtransport.VlogClient
	mu   sync.Mutex
	logs map[string]*log // "<tenant>/<log>"
}

func (n *node) Vlog() qrdbtransport.VlogClient { return n }

// CallerScopedListing declares that the node acts as the caller on the context.
func (n *node) CallerScopedListing() bool { return true }

func (n *node) open(ctx context.Context, name string) (*log, error) {
	l, ok := n.logs[auth.GetIdentity(ctx).TenantID+"/"+name]
	if !ok {
		return nil, &tlog.LogNotFoundError{}
	}
	return l, nil
}

func (n *node) VlogCreate(ctx context.Context, req *vlogwire.CreateRequest) (*vlogwire.CreateResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.logs[auth.GetIdentity(ctx).TenantID+"/"+req.Log] = &log{}
	return &vlogwire.CreateResult{}, nil
}

func (n *node) VlogAppend(ctx context.Context, req *vlogwire.AppendRequest) (*vlogwire.AppendResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	l, err := n.open(ctx, req.Log)
	if err != nil {
		return nil, err
	}
	first := l.size
	l.size += uint64(len(req.Entries))
	return &vlogwire.AppendResult{FirstIndex: first, Count: 1}, nil
}

func (n *node) VlogHead(ctx context.Context, req *vlogwire.LogRequest) (*vlogwire.Head, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	l, err := n.open(ctx, req.Log)
	if err != nil {
		return nil, err
	}
	head := &vlogwire.Head{Size: l.size, Root: fmt.Appendf(nil, "root of %d", l.size), CheckpointSize: l.signed}
	if l.signed > 0 {
		head.Checkpoint = fmt.Appendf(nil, "signed %d", l.signed)
	}
	return head, nil
}

func (n *node) VlogSignHead(ctx context.Context, req *vlogwire.LogRequest) (*vlogwire.SignHeadResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	l, err := n.open(ctx, req.Log)
	if err != nil {
		return nil, err
	}
	l.signed = l.size
	result := &vlogwire.SignHeadResult{Checkpoint: fmt.Appendf(nil, "signed %d", l.signed)}
	result.Head.Size, result.Head.Root = l.size, fmt.Appendf(nil, "root of %d", l.size)
	return result, nil
}

func (n *node) VlogProveInclusion(ctx context.Context, req *vlogwire.InclusionRequest) (*vlogwire.InclusionProof, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	l, err := n.open(ctx, req.Log)
	if err != nil {
		return nil, err
	}
	if req.Size > l.size {
		return nil, &tlog.SizeOutOfRangeError{Size: req.Size, Limit: l.size}
	}
	if req.Index >= req.Size {
		return nil, &tlog.IndexOutOfRangeError{Index: req.Index, Size: req.Size}
	}
	return &vlogwire.InclusionProof{Index: req.Index, Size: req.Size, Hashes: [][]byte{
		fmt.Appendf(nil, "leaf %d", req.Index), fmt.Appendf(nil, "tree %d", req.Size),
	}}, nil
}

func (n *node) VlogProveConsistency(ctx context.Context, req *vlogwire.ConsistencyRequest) (*vlogwire.ConsistencyProof, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	l, err := n.open(ctx, req.Log)
	if err != nil {
		return nil, err
	}
	if req.Size2 > l.size {
		return nil, &tlog.SizeOutOfRangeError{Size: req.Size2, Limit: l.size}
	}
	return &vlogwire.ConsistencyProof{Size1: req.Size1, Size2: req.Size2, Hashes: [][]byte{
		fmt.Appendf(nil, "from %d", req.Size1), fmt.Appendf(nil, "to %d", req.Size2),
	}}, nil
}
