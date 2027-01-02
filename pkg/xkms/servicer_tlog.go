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
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

// The transparency log service layer. A caller appends to and reads its own
// tenant's logs only, under its own identity; go-qrdb authorizes that
// identity again. Creating a missing log and signing its head are the
// service's own work and run as its service principal in the caller's tenant.

// delegationSerialKey is the identity metadata go-qrdb sets when it verified
// a tenant-issued delegation certificate (Node.DelegatedContext).
const delegationSerialKey = "delegation_serial"

// The go-qrdb permissions the service principal acts with, one per call.
const (
	vlogCreatePermission   qrdbsdk.Permission = "vlog:create"
	vlogSignHeadPermission qrdbsdk.Permission = "vlog:sign_head"
)

// ErrNoDelegation refuses a service principal acting inside a tenant that
// issued it no delegation.
var ErrNoDelegation = errors.New("service principal holds no delegation of the tenant")

// LogOfKindError refuses an append that names a log its entry kind does not
// belong to.
type LogOfKindError struct {
	Kind string
	Log  string
	Want string
}

func (e *LogOfKindError) Error() string {
	return fmt.Sprintf("transparency log entry kind %q belongs to log %q, not %q", e.Kind, e.Want, e.Log)
}

// TransparencyLogConfig wires the transparency log of an XKMSService.
type TransparencyLogConfig struct {
	// Logs is the node client whose verifiable logs hold the entries.
	Logs tlog.VlogSource
	// Keys gives the signature type a new log is created with.
	Keys tlog.KeyTypeSource
	// Principal names the service principal that creates logs and signs heads.
	// Its registered grant must hold vlog:create and vlog:sign_head.
	Principal string
}

// errLogClientNotCallerScoped answers every verb over a log client that acts
// as its connection's principal instead of the caller on the context.
var errLogClientNotCallerScoped = fmt.Errorf("%w: the transparency log's node client is not caller scoped: it acts as its connection's principal, not as the caller", ErrNotConfigured)

// SetTransparencyLog wires the transparency log. A nil cfg, the state before
// any call, answers every method with ErrNotConfigured, and so does a client
// that does not act as the caller on the context (auth.IsCallerScoped).
func (s *XKMSService) SetTransparencyLog(cfg *TransparencyLogConfig) { s.tlogConfig.store(cfg) }

// callerScoped reports whether Logs acts as the caller on the context: a
// client that declares so, or one whose RBAC client auth.IsCallerScoped
// accepts. Anything unrecognised is not.
func (c *TransparencyLogConfig) callerScoped() bool {
	switch logs := c.Logs.(type) {
	case auth.CallerScopedLister:
		return logs.CallerScopedListing()
	case interface {
		RBAC() qrdbtransport.RBACClient
	}:
		return auth.IsCallerScoped(logs.RBAC())
	default:
		return false
	}
}

// asPrincipal returns ctx carrying the service principal inside tenant,
// holding only permission. A permission the principal's own grant lacks is
// refused.
func (c *TransparencyLogConfig) asPrincipal(ctx context.Context, tenant string, permission qrdbsdk.Permission) (context.Context, error) {
	if !qrdbsdk.HasPermissionRoleGrant(c.Principal, permission) {
		resource, action, _ := strings.Cut(string(permission), ":")
		return nil, &qrdbsdk.PermissionDeniedError{
			Resource: resource, Action: action,
			Reason: fmt.Sprintf("service principal %q is not granted %s", c.Principal, permission),
		}
	}
	id := qrdbsdk.NewServicePrincipal(c.Principal, tenant, []string{string(permission)})
	return qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, id), tenant), nil
}

// TransparencyLogAppend appends one entry to the caller's tenant's log of the
// entry's kind, creating the log on its first entry.
//
// Permission: transparency_log:get and the kind's action on transparency_log
// (appendAction).
func (s *XKMSService) TransparencyLogAppend(ctx context.Context, req *transport.TransparencyLogAppendRequest) (*transport.TransparencyLogAppendResponse, error) {
	const op = "transparency log append"
	cfg, err := s.transparencyLog()
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, ErrNilRequest
	}
	identity := auth.GetIdentity(ctx)
	if identity == nil {
		return nil, auth.ErrUnauthenticated
	}
	action, err := appendAction(req.Kind)
	if err != nil {
		return nil, err
	}
	tenant, err := s.transparencyLogTenant(ctx, op, req.TenantID, auth.ActionGet, action)
	if err != nil {
		return nil, err
	}
	id, err := callerSPIFFEID(identity, tenant)
	if err != nil {
		return nil, &tlog.InvalidEntryError{Kind: req.Kind, Field: "spiffe_id", Err: err}
	}
	entry, err := tlog.NewCallerEntry(req.Kind, tlog.CallerDocument{
		Event: req.Event, SHA256: req.SHA256, Reason: req.Reason,
	}, id)
	if err != nil {
		return nil, err
	}
	if req.Log != "" && req.Log != entry.Log() {
		return nil, &LogOfKindError{Kind: req.Kind, Log: req.Log, Want: entry.Log()}
	}
	body, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	node := tlog.NewNodeAppender(cfg.Logs, tlog.NodeAppenderConfig{
		Tenant: tenant,
		Keys:   cfg.Keys,
		CreateContext: func(ctx context.Context) (context.Context, error) {
			return cfg.asPrincipal(ctx, tenant, vlogCreatePermission)
		},
	})
	index, err := node.AppendIndexed(qrdbsdk.ContextWithTenant(ctx, tenant), entry.Log(), body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	return &transport.TransparencyLogAppendResponse{Log: entry.Log(), Index: index}, nil
}

// TransparencyLogHead returns the current head of one of the caller's
// tenant's logs with the checkpoint over it. When the stored checkpoint is
// missing or older than the tree, the log's own key signs the current head; a
// head that cannot be signed is an error, never an unsigned or older one.
//
// Permission: transparency_log:get.
func (s *XKMSService) TransparencyLogHead(ctx context.Context, req *transport.TransparencyLogHeadRequest) (*transport.TransparencyLogHeadResponse, error) {
	const op = "transparency log head"
	if req == nil {
		return nil, ErrNilRequest
	}
	cfg, tenant, err := s.transparencyLogReader(ctx, op, req.TenantID, req.Log)
	if err != nil {
		return nil, err
	}
	logs := cfg.Logs.Vlog()
	callerCtx := qrdbsdk.ContextWithTenant(ctx, tenant)
	named := &vlogwire.LogRequest{Log: req.Log}
	head, err := logs.VlogHead(callerCtx, named)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	if signedHead(head) {
		return headResponse(req.Log, head), nil
	}
	signerCtx, err := cfg.asPrincipal(ctx, tenant, vlogSignHeadPermission)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	signed, signErr := logs.VlogSignHead(signerCtx, named)
	if signErr == nil {
		return &transport.TransparencyLogHeadResponse{
			Log: req.Log, Size: signed.Head.Size, Root: signed.Head.Root, Checkpoint: signed.Checkpoint,
		}, nil
	}
	// A concurrent reader may have signed the same tree first.
	head, err = logs.VlogHead(callerCtx, named)
	if err != nil || !signedHead(head) {
		return nil, fmt.Errorf("%s: sign the current head: %w", op, signErr)
	}
	return headResponse(req.Log, head), nil
}

// TransparencyLogInclusionProof returns go-qrdb's proof that an entry of one
// of the caller's tenant's logs is in its tree of the requested size.
//
// Permission: transparency_log:get.
func (s *XKMSService) TransparencyLogInclusionProof(ctx context.Context, req *transport.TransparencyLogInclusionProofRequest) (*transport.TransparencyLogInclusionProofResponse, error) {
	const op = "transparency log inclusion proof"
	if req == nil {
		return nil, ErrNilRequest
	}
	cfg, tenant, err := s.transparencyLogReader(ctx, op, req.TenantID, req.Log)
	if err != nil {
		return nil, err
	}
	proof, err := cfg.Logs.Vlog().VlogProveInclusion(qrdbsdk.ContextWithTenant(ctx, tenant),
		&vlogwire.InclusionRequest{Log: req.Log, Index: req.Index, Size: req.Size})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	return &transport.TransparencyLogInclusionProofResponse{
		Log: req.Log, Index: proof.Index, Size: proof.Size, Hashes: proof.Hashes,
	}, nil
}

// TransparencyLogConsistencyProof returns go-qrdb's proof that one tree of
// one of the caller's tenant's logs is a prefix of another.
//
// Permission: transparency_log:get.
func (s *XKMSService) TransparencyLogConsistencyProof(ctx context.Context, req *transport.TransparencyLogConsistencyProofRequest) (*transport.TransparencyLogConsistencyProofResponse, error) {
	const op = "transparency log consistency proof"
	if req == nil {
		return nil, ErrNilRequest
	}
	cfg, tenant, err := s.transparencyLogReader(ctx, op, req.TenantID, req.Log)
	if err != nil {
		return nil, err
	}
	proof, err := cfg.Logs.Vlog().VlogProveConsistency(qrdbsdk.ContextWithTenant(ctx, tenant),
		&vlogwire.ConsistencyRequest{Log: req.Log, Size1: req.Size1, Size2: req.Size2})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	return &transport.TransparencyLogConsistencyProofResponse{
		Log: req.Log, Size1: proof.Size1, Size2: proof.Size2, Hashes: proof.Hashes,
	}, nil
}

// transparencyLog returns the wiring, or why there is none to use.
func (s *XKMSService) transparencyLog() (*TransparencyLogConfig, error) {
	cfg := s.tlogConfig.load()
	if cfg == nil {
		return nil, ErrNotConfigured
	}
	if !cfg.callerScoped() {
		return nil, errLogClientNotCallerScoped
	}
	return cfg, nil
}

// transparencyLogReader returns the wiring and the tenant of a read of log the
// caller is authorized for, refusing a name go-xkms keeps no log under.
func (s *XKMSService) transparencyLogReader(ctx context.Context, op, requested, log string) (*TransparencyLogConfig, string, error) {
	cfg, err := s.transparencyLog()
	if err != nil {
		return nil, "", err
	}
	tenant, err := s.transparencyLogTenant(ctx, op, requested, auth.ActionGet)
	if err != nil {
		return nil, "", err
	}
	if !managedLog(log) {
		return nil, "", &tlog.InvalidLogNameError{Field: "log", Name: log}
	}
	return cfg, tenant, nil
}

// managedLog reports whether name is a log these verbs read.
func managedLog(name string) bool {
	switch name {
	case tlog.LogIssuance, tlog.LogImageSigning, tlog.LogRevocation,
		tlog.LogCeremony, tlog.LogExternal, tlog.LogManifest, tlog.LogValidationRegistry:
		return true
	default:
		return false
	}
}

// transparencyLogTenant returns the caller's tenant after refusing a request
// for another one, a service principal that tenant issued no delegation to,
// and a caller without every one of actions. Without an enabled authorizer
// nobody holds them: unlike AuthorizeCaller, this check then refuses.
func (s *XKMSService) transparencyLogTenant(ctx context.Context, op, requested string, actions ...string) (string, error) {
	tenant, err := ownTenant(ctx, op, requested)
	if err != nil {
		return "", err
	}
	identity := auth.GetIdentity(ctx)
	if tenant != "" && qrdbsdk.IsServicePrincipal(identity) && identity.Metadata[delegationSerialKey] == "" {
		return "", ErrNoDelegation
	}
	authorizer := s.EnabledAuthorizer()
	for _, action := range actions {
		if authorizer == nil {
			denied := &qrdbsdk.PermissionDeniedError{
				Resource: auth.ResourceTransparencyLog, Action: action, Reason: "no enabled authorizer is wired",
			}
			if identity != nil {
				denied.Subject = identity.Subject
			}
			return "", denied
		}
		if err := authorizer.Authorize(ctx, identity, auth.ResourceTransparencyLog, action); err != nil {
			return "", err
		}
	}
	return qrdbsdk.NormalizeTenantID(tenant), nil
}

// appendAction returns the action that appends an entry of kind.
func appendAction(kind string) (string, error) {
	switch kind {
	case tlog.KindExternal:
		return auth.ActionAppendExternal, nil
	case tlog.KindManifestHead:
		return auth.ActionAppendManifestHead, nil
	case tlog.KindManifestHeadRevoked:
		return auth.ActionRevokeManifestHead, nil
	case tlog.KindManifestDeclaration:
		return auth.ActionAppendManifestDeclaration, nil
	case tlog.KindManifestDeclarationRevoked:
		return auth.ActionRevokeManifestDeclaration, nil
	case tlog.KindRegistryRevision:
		return auth.ActionAppendRegistryRevision, nil
	case tlog.KindCertIssued, tlog.KindImageSigned, tlog.KindRevoked, tlog.KindCeremony:
		return "", &tlog.ReservedKindError{Kind: kind}
	default:
		return "", &tlog.UnknownKindError{Kind: kind}
	}
}

// callerSPIFFEID returns the SPIFFE ID of identity in tenant: a user account
// by its username, any other principal by its subject.
func callerSPIFFEID(identity *auth.Identity, tenant string) (string, error) {
	id := spiffe.ID{
		TenantID: tenant,
		Kind:     spiffe.KindService,
		Name:     strings.TrimPrefix(identity.Subject, qrdbsdk.ServicePrincipalSubjectPrefix),
	}
	if username := accountUsername(identity); identity.UserID != 0 || username != "" {
		id.Kind, id.Name = spiffe.KindUser, username
	}
	uri, err := id.URI()
	if err != nil {
		return "", err
	}
	return uri.String(), nil
}

// accountUsername returns the username of the account identity signed in as, or
// "" for a principal that is no account. A certificate sets it as the
// identity's username, a token as metadata beside the token's subject.
func accountUsername(identity *auth.Identity) string {
	if identity.Username != "" || qrdbsdk.IsServicePrincipal(identity) {
		return identity.Username
	}
	return identity.Metadata["username"]
}

// signedHead reports whether head's stored checkpoint covers its whole tree.
func signedHead(head *vlogwire.Head) bool {
	return len(head.Checkpoint) > 0 && head.CheckpointSize == head.Size
}

func headResponse(log string, head *vlogwire.Head) *transport.TransparencyLogHeadResponse {
	return &transport.TransparencyLogHeadResponse{
		Log: log, Size: head.Size, Root: head.Root, Checkpoint: head.Checkpoint,
	}
}
