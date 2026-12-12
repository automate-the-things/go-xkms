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

package auth

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"strings"

	"google.golang.org/grpc/metadata"
)

// StaticTokenAuthenticator authenticates a single, per-launch bearer token
// presented over a loopback connection only. It backs the desktop
// standalone ("MS Access") mode: the shell boots the in-process engine on a
// loopback listener and hands the SPA this token, so the local owner is the
// only possible caller. It is deliberately HTTP-only and loopback-gated — it
// must never authenticate a remote request.
//
// The token binds to a go-qrdb user (row authz-claim-roles, #2605): every
// accepted request resolves that user's CURRENT record, and the identity
// carries its tenant and role IDs. A subject no active go-qrdb user backs is
// refused; no role is ever taken from the binding itself.
type StaticTokenAuthenticator struct {
	token   []byte
	binding Identity
	users   StaticTokenUserResolver
}

// StaticTokenUserResolver resolves the go-qrdb user a loopback token binds
// to and returns an identity carrying that user's current tenant and role
// IDs. QRDBUserResolver is the production implementation.
type StaticTokenUserResolver interface {
	ResolveUser(ctx context.Context, id *Identity) (*Identity, error)
}

// NewStaticTokenAuthenticator constructs an authenticator for the given
// per-launch token, bound to the go-qrdb user binding names by username
// (binding.Subject) in binding.TenantID. binding.Roles is ignored. A nil
// users refuses every request.
func NewStaticTokenAuthenticator(token string, binding Identity, users StaticTokenUserResolver) *StaticTokenAuthenticator {
	md := make(map[string]string, len(binding.Metadata)+2)
	for k, v := range binding.Metadata {
		md[k] = v
	}
	md["auth_method"] = "loopback-token"
	md[SubjectKindMetadataKey] = SubjectKindUsername
	return &StaticTokenAuthenticator{
		token:   []byte(token),
		binding: Identity{Subject: binding.Subject, TenantID: binding.TenantID, Metadata: md},
		users:   users,
	}
}

// AuthenticateHTTP accepts the request only when it originates on the loopback
// interface and carries the exact bearer token. The token comparison is
// constant-time.
func (a *StaticTokenAuthenticator) AuthenticateHTTP(r *http.Request) (*Identity, error) {
	if !isLoopbackRemote(r.RemoteAddr) {
		return nil, ErrAuthenticationFailed
	}

	const prefix = "Bearer "
	authz := r.Header.Get("Authorization")
	if !strings.HasPrefix(authz, prefix) {
		return nil, ErrAuthenticationFailed
	}
	presented := []byte(strings.TrimPrefix(authz, prefix))
	if subtle.ConstantTimeCompare(presented, a.token) != 1 {
		return nil, ErrAuthenticationFailed
	}

	if a.users == nil {
		return nil, ErrAuthenticationFailed
	}
	id, err := a.users.ResolveUser(r.Context(), a.cloneBinding())
	if err != nil || id == nil {
		return nil, ErrAuthenticationFailed
	}
	return id, nil
}

// AuthenticateGRPC always fails: the loopback token is an HTTP-only credential
// for the embedded desktop engine.
func (a *StaticTokenAuthenticator) AuthenticateGRPC(_ context.Context, _ metadata.MD) (*Identity, error) {
	return nil, ErrAuthenticationFailed
}

// Name returns the authenticator name.
func (a *StaticTokenAuthenticator) Name() string { return "statictoken" }

// cloneBinding returns a fresh copy of the binding so a resolver or handler
// mutating Metadata cannot corrupt the shared template.
func (a *StaticTokenAuthenticator) cloneBinding() *Identity {
	md := make(map[string]string, len(a.binding.Metadata))
	for k, v := range a.binding.Metadata {
		md[k] = v
	}
	return &Identity{
		Subject:  a.binding.Subject,
		TenantID: a.binding.TenantID,
		Metadata: md,
	}
}

// isLoopbackRemote reports whether addr (as found on http.Request.RemoteAddr)
// is a loopback address. A malformed address is treated as non-loopback.
func isLoopbackRemote(remoteAddr string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsLoopback()
}
