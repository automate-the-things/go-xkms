// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package ssh

import (
	"context"
	"time"

	pkgscope "github.com/jeremyhahn/go-xkms/pkg/ssh/scope"
	pkgsession "github.com/jeremyhahn/go-xkms/pkg/ssh/session"
)

// dialNetworkSession is the transport-agnostic implementation of
// SessionClient.Dial shared by every network transport (REST/QUIC, gRPC/
// unix, MCP). The private key never leaves xkmsd: it resolves a
// forward-signing proxy through keys.Signer (each Sign call forwards the
// authentication digest to the server) and a host-key callback through
// hosts.Callback (each inbound host key is verified against the server's
// pins before the handshake completes). The SSH connection itself is
// dialed directly from the caller's own process — the network transport
// carries only the signing and verification RPCs, never the SSH byte
// stream, so this works identically over REST, gRPC, and MCP.
//
// Host-key verification fails closed: hosts.Callback (built by every
// network transport on top of KnownHostsClient.Verify) returns a typed
// *NotFoundError for an unrecognized host or a typed *MismatchError for a
// mismatched key, and DialClient aborts the handshake on that error. There
// is no trust-on-first-use path and no InsecureIgnoreHostKey.
//
// The returned Session owns no local key enclave — the signer is a
// stateless proxy — so it carries no closers; Close only tears down the
// TCP/SSH connection.
// resolveHostKeyOwner returns the pin store a session dial reads host
// keys from. Scopes are normalised as the scope parser accepts them; an
// omitted host scope is the key's. An explicit host-key owner wins.
// Otherwise the key owner is reused, as SessionDialRequest documents, in
// any scope pairing. With both owners omitted, user-scope pins resolve to
// the caller. Any other pin scope without an owner is refused, because an
// ownerless read would list every visible owner's pins.
func resolveHostKeyOwner(keyScope, keyOwner, hostScope, hostOwner string) (scope, owner string, err error) {
	ks, err := parseSuppliedScope(keyScope)
	if err != nil {
		return "", "", err
	}
	// Only an empty string is an omitted host-key scope; anything else
	// supplied, whitespace included, must parse.
	hs := ks
	if hostScope != "" {
		if hs, err = parseSuppliedScope(hostScope); err != nil {
			return "", "", err
		}
	}
	if hostOwner != "" {
		return hs, hostOwner, nil
	}
	// The documented fallback: an omitted host-key owner reuses the key
	// owner, whatever the scopes. Only when both are omitted do user-scope
	// pins default to the authenticated caller.
	hostOwner = keyOwner
	if hostOwner == "" && hs != "" && hs != "user" {
		return "", "", &InvalidRequestError{Message: "host_key_owner is required for " + hs + "-scope host-key pins"}
	}
	return hs, hostOwner, nil
}

// parseSuppliedScope parses a scope with the shared parser; the empty
// string stays empty (omitted).
func parseSuppliedScope(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	sc, err := pkgscope.Parse(s)
	if err != nil {
		return "", &InvalidScopeError{Value: s}
	}
	return string(sc), nil
}

func dialNetworkSession(ctx context.Context, keys KeysClient, hosts KnownHostsClient, req SessionDialRequest) (Session, error) {
	hostScope, hostOwner, err := resolveHostKeyOwner(req.KeyScope, req.KeyOwner, req.HostKeyScope, req.HostKeyOwner)
	if err != nil {
		return nil, err
	}

	signer, err := keys.Signer(ctx, GetKeyRequest{Scope: req.KeyScope, Owner: req.KeyOwner, Name: req.KeyName})
	if err != nil {
		return nil, err
	}
	hostCallback := hosts.Callback(ctx, hostScope, hostOwner)

	client, err := pkgsession.DialClient(ctx, pkgsession.ClientParams{
		Host:            req.Host,
		Port:            req.Port,
		User:            req.User,
		Signer:          signer,
		HostKeyCallback: hostCallback,
		Timeout:         time.Duration(req.TimeoutSeconds) * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return pkgsession.NewSession(req.Host, req.User, client), nil
}
