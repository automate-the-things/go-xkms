// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

// Package sshclientbridge hands two sdk/go/client/ssh helpers to go-xkms's
// own packages (the tenancy client, the xkey CLI) without making them part
// of the SDK's public API. sdk/go/client/ssh fills the variables in its
// init, so they are set in any program that imports that package.
package sshclientbridge

import (
	"context"
	"crypto/tls"
)

// ResolveHostKeyOwner returns the pin store (scope, owner) a session dial
// reads host keys from: an explicit host-key owner wins, otherwise the key
// owner is reused; with both omitted only user-scope pins resolve (to the
// caller). It is the SDK's session-dial rule.
var ResolveHostKeyOwner func(keyScope, keyOwner, hostScope, hostOwner string) (scope, owner string, err error)

// NewClientForServerContext is the SDK's NewClientForServerWith with the
// network connection setup bound by ctx. The result is an
// sdk/go/client/ssh.Client.
var NewClientForServerContext func(ctx context.Context, server string, tlsConfig *tls.Config, token string) (any, error)
