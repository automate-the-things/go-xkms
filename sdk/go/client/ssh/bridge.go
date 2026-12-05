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

package ssh

import (
	"context"
	"crypto/tls"

	"github.com/jeremyhahn/go-xkms/internal/sshclientbridge"
)

// The tenancy client and the xkey CLI share the session-dial pin-owner rule
// and the context-bound server dial with this package. They reach them
// through go-xkms's internal bridge, so neither is part of the SDK's API.
func init() {
	sshclientbridge.ResolveHostKeyOwner = resolveHostKeyOwner
	sshclientbridge.NewClientForServerContext = func(ctx context.Context, server string, tlsConfig *tls.Config, token string) (any, error) {
		c, err := newClientForServerContext(ctx, server, ServerOptions{TLSConfig: tlsConfig, Token: token})
		if err != nil {
			return nil, err
		}
		return c, nil
	}
}
