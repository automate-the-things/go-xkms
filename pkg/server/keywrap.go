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

package server

import (
	qrdbcore "github.com/jeremyhahn/go-qrdb/pkg/server"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// keyWrapServerOption creates the KEK go-xkms supplies to the embedded qrdb
// node and returns the option that registers it in the node's key-wrap
// registry under xkms.KeyWrapProviderID, beside qrdb's own "software"
// provider. The node's backup and tenant DEK keyring resolve providers from
// that one registry. The provider stays unbound until bindKeyWrap hands it
// the key service, which xkmsd builds after the node.
func (s *Server) keyWrapServerOption() qrdbserver.ServerOption {
	s.keyWrap = xkms.NewKeyWrapProvider("")
	return qrdbcore.WithKeyWrapProvider(s.keyWrap)
}

// bindKeyWrap binds the node's go-xkms KEK provider to the key service. A
// server with no embedded node has no provider and binds nothing.
func (s *Server) bindKeyWrap(c xkms.KeyWrapCipher) {
	if s.keyWrap == nil {
		return
	}
	s.keyWrap.Bind(c)
}
