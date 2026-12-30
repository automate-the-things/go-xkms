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

// Package defaultcaller connects internal/platformcaller to the default
// caller of the embedded transport without a name in that transport's
// exported API. It is a package of its own because internal/platformcaller
// imports the embedded transport, which has to reach the hook too.
package defaultcaller

import (
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// Bind makes caller the identity a call through client runs as when the
// call's context carries none. Package embedded sets it when it is
// initialised, and nothing else may; client must be its transport.
var Bind func(client transport.Client, caller *auth.Identity) error
