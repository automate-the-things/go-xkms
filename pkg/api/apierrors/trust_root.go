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

package apierrors

import "github.com/jeremyhahn/go-xkms/internal/trustrootlist"

// errTrustRootListManaged is the trust-root store's refusal of a change to
// a root a signed list manages (TrustRootSentinelClasses): the store keeps
// it out of its public API, so the table reads it from the internal
// package the store shares it through.
var errTrustRootListManaged = trustrootlist.ErrManaged
