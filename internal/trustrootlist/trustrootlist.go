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

// Package trustrootlist holds the trust-root store's refusal of a change
// to a root a signed list manages, which the transports classify, without
// making it part of the public trust-root store API.
package trustrootlist

import "errors"

// ErrManaged refuses a change to a trust root a signed trust-root list
// manages: the list must be updated instead.
var ErrManaged = errors.New("truststore: trust root is managed by a signed trust-root list")
