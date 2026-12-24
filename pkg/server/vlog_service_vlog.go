//go:build qrdb_vlog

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

// vlogServiceCompiledIn reports that go-qrdb's verifiable-log service is in
// this binary (the qrdb_vlog build tag): the node CA writes every
// certificate's cert-issued entry to it (#2661).
const vlogServiceCompiledIn = true
