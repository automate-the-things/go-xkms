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

// Package agilitytest re-exports go-xkms's cryptographic agility
// conformance suite for SDK consumers: another repository runs Run against
// its own implementation of a use. The implementation is
// pkg/cryptoagility/agilitytest.
package agilitytest

import pkgat "github.com/jeremyhahn/go-xkms/pkg/cryptoagility/agilitytest"

// Types.
type (
	// Config describes the implementation under test.
	Config = pkgat.Config
	// Policies are the policies in force for one call.
	Policies = pkgat.Policies
	// Choice is how an implementation picks a name when a call states none.
	Choice = pkgat.Choice
)

// Run runs every rule of the suite against the implementation, one subtest
// per rule.
var Run = pkgat.Run
