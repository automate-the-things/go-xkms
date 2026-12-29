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

package logins

// VirtualAuthenticatorArgv is the argument vector the fido2 login leg passes
// to the xkey binary to start the headless CTAP2 virtual authenticator that
// stands in for an attached security key. The binary path is not part of it.
//
// It is defined here, not aliased from test/integration/logins, because a
// production package must import no test-only helper (check-test-helpers);
// logins_test.go keeps the two vectors equal.
var VirtualAuthenticatorArgv = []string{"fido2", "--require-touch=false", "--pin=false"}
