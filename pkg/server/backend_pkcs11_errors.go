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

import "errors"

// ErrPKCS11NotCompiledIn is the one refusal of a configuration that enables
// a PKCS#11 backend (backends.pkcs11, or rng.mode pkcs11) in a binary built
// without it, naming the tag that compiles it in. Every refusal site wraps it
// with %w, so callers match it with errors.Is. It is declared in every build,
// with or without -tags pkcs11, so a caller keeps one error-handling path
// across both profiles; only a build without pkcs11 returns it.
var ErrPKCS11NotCompiledIn = errors.New("PKCS#11 backend enabled in config but not compiled in (use -tags pkcs11)")
