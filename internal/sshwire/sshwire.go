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

// Package sshwire holds wire values shared by the SSH API server and the SSH
// SDK client that are not part of the SDK's public API.
package sshwire

// UnsupportedSignatureAlgorithmCode is the machine-readable code a REST
// error envelope carries (field "code", with "algorithm" and "key_type")
// when the server refuses a signature algorithm. The REST client rebuilds
// *UnsupportedSignatureAlgorithmError from it; the response status stays
// HTTP 400.
const UnsupportedSignatureAlgorithmCode = "unsupported_signature_algorithm"
