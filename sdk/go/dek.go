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

package xkms

import (
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// DEKClient is go-qrdb's per-tenant data-encryption keyring client; the DEK
// lifecycle lives in go-qrdb and is re-exported here unchanged.
type DEKClient = qrdbtransport.DEKClient

// DEKRequest names the tenant a keyring call acts on (empty = caller's own).
type DEKRequest = qrdbtransport.TenantDEKRequest

// DEKRetireRequest names the key version to destroy.
type DEKRetireRequest = qrdbtransport.TenantDEKRetireRequest

// DEKEncryptRequest carries plaintext to seal under the current version.
type DEKEncryptRequest = qrdbtransport.TenantDEKEncryptRequest

// DEKEncryptResponse carries the sealed ciphertext.
type DEKEncryptResponse = qrdbtransport.TenantDEKEncryptResponse

// DEKDecryptRequest carries a ciphertext to open.
type DEKDecryptRequest = qrdbtransport.TenantDEKDecryptRequest

// DEKDecryptResponse carries the opened plaintext.
type DEKDecryptResponse = qrdbtransport.TenantDEKDecryptResponse

// DEKRewrapRequest carries a ciphertext to re-seal under the current version.
type DEKRewrapRequest = qrdbtransport.TenantDEKRewrapRequest

// DEKRewrapResponse carries the re-sealed ciphertext.
type DEKRewrapResponse = qrdbtransport.TenantDEKRewrapResponse

// DEKStatusResponse describes a tenant's keyring versions; it never carries keys.
type DEKStatusResponse = qrdbtransport.TenantDEKStatusResponse

// DEKVersion describes one keyring version.
type DEKVersion = qrdbtransport.TenantDEKVersion
