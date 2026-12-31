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

package cloudidentity

import "net/http"

// NewStoreSourceVia is NewStoreSource with its requests sent through transport.
func NewStoreSourceVia(reader CredentialReader, provider Provider, account, name string, transport http.RoundTripper) (Source, error) {
	return newStoreSource(reader, provider, account, name, transport)
}

// NewInstanceSourceVia is NewInstanceSource with its requests sent through
// transport.
func NewInstanceSourceVia(provider Provider, account string, transport http.RoundTripper) (Source, error) {
	return newInstanceSource(provider, account, transport)
}

// MetadataTransport is the transport NewInstanceSource sends its requests
// through.
var MetadataTransport = metadataTransport
