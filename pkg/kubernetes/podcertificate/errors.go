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

//go:build kubernetes

package podcertificate

import "errors"

var (
	// ErrNotOurs is returned by Map for a request of another signer: a name
	// reserved by Kubernetes, another tenant's name, or any other name. The
	// caller leaves the request untouched; it does not deny it.
	ErrNotOurs = errors.New("podcertificate: the request names another signer")

	// ErrFieldMissing is returned by Map when a field the API requires is
	// empty.
	ErrFieldMissing = errors.New("podcertificate: a required field of the request is empty")

	// ErrStubRequestInvalid is returned by Map when the stub PKCS#10 request
	// does not parse or is not signed by the key it carries.
	ErrStubRequestInvalid = errors.New("podcertificate: the stub PKCS#10 request is invalid")
)
