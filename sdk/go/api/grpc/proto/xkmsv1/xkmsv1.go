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

package xkmsv1

import (
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// RegisterKeystoreServiceServer registers a KeystoreServiceServer under the
// KeystoreService descriptor every xkmsd listener registers: the disabled
// IssueAKCertificate RPC is left out, so it is answered Unimplemented as an
// unknown RPC is. It keeps the generated registration checks.
var RegisterKeystoreServiceServer = xkms.ProtoRegisterKeystoreServiceServer
