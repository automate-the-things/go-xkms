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
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// KeyPolicyStore persists key policies, rotation policies, key safety
// limits, key status and key metadata.
type KeyPolicyStore = keypolicy.Store

// KeyPolicyDatabase is the go-qrdb database key-policy records live in.
const KeyPolicyDatabase = keypolicy.DatabaseName

var (
	// NewKeyPolicyStore returns a KeyPolicyStore over a DAO factory that
	// serves the KeyPolicyDatabase database.
	NewKeyPolicyStore = keypolicy.NewStore

	// BuildKeyPolicyStore builds the KeyPolicyStore over a DAO factory
	// serving the KeyPolicyDatabase database, as xkmsd does.
	BuildKeyPolicyStore = compose.BuildKeyPolicyStore
)
