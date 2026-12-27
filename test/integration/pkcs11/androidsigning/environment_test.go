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

//go:build integration && pkcs11

package androidsigning

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestWithoutModuleSettings pins that a tool inherits none of the module
// settings the devcontainer sets, and everything else unchanged and in order.
func TestWithoutModuleSettings(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"XKMS_PKCS11_TLS_ENABLED=true",
		"XKMS_PKCS11_TLS_CA=/tmp/xkms/ca.crt",
		"XKMS_PKCS11_TLS_CERT=/tmp/xkms/admin-cert.pem",
		"XKMS_PKCS11_TLS_KEY=/tmp/xkms/admin-key.pem",
		"XKMS_PKCS11=kept",
		"XKMS_PKCS11_AUTO_INIT_TOKEN=true",
		"XKMS_PKCS11_SO_PIN=container-so-pin",
		"XKMS_PKCS11_USER_PIN=container-user-pin",
		"XKMS_URL=https://localhost:8443",
		"XKMS_PKCS11_TOKEN_LABEL=test-token",
		"XKMS_PKCS11_STORAGE_TYPE=file",
		"XKMS_PKCS11_STORAGE_PATH=/var/lib/xkms-pkcs11/store",
		"XKMS_PKCS11_TIMEOUT=",
		"JAVA_HOME=/usr/lib/jvm/default",
		"NOTE=XKMS_PKCS11_SO_PIN=kept",
	}
	require.Equal(t, []string{
		"PATH=/usr/bin",
		"XKMS_PKCS11=kept",
		"XKMS_URL=https://localhost:8443",
		"JAVA_HOME=/usr/lib/jvm/default",
		"NOTE=XKMS_PKCS11_SO_PIN=kept",
	}, withoutModuleSettings(env))
}
