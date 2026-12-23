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

package mcp

import "testing"

// keyManagementVerbs is every keymgmt.go verb with the MCP method it calls.
func keyManagementVerbs() map[string]verbCase {
	return map[string]verbCase{
		"GetPublicKey":            verb("GetPublicKey", (*Transport).GetPublicKey),
		"RevokeKey":               verb("RevokeKey", (*Transport).RevokeKey),
		"UpdateKeyStatus":         verb("UpdateKeyStatus", (*Transport).UpdateKeyStatus),
		"GetKeyMetadata":          verb("GetKeyMetadata", (*Transport).GetKeyMetadata),
		"UpdateKeyMetadata":       verb("UpdateKeyMetadata", (*Transport).UpdateKeyMetadata),
		"SetKeyPolicy":            verb("SetKeyPolicy", (*Transport).SetKeyPolicy),
		"GetKeyPolicy":            verb("GetKeyPolicy", (*Transport).GetKeyPolicy),
		"DeleteKeyPolicy":         verb("DeleteKeyPolicy", (*Transport).DeleteKeyPolicy),
		"SetKeyRotationPolicy":    verb("SetKeyRotationPolicy", (*Transport).SetKeyRotationPolicy),
		"GetKeyRotationPolicy":    verb("GetKeyRotationPolicy", (*Transport).GetKeyRotationPolicy),
		"DeleteKeyRotationPolicy": verb("DeleteKeyRotationPolicy", (*Transport).DeleteKeyRotationPolicy),
		"GetSupportedAlgorithms":  verb("GetSupportedAlgorithms", (*Transport).GetSupportedAlgorithms),
		"BackendStatus":           verb("BackendStatus", (*Transport).BackendStatus),
		"BackendTest":             verb("BackendTest", (*Transport).BackendTest),
		"SetKeySafety":            verb("SetKeySafety", (*Transport).SetKeySafety),
		"ClearKeySafety":          verb("ClearKeySafety", (*Transport).ClearKeySafety),
		"SafetyCheck":             verb("SafetyCheck", (*Transport).SafetyCheck),
		"SafetyReport":            verb("SafetyReport", (*Transport).SafetyReport),
	}
}

func TestKeyManagementVerbs_CallTheTool(t *testing.T) {
	assertVerbsCallTheTool(t, keyManagementVerbs())
}

func TestKeyManagementVerbs_ServerRefusal(t *testing.T) {
	assertVerbsServerRefusal(t, keyManagementVerbs())
}

func TestKeyManagementVerbs_MalformedAnswer(t *testing.T) {
	assertVerbsRejectMalformedAnswer(t, keyManagementVerbs())
}

func TestKeyManagementVerbs_NotConnected(t *testing.T) {
	assertVerbsNotConnected(t, keyManagementVerbs())
}
