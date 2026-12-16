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

import "github.com/jeremyhahn/go-xkms/pkg/xkms"

// wireDEKStatus hands the qrdb node's tenant DEK keyring to svc so
// SafetyReport counts the caller's live DEK versions. The node's embedded
// transport serves the DEK capability. A server with no qrdb node (remote
// datastore) reports no DEKs.
func (s *Server) wireDEKStatus(svc *xkms.XKMSService) {
	if s.qrdbNode == nil || s.qrdbClient == nil {
		return
	}
	svc.SetDEKStatusSource(s.qrdbClient.DEK())
}
