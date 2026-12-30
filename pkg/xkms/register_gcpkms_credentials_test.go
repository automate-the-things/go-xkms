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

//go:build gcpkms

package xkms

import "github.com/jeremyhahn/go-xkms/pkg/cloudidentity"

func init() {
	credentialSourceCases = append(credentialSourceCases, credentialSourceCase{
		backend:  BackendGCPKMS,
		settings: map[string]interface{}{"project_id": "project", "location_id": "global", "key_ring_id": "ring"},
		build: func(settings map[string]interface{}) (cloudidentity.Source, error) {
			cfg, err := gcpKMSFactoryConfig(settings)
			if err != nil {
				return nil, err
			}
			return cfg.Credentials, nil
		},
	})
}
