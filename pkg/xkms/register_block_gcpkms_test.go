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

package xkms_test

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func init() {
	blockCases = append(blockCases, blockCase{
		backend:  xkms.BackendGCPKMS,
		newBlock: func() interface{} { return &config.GCPKMSConfig{} },
		doc: `
enabled: true
project_id: project
location: europe-west3
key_ring: ring
credentials_file: /etc/xkms/gcp.json
credential_source: preseal
mldsa_probe_keys: [mldsa-44, mldsa-65]
`,
		host: map[string]interface{}{"key_storage": testKeyStorage, "cert_storage": testCertStorage},
		want: func(_ *testing.T, block interface{}) interface{} {
			b := block.(*config.GCPKMSConfig)
			return &gcpkms.Config{
				ProjectID:       b.ProjectID,
				LocationID:      b.Location,
				KeyRingID:       b.KeyRing,
				CredentialsFile: b.Credentials,
				MLDSAProbeKeys:  b.MLDSAProbeKeys,
				KeyStorage:      testKeyStorage,
				CertStorage:     testCertStorage,
			}
		},
		more: map[string]interface{}{"endpoint": "kms.example.com:443", "insecure": true},
		addMore: func(_ *testing.T, want interface{}, _ map[string]interface{}) {
			want.(*gcpkms.Config).Endpoint = "kms.example.com:443"
			want.(*gcpkms.Config).Insecure = true
		},
	})
}
