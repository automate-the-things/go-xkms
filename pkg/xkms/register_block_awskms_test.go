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

//go:build awskms

package xkms_test

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func init() {
	leases := &struct{ leaselock.Leases }{}
	blockCases = append(blockCases, blockCase{
		backend:  xkms.BackendAWSKMS,
		newBlock: func() interface{} { return &config.AWSKMSConfig{} },
		doc: `
enabled: true
region: eu-central-1
access_key: access
secret_key: env://SECRET_KEY
endpoint: https://kms.example.com
key_id: alias/seal
credential_source: instance
mldsa_probe_keys: [alias/mldsa-44, alias/mldsa-65]
`,
		host: map[string]interface{}{
			"key_storage": testKeyStorage, "cert_storage": testCertStorage, "leases": leases,
		},
		secrets: []string{"secret_key", "session_token"},
		want: func(t *testing.T, block interface{}) interface{} {
			b := block.(*config.AWSKMSConfig)
			return &awskms.Config{
				Region:          b.Region,
				AccessKeyID:     b.AccessKey,
				SecretAccessKey: plaintext(t, b.SecretKey),
				Endpoint:        b.Endpoint,
				KeyID:           b.KeyID,
				MLDSAProbeKeys:  b.MLDSAProbeKeys,
				KeyStorage:      testKeyStorage,
				CertStorage:     testCertStorage,
				Leases:          leases,
			}
		},
		more: map[string]interface{}{"session_token": nil},
		addMore: func(t *testing.T, want interface{}, config map[string]interface{}) {
			want.(*awskms.Config).SessionToken = plaintext(t, config["session_token"].(*types.SecretValue))
		},
	})
}
