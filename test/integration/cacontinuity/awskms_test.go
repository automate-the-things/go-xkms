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

//go:build integration && pkcs11 && ca_continuity

package cacontinuity

import (
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAWSKMSRootSurvivesWipe holds the root key in AWS KMS, here the
// emulator of docker-compose.yml. The wipe loses xkmsd's record of the key;
// with custody: external the new xkmsd takes the key behind the alias of the
// root's common name back.
func TestAWSKMSRootSurvivesWipe(t *testing.T) {
	setting := func(name string) string {
		value := os.Getenv(name)
		require.NotEmpty(t, value, "%s must describe the AWS KMS emulator of docker-compose.yml", name)
		return value
	}
	endpoint, region := setting("AWS_ENDPOINT_URL"), setting("AWS_REGION")
	accessKey, secretKey := setting("AWS_ACCESS_KEY_ID"), setting("AWS_SECRET_ACCESS_KEY")

	credentials, seed := sealedCredential("awskms-secret-key", secretKey)
	proveContinuity(t, rootCA(`        - algorithm: "ECDSA"
          key-type: "CA"
          store: "awskms"
          custody: "external"
          ecc:
            curve: "P-256"
`), fmt.Sprintf(`  awskms:
    enabled: true
    region: %q
    access_key: %q
    secret_key: credential://awskms-secret-key
    endpoint: %q
%s`, region, accessKey, endpoint, credentials),
		seed)
}
