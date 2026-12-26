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
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestTPMRootSurvivesWipe keeps the root key at a persistent handle of a
// software TPM. The wipe deletes the key's blobs in the data directory; the
// TPM keeps its state, and the new xkmsd finds the key at the handle.
func TestTPMRootSurvivesWipe(t *testing.T) {
	host := os.Getenv("TPM2_SIMULATOR_HOST")
	require.NotEmpty(t, host, "TPM2_SIMULATOR_HOST names the swtpm that holds the root key")
	port, err := strconv.Atoi(os.Getenv("TPM2_SIMULATOR_PORT"))
	require.NoError(t, err, "TPM2_SIMULATOR_PORT is the swtpm command port")

	proveContinuity(t, rootCA(`        - algorithm: "ECDSA"
          key-type: "CA"
          store: "tpm2"
          tpm-persistent-handle: 0x81000120
          ecc:
            curve: "P-256"
`), fmt.Sprintf(`  tpm2:
    enabled: true
    use_simulator: true
    simulator_host: %q
    simulator_port: %d
`, host, port))
}
