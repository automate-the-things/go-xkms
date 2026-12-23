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
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
)

// TestSoftHSMRootSurvivesWipe holds the root key in a PKCS#11 token. The
// wipe loses xkmsd's record of the key; with custody: external the new
// xkmsd takes the key in the token back.
func TestSoftHSMRootSurvivesWipe(t *testing.T) {
	// Provision sets SOFTHSM2_CONF for this process; every xkmsd started
	// below inherits it and so sees the same token.
	token := softhsmtest.Provision(t, "ca-continuity")

	// The operator has the PIN outside the data directory and submits it to
	// each new deployment before the token is configured.
	credentials, seed := sealedCredential("pkcs11-user-pin", token.UserPIN)
	proveContinuity(t, rootCA(`        - algorithm: "ECDSA"
          key-type: "CA"
          store: "pkcs11"
          custody: "external"
          ecc:
            curve: "P-256"
`), fmt.Sprintf(`  pkcs11:
    enabled: true
    library: %q
    token: %q
    pin: credential://pkcs11-user-pin
%s`, token.Library, token.Label, credentials),
		seed)
}
