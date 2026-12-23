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
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

// TestSoftHSMRootSurvivesWipe holds the root key in a PKCS#11 token. The
// wipe loses xkmsd's record of the key; with custody: external the new
// xkmsd takes the key in the token back.
func TestSoftHSMRootSurvivesWipe(t *testing.T) {
	// Provision sets SOFTHSM2_CONF for this process; every xkmsd started
	// below inherits it and so sees the same token.
	token := softhsmtest.Provision(t, "ca-continuity")

	// xkmsd keeps the PIN under its barrier, in the data directory. The
	// operator has it elsewhere and submits it to each new deployment before
	// the token is configured, as here.
	const credentials = `backend_pin:
  strategy: sealed
credentials:
  seal_strategy: barrier
`
	submitPIN := func(srv *xkmsdtest.Server) error {
		out, err := xkmsctl(srv, srv.URL, srv.CAFile,
			"credential", "submit", "--name", "pkcs11-user-pin", "--value", token.UserPIN)
		if err != nil {
			return fmt.Errorf("xkmsctl credential submit: %w\n%s", err, out)
		}
		return nil
	}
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
		xkmsdtest.WithSeed(`backends:
  software:
    enabled: true
    path: data/software
`+credentials, submitPIN))
}
