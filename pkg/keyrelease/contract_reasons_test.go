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

package keyrelease

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The protocol's error table names the class-policy refusals by the reason
// strings ReleaseKey audits, so a consumer filtering audit events by the
// table matches them. A refused hypervisor host is ReasonNotVerified.
func TestContract_ClassRefusalReasonsMatchAuditStrings(t *testing.T) {
	const contract = "../../docs/attested-key-release/engineering.md"
	raw, err := os.ReadFile(contract)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skipf("the protocol contract %s is not in this tree; the error-table check needs the repository docs", contract)
	}
	require.NoError(t, err)

	var row string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "| `ErrReleaseClassRefused` |") {
			row = line
			break
		}
	}
	require.NotEmpty(t, row, "the error table has an ErrReleaseClassRefused row")

	for _, r := range []Reason{ReasonRootClassMissing, ReasonRootClassBelowMinimum, ReasonVTPMBoundary} {
		require.Contains(t, row, "(`"+string(r)+"`)", "class refusal %s", r)
	}
	require.Contains(t, row, "`"+string(ReasonNotVerified)+"` (`ReasonNotVerified`)",
		"a refused hypervisor host is named by the string ReleaseKey audits")
}
