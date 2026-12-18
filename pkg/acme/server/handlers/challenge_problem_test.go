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

package handlers

import (
	"fmt"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestChallengeProblem_NamesTheUnsupportedFormat: a device-attest-01
// response for a format no registered verifier takes names that format.
func TestChallengeProblem_NamesTheUnsupportedFormat(t *testing.T) {
	err := fmt.Errorf("device-attest-01: %w", &format.UnknownFormatError{Name: "apple"})
	problem := challengeProblem(err)
	require.NotNil(t, problem)
	assert.Equal(t, common.BadAttestationStatement("").Type, problem.Type)
	assert.Contains(t, problem.Detail, `"apple"`)

	long := fmt.Errorf("device-attest-01: %w", &format.UnknownFormatError{Name: format.Name(strings.Repeat("x", 4096))})
	assert.Less(t, len(challengeProblem(long).Detail), 256, "the named format is bounded in the response")
}
