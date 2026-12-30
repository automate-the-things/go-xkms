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

package apierrors

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/internal/trustrootlist"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// A removal or quarantine of a root a signed list manages waits on a newer
// list: every transport reports it as a failed precondition, never as an
// internal error.
func TestTrustRootClassOf_ListManagedIsFailedPrecondition(t *testing.T) {
	refusal := fmt.Errorf("trust root remove: %w", &truststore.DetailError{Err: trustrootlist.ErrManaged, Detail: ": carried by the tpm-manufacturer list 1"})
	class, ok := ClassOf(TrustRootSentinelClasses, refusal)
	assert.True(t, ok, "a list-managed refusal is unclassified")
	assert.Equal(t, ClassFailedPrecondition, class)
}
