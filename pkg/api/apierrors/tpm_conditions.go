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

package apierrors

import (
	"errors"

	gotpm2 "github.com/google/go-tpm/tpm2"

	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// isTPMLockout reports whether the TPM refused err's command because it is in
// dictionary-attack lockout, in which it refuses every authorization the
// lockout protects. A wrong password is another code, and unclassified.
func isTPMLockout(err error) bool {
	return errors.Is(err, gotpm2.TPMRCLockout)
}

// isTPMNVExhausted reports whether the TPM has no NV space left for the index
// err's operation defines.
func isTPMNVExhausted(err error) bool {
	return errors.Is(err, pkgtpm2.ErrTPMNVExhausted) || errors.Is(err, gotpm2.TPMRCNVSpace)
}

// isUnsealPCRMismatch reports whether err is an unseal the TPM refused
// because its PCRs are not the ones the data was sealed against. A named
// policy reports its refused PCR condition by type; the platform policy has
// PCR conditions only, and the TPM answers it with TPM_RC_POLICY_FAIL. Either
// error on another operation is not an unseal, and stays unclassified.
func isUnsealPCRMismatch(err error) bool {
	var op *xkms.ErrSealOperation
	if !errors.As(err, &op) || op.Operation != "unseal" {
		return false
	}
	return As[*pkgtpm2.PolicyPCRMismatchError](op.Err) || errors.Is(op.Err, gotpm2.TPMRCPolicyFail)
}
