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

package results

import (
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// outcomeValues is the one table from a check's outcome word to the
// trustworthiness value it gives a claim. A word outside it has no value.
var outcomeValues = map[appraisal.AppraisalOutcome]Value{
	appraisal.AppraisalPass:    ValueAffirming,
	appraisal.AppraisalAbsent:  ValueWarning,
	appraisal.AppraisalForged:  ValueContraindicated,
	appraisal.AppraisalSkipped: ValueNoClaim,
}

// checkOutcomes refuses checks when one has an outcome word outside the
// table, whatever its layer: a verdict that cannot be read is never signed
// or left out.
func checkOutcomes(checks []appraisal.AppraisalCheck) error {
	for _, c := range checks {
		if _, ok := outcomeValues[c.Outcome]; !ok {
			return fmt.Errorf("%w: check %q has unknown outcome %q", ErrInvalidResult, c.Name, c.Outcome)
		}
	}
	return nil
}
