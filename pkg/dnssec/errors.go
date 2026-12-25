// Copyright (c) 2025-2026 Jeremy Hahn
// Copyright (c) 2025-2026 Automate The Things, LLC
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

package dnssec

import (
	"errors"
	"fmt"
)

// errIndeterminate marks a lookup that ended without an answer: a timeout, a
// server failure, no server of a zone reachable, or a limit reached. It is
// never an answer that a name or a type does not exist.
var errIndeterminate = errors.New("dnssec: indeterminate")

// indeterminateError is a lookup that ended without an answer, with the
// reason and the cause. errors.Is(err, errIndeterminate) holds for it.
type indeterminateError struct {
	reason string
	err    error
}

func (e *indeterminateError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("dnssec: indeterminate: %s", e.reason)
	}
	return fmt.Sprintf("dnssec: indeterminate: %s: %v", e.reason, e.err)
}

func (e *indeterminateError) Unwrap() error { return e.err }

// Is reports errIndeterminate as matching every indeterminateError.
func (e *indeterminateError) Is(target error) bool { return target == errIndeterminate }

// limitError is a compiled-in limit a lookup reached. A lookup that reaches
// one stops; the limit is named in the error, and the lookup is
// indeterminate, never an answer.
type limitError struct {
	limit string
}

func (e *limitError) Error() string {
	return fmt.Sprintf("dnssec: lookup stopped at the %s limit", e.limit)
}

// stopsLookup reports whether err ends the whole lookup rather than one
// server's attempt: a limit reached, or the lookup's context done.
func stopsLookup(err error) bool {
	var le *limitError
	return errors.As(err, &le) || errors.Is(err, errLookupDone)
}

// errLookupDone marks a query that failed because the lookup's context ended.
var errLookupDone = errors.New("dnssec: lookup ended")

// errBogus marks data that does not validate: a signature or a proof that is
// missing or false where the chain of trust says there must be one.
var errBogus = errors.New("dnssec: bogus")

// bogusf returns an error that errBogus matches.
func bogusf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errBogus}, a...)...)
}
