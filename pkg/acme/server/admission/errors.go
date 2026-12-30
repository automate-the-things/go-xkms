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

package admission

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

var (
	// ErrNilHook is returned when a nil hook is registered.
	ErrNilHook = errors.New("admission: nil hook")

	// ErrEmptyHookName is returned when a hook without a name is registered.
	ErrEmptyHookName = errors.New("admission: hook has no name")

	// ErrEmptyHookVersion is returned when a hook without a version is
	// registered.
	ErrEmptyHookVersion = errors.New("admission: hook has no version")

	// ErrInvalidRequest is returned when Decide is asked without an order, an
	// account or one of the three points, or about an account whose external
	// account binding cannot be copied for a hook. No hook is asked.
	ErrInvalidRequest = errors.New("admission: invalid request")

	// ErrInvalidAnswer is the cause of a *HookFailedError when the hook
	// returned an answer that is none of the four.
	ErrInvalidAnswer = errors.New("admission: hook returned none of the four answers")

	// ErrHookPanicked is the cause of a *HookFailedError when the hook
	// panicked.
	ErrHookPanicked = errors.New("admission: hook panicked")
)

// The reasons the audit trail gives for a hook that failed. The hook's own
// error is not one: its text is a backend's, and can hold what the trail must
// not.
const (
	reasonHookError     = "hook-error"
	reasonHookPanic     = "hook-panic"
	reasonInvalidAnswer = "invalid-answer"
)

// defaultDenyDetail is what the client is told when a deny gives no detail.
const defaultDenyDetail = "The order is not admitted"

// DuplicateHookError is returned when a hook is registered under a name that
// is taken. The hook registered first stays.
type DuplicateHookError struct {
	// Name is the name both hooks have.
	Name string

	// Registered is the version of the hook that holds the name.
	Registered string

	// Refused is the version of the hook that was refused.
	Refused string
}

// Error implements the error interface.
func (e *DuplicateHookError) Error() string {
	return fmt.Sprintf("admission: hook %q version %q refused: version %q is registered", e.Name, e.Refused, e.Registered)
}

// MissingHookError is returned for an order that requires a hook that is not
// registered.
type MissingHookError struct {
	// Name is the hook the order requires.
	Name string
}

// Error implements the error interface.
func (e *MissingHookError) Error() string {
	return fmt.Sprintf("admission: required hook %q is not registered", e.Name)
}

// Problem returns the problem document sent to the client: the server is at
// fault, not the request, and the hook's name is for the server log.
func (e *MissingHookError) Problem() *entities.Error {
	return common.ServerInternal("The server cannot decide on this order")
}

// DeniedError is a hook's refusal of an order.
type DeniedError struct {
	// Hook and Version are the hook that denied the order.
	Hook    string
	Version string

	// Point is where it denied it.
	Point Point

	// OrderID is the order.
	OrderID uint64

	problem *entities.Error
}

// Error implements the error interface.
func (e *DeniedError) Error() string {
	return fmt.Sprintf("admission: order %d denied at %s by hook %q version %q: %s",
		e.OrderID, e.Point, e.Hook, e.Version, e.Problem().Detail)
}

// Problem returns the problem document sent to the client: the hook's, with
// what it left out filled in.
func (e *DeniedError) Problem() *entities.Error {
	return denyProblem(e.problem)
}

// HookFailedError reports a hook that returned an error, panicked or gave none
// of the four answers. The order is refused.
type HookFailedError struct {
	// Hook and Version are the hook that failed.
	Hook    string
	Version string

	// Point is where it failed.
	Point Point

	// OrderID is the order.
	OrderID uint64

	// Err is the hook's error, or wraps ErrHookPanicked or ErrInvalidAnswer.
	Err error

	// reason is the category of Err the audit trail records.
	reason string
}

// Error implements the error interface. The cause is formatted with %v, which
// survives an Err whose own Error method panics, as a typed nil's can.
func (e *HookFailedError) Error() string {
	return fmt.Sprintf("admission: order %d refused at %s: hook %q version %q failed: %v",
		e.OrderID, e.Point, e.Hook, e.Version, e.Err)
}

// Unwrap returns the cause.
func (e *HookFailedError) Unwrap() error { return e.Err }

// Problem returns the problem document sent to the client. The cause is for
// the server log.
func (e *HookFailedError) Problem() *entities.Error {
	return common.ServerInternal("The server cannot decide on this order")
}

// denyProblem returns a copy of problem that can be sent: with a type, a
// detail and an HTTP error status.
func denyProblem(problem *entities.Error) *entities.Error {
	general := entities.NewError(common.ErrTypeUnauthorized, defaultDenyDetail, http.StatusForbidden, nil)
	if problem == nil {
		return general
	}
	c := cloneProblem(problem)
	if c.Type == "" {
		c.Type = general.Type
	}
	if c.Detail == "" {
		c.Detail = general.Detail
	}
	if c.Status < 400 || c.Status > 599 {
		c.Status = general.Status
	}
	return c
}
