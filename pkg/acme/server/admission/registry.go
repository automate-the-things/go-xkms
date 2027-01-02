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
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
)

// registeredHook is a hook with the name and version it was registered under.
type registeredHook struct {
	name    string
	version string
	hook    Hook
}

// Registry holds a host's admission hooks. It is safe for concurrent use; a
// nil *Registry holds none.
type Registry struct {
	mu    sync.RWMutex
	hooks []registeredHook
}

// NewRegistry returns a Registry that holds no hook.
func NewRegistry() *Registry {
	return &Registry{}
}

// Register adds hook. Hooks are asked in registration order. It returns
// ErrNilHook, ErrEmptyHookName, ErrEmptyHookVersion or a *DuplicateHookError
// for a hook it refuses.
func (r *Registry) Register(hook Hook) error {
	if isNil(hook) {
		return ErrNilHook
	}
	added := registeredHook{name: hook.Name(), version: hook.Version(), hook: hook}
	if strings.TrimSpace(added.name) == "" {
		return ErrEmptyHookName
	}
	if strings.TrimSpace(added.version) == "" {
		return ErrEmptyHookVersion
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	for _, h := range r.hooks {
		if h.name == added.name {
			return &DuplicateHookError{Name: h.name, Registered: h.version, Refused: added.version}
		}
	}
	r.hooks = append(r.hooks, added)
	return nil
}

// Require returns nil when the hook name is registered and a
// *MissingHookError when it is not. An order that names a hook it requires is
// refused with that error; one that names none is not asked about here, and an
// empty name is never registered.
func (r *Registry) Require(name string) error {
	for _, h := range r.snapshot() {
		if h.name == name {
			return nil
		}
	}
	return &MissingHookError{Name: name}
}

// Outcome is what the hooks decided about an order.
type Outcome struct {
	// Answer is the deciding hook's answer, or NoDecision when no hook
	// decided. It is the zero Answer when Decide returns an error other than
	// a *DeniedError, so an Allow that could not be recorded is not one.
	Answer Answer

	// Hook and Version are the hook that decided, or failed. They are empty
	// when no hook decided.
	Hook    string
	Version string
}

// Decide asks the hooks about req in registration order and stops at the first
// that answers Allow, Deny or Pending. A nil error comes with Allow, Pending or
// NoDecision; with an error the order must not go on. The error is a
// *DeniedError for a deny, a *HookFailedError for a hook that failed,
// ErrInvalidRequest, the context's error, or an *audit.ErrAuditWriteFailed
// when the decision could not be recorded.
//
// The decision is written to trail before Decide returns. Once a hook is
// registered, trail must be enabled and an audit.AcknowledgedLogger.
func (r *Registry) Decide(ctx context.Context, trail audit.AuditLogger, req Request) (Outcome, error) {
	if !req.Point.valid() || req.Order == nil || req.Account == nil {
		return Outcome{}, fmt.Errorf("%w: it needs a point, an order and an account", ErrInvalidRequest)
	}

	hooks := r.snapshot()
	for _, h := range hooks {
		if err := ctx.Err(); err != nil {
			return Outcome{}, stopped(req, err)
		}
		// Every copy is of the same req, so one that cannot be copied is
		// refused before the first hook is asked.
		own, err := req.clone()
		if err != nil {
			return Outcome{}, notCopied(req, err)
		}
		decision, reason, err := h.ask(ctx, own)
		if err == nil && decision.Answer != Deny {
			// An answer given after the context ended lets no order go on. A
			// refusal stands and is recorded.
			if ctxErr := ctx.Err(); ctxErr != nil {
				return Outcome{}, stopped(req, ctxErr)
			}
		}
		if err == nil && decision.Answer == NoDecision {
			continue
		}

		outcome := Outcome{Answer: decision.Answer, Hook: h.name, Version: h.version}
		if err != nil {
			outcome.Answer = 0
			err = &HookFailedError{Hook: h.name, Version: h.version, Point: req.Point, OrderID: req.Order.ID, Err: err, reason: reason}
		} else if decision.Answer == Deny {
			err = &DeniedError{Hook: h.name, Version: h.version, Point: req.Point, OrderID: req.Order.ID, problem: cloneProblem(decision.Problem)}
		}
		return settle(ctx, trail, req, outcome, err)
	}

	if err := ctx.Err(); err != nil {
		return Outcome{}, stopped(req, err)
	}
	outcome := Outcome{Answer: NoDecision}
	if len(hooks) == 0 {
		// A request is valid or not whether or not a hook is registered.
		if _, err := req.clone(); err != nil {
			return Outcome{}, notCopied(req, err)
		}
		return outcome, nil
	}
	return settle(ctx, trail, req, outcome, nil)
}

// snapshot returns the hooks registered now. A hook registered later does not
// change it.
func (r *Registry) snapshot() []registeredHook {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.hooks[:len(r.hooks):len(r.hooks)]
}

// ask asks the hook about req, a copy of the hook's own. The error is the hook's, or
// wraps ErrHookPanicked or ErrInvalidAnswer; reason is its category for the
// audit trail.
func (h registeredHook) ask(ctx context.Context, req Request) (decision Decision, reason string, err error) {
	orderID := req.Order.ID // the hook may change its copy of the order
	defer func() {
		if p := recover(); p != nil {
			slog.ErrorContext(ctx, "admission hook panicked",
				slog.String("hook", h.name),
				slog.String("version", h.version),
				slog.String("point", string(req.Point)),
				slog.Uint64("order", orderID),
				slog.Any("panic", p),
				slog.String("stack", string(debug.Stack())))
			decision, reason, err = Decision{}, reasonHookPanic, fmt.Errorf("%w: %v", ErrHookPanicked, p)
		}
	}()

	decision, err = h.hook.Admit(ctx, req)
	if err != nil {
		return Decision{}, reasonHookError, err
	}
	switch decision.Answer {
	case Allow, Deny, Pending, NoDecision:
		return decision, "", nil
	default:
		return Decision{}, reasonInvalidAnswer, fmt.Errorf("%w: %s", ErrInvalidAnswer, decision.Answer)
	}
}

// stopped is the error of a walk the context ended.
func stopped(req Request, cause error) error {
	return fmt.Errorf("admission: order %d not decided at %s: %w", req.Order.ID, req.Point, cause)
}

// notCopied is the error of a request that cannot be copied.
func notCopied(req Request, cause error) error {
	return fmt.Errorf("admission: order %d refused at %s: %w", req.Order.ID, req.Point, cause)
}

// settle records the decision and returns what Decide returns for it: outcome
// and refusal, with the error of a record that could not be written.
func settle(ctx context.Context, trail audit.AuditLogger, req Request, outcome Outcome, refusal error) (Outcome, error) {
	auditErr := record(ctx, trail, req, outcome, refusal)
	if auditErr == nil {
		return outcome, refusal
	}
	if refusal == nil {
		outcome.Answer = 0
		return outcome, auditErr
	}
	return outcome, errors.Join(refusal, auditErr)
}

// record writes the decision to trail and returns nil only when it is
// written. The context's end does not stop the write: the decision is made.
func record(ctx context.Context, trail audit.AuditLogger, req Request, outcome Outcome, refusal error) error {
	details := map[string]interface{}{
		"point":  string(req.Point),
		"tenant": req.Account.TenantID,
	}
	if outcome.Hook != "" {
		details["hook"] = outcome.Hook
		details["hook_version"] = outcome.Version
	}

	result := audit.ResultSuccess
	switch outcome.Answer {
	case Pending:
		result = audit.ResultPending
	case Allow, NoDecision:
	default:
		result = audit.ResultFailure
	}

	var denied *DeniedError
	var failed *HookFailedError
	switch {
	case errors.As(refusal, &failed):
		details["answer"] = "failed"
		details["reason"] = failed.reason
	case errors.As(refusal, &denied):
		problem := denied.Problem()
		details["answer"] = outcome.Answer.String()
		details["problem_type"] = problem.Type
		details["reason"] = problem.Detail
	default:
		details["answer"] = outcome.Answer.String()
	}

	writeErr := audit.LogAcknowledged(context.WithoutCancel(ctx), trail, &audit.AuditEvent{
		EventType: audit.EventAdmissionDecided,
		Actor:     "account:" + strconv.FormatUint(req.Account.ID, 10),
		Resource:  "order:" + strconv.FormatUint(req.Order.ID, 10),
		Action:    "admit",
		Result:    result,
		Details:   details,
	})
	return audit.HandleWriteFailure(slog.Default(), audit.EventAdmissionDecided, writeErr)
}

// isNil reports whether hook is nil or holds a nil pointer.
func isNil(hook Hook) bool {
	if hook == nil {
		return true
	}
	v := reflect.ValueOf(hook)
	return v.Kind() == reflect.Pointer && v.IsNil()
}
