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

// Package admission lets the host of an ACME server decide which orders its
// own rules admit (docs/plans/3643.md). The host registers a named, versioned
// Hook in a Registry, and the server asks the registry about an order.
//
// Nothing calls the registry yet. The ACME handlers do not ask it at
// new-order, at a validated attestation challenge or at finalize, no setting
// names a required hook, and sdk/go does not export the registration.
//
// # One call that names its point
//
// A Hook has one method, Admit, and the Request names the Point it is asked
// at. A host that decides at one point answers NoDecision at the others, its
// rules for an order stay in one place, and a further point does not break
// the hooks that exist.
//
// # The four answers
//
//   - Allow admits the order at this point.
//   - Deny refuses it, with the problem document the client gets.
//   - Pending leaves it waiting.
//   - NoDecision leaves it to the next hook.
//
// Hooks are asked one at a time in the order they were registered, and the
// first that answers Allow, Deny or Pending decides: the hooks after it are
// not asked. When every hook answers NoDecision, or none is registered, the
// Outcome is NoDecision and the caller follows the server's own rules.
//
// # Refusals
//
// Registry.Decide returns an error for every order that must not go on, so a
// caller that only checks the error never admits a refused order. That is a
// deny (*DeniedError), and also a hook that returns an error, panics, or
// returns an answer that is none of the four, such as the zero Decision
// (*HookFailedError). No hook after a failed one is asked. A context that has
// ended stops the walk before the next hook, and refuses an Allow or a Pending
// given after it ended, with the context's error.
//
// Each hook gets its own copy of the Request. An account's external account
// binding is copied only when it is decoded or raw JSON, the JWS a client sends
// or a stored entities.ExternalAccountBinding. With any other, or with JSON
// that holds another type or contains itself, the order is refused with
// ErrInvalidRequest and no hook is asked. That is so without a registered hook
// too.
//
// Registry.Require refuses an order whose required hook is not registered
// (*MissingHookError).
//
// # Audit
//
// Each decision is recorded once, as audit.EventAdmissionDecided: a hook's
// answer or failure with the hook's name and version, or a NoDecision of all
// the hooks asked. Of a failure the trail gets a category (hook-error,
// hook-panic or invalid-answer); the hook's own error is only the cause of the
// *HookFailedError. Nothing is recorded when no hook is registered, or when the
// context ended before a hook decided, because nothing was decided.
//
// An admission counts only when its record is written, so Decide writes the
// record with audit.LogAcknowledged before it returns. The ACME order events
// are progress events, classified informational: they may be queued, and an
// order goes on when one cannot be written. An admission decision is
// classified security, the default for a decision. When it cannot be written,
// Decide returns an *audit.ErrAuditWriteFailed and the order is refused,
// whatever the answer was. That includes a trail that is nil or disabled
// (audit.ErrNoTrail) and one that cannot say whether it wrote an event
// (audit.ErrNotAcknowledged).
package admission
