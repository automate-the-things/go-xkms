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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// testHook is a Hook whose answers the test gives.
type testHook struct {
	name    string
	version string
	admit   func(ctx context.Context, req Request) (Decision, error)
}

func (h *testHook) Name() string    { return h.name }
func (h *testHook) Version() string { return h.version }
func (h *testHook) Admit(ctx context.Context, req Request) (Decision, error) {
	return h.admit(ctx, req)
}

// answering returns a hook that gives decision for every order and counts its
// calls in asked.
func answering(name string, decision Decision, asked *int) *testHook {
	return &testHook{name: name, version: "v1", admit: func(context.Context, Request) (Decision, error) {
		if asked != nil {
			*asked++
		}
		return decision, nil
	}}
}

// trailEvent is one record of a memoryTrail.
type trailEvent struct {
	eventType               audit.EventType
	actor, resource, action string
	result                  audit.Result
	details                 map[string]interface{}
	ctxErr                  error
}

// memoryTrail is an audit logger that keeps its events, or fails with err.
type memoryTrail struct {
	audit.NoOpLogger
	mu     sync.Mutex
	events []trailEvent
	err    error
}

func (m *memoryTrail) Enabled() bool { return true }

func (m *memoryTrail) LogWithContext(ctx context.Context, eventType audit.EventType, actor, resource, action string, result audit.Result, details map[string]interface{}) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.events = append(m.events, trailEvent{eventType, actor, resource, action, result, details, ctx.Err()})
	return nil
}

func (m *memoryTrail) LogAcknowledged(ctx context.Context, e *audit.AuditEvent) error {
	return m.LogWithContext(ctx, e.EventType, e.Actor, e.Resource, e.Action, e.Result, e.Details)
}

// queueingTrail is an audit logger that takes every event and cannot say
// whether it was written.
type queueingTrail struct{ audit.NoOpLogger }

func (*queueingTrail) Enabled() bool { return true }

// only returns the one event the trail holds.
func (m *memoryTrail) only(t *testing.T) trailEvent {
	t.Helper()
	require.Len(t, m.events, 1)
	return m.events[0]
}

// registryOf returns a Registry that holds hooks.
func registryOf(t *testing.T, hooks ...Hook) *Registry {
	t.Helper()
	r := NewRegistry()
	for _, h := range hooks {
		require.NoError(t, r.Register(h))
	}
	return r
}

// requestAt returns a request for order 7 of account 3 of tenant "acme".
func requestAt(point Point) Request {
	return Request{
		Point: point,
		Order: &entities.ACMEOrder{
			ID:          7,
			Identifiers: []entities.ACMEIdentifier{{Type: "permanent-identifier", Value: "device-1"}},
		},
		Account: &entities.ACMEAccount{ID: 3, TenantID: "acme", Contact: []string{"mailto:a@example.com"}},
		ValidatedChallenges: []ValidatedChallenge{{
			Type:       "device-attest-01",
			Identifier: entities.ACMEIdentifier{Type: "permanent-identifier", Value: "device-1"},
			Device: &entities.DeviceAttestation{
				Format:       "tpm",
				LeafDER:      []byte{1, 2, 3},
				EKActivation: "single-use",
			},
		}},
	}
}

var allPoints = []Point{PointNewOrder, PointAttestationChallenge, PointFinalize}

// TestDecide_PointByAnswer has one test for each cell of point by answer. In
// each, a second hook that allows everything shows whether the walk went on.
func TestDecide_PointByAnswer(t *testing.T) {
	problem := &entities.Error{Type: "urn:example:not-ours", Detail: "not in the inventory", Status: http.StatusConflict}
	answers := []struct {
		answer     Answer
		wantAnswer Answer
		wantHook   string
		wantResult audit.Result
		wantDenied bool
	}{
		{Allow, Allow, "first", audit.ResultSuccess, false},
		{Deny, Deny, "first", audit.ResultFailure, true},
		{Pending, Pending, "first", audit.ResultPending, false},
		{NoDecision, Allow, "second", audit.ResultSuccess, false},
	}
	for _, point := range allPoints {
		for _, tc := range answers {
			t.Run(string(point)+"/"+tc.answer.String(), func(t *testing.T) {
				var seen Request
				var secondAsked int
				first := &testHook{name: "first", version: "v1", admit: func(_ context.Context, req Request) (Decision, error) {
					seen = req
					return Decision{Answer: tc.answer, Problem: problem}, nil
				}}
				trail := &memoryTrail{}
				r := registryOf(t, first, answering("second", Decision{Answer: Allow}, &secondAsked))

				outcome, err := r.Decide(context.Background(), trail, requestAt(point))

				assert.Equal(t, Outcome{Answer: tc.wantAnswer, Hook: tc.wantHook, Version: "v1"}, outcome)
				if tc.wantDenied {
					var denied *DeniedError
					require.ErrorAs(t, err, &denied)
					assert.Equal(t, problem, denied.Problem())
					assert.Equal(t, "first", denied.Hook)
					assert.Equal(t, "v1", denied.Version)
					assert.Equal(t, point, denied.Point)
					assert.Equal(t, uint64(7), denied.OrderID)
				} else {
					require.NoError(t, err)
				}
				assert.Equal(t, tc.wantHook == "second", secondAsked == 1)

				want := requestAt(point)
				want.ValidatedChallenges[0].Device.EKActivation = ""
				assert.Equal(t, want, seen)

				event := trail.only(t)
				assert.Equal(t, audit.EventAdmissionDecided, event.eventType)
				assert.Equal(t, "account:3", event.actor)
				assert.Equal(t, "order:7", event.resource)
				assert.Equal(t, "admit", event.action)
				assert.Equal(t, tc.wantResult, event.result)
				assert.Equal(t, string(point), event.details["point"])
				assert.Equal(t, "acme", event.details["tenant"])
				assert.Equal(t, tc.wantHook, event.details["hook"])
				assert.Equal(t, "v1", event.details["hook_version"])
				assert.Equal(t, tc.wantAnswer.String(), event.details["answer"])
				if tc.wantDenied {
					assert.Equal(t, problem.Type, event.details["problem_type"])
					assert.Equal(t, problem.Detail, event.details["reason"])
				}
			})
		}
	}
}

func TestDecide_NoHookDecides(t *testing.T) {
	trail := &memoryTrail{}
	r := registryOf(t,
		answering("a", Decision{Answer: NoDecision}, nil),
		answering("b", Decision{Answer: NoDecision}, nil))

	outcome, err := r.Decide(context.Background(), trail, requestAt(PointNewOrder))

	require.NoError(t, err)
	assert.Equal(t, Outcome{Answer: NoDecision}, outcome)
	event := trail.only(t)
	assert.Equal(t, audit.ResultSuccess, event.result)
	assert.Equal(t, "no-decision", event.details["answer"])
	assert.NotContains(t, event.details, "hook")
}

func TestDecide_NoHookRegistered(t *testing.T) {
	for name, r := range map[string]*Registry{"empty": NewRegistry(), "nil": nil} {
		t.Run(name, func(t *testing.T) {
			trail := &memoryTrail{}
			outcome, err := r.Decide(context.Background(), trail, requestAt(PointFinalize))
			require.NoError(t, err)
			assert.Equal(t, Outcome{Answer: NoDecision}, outcome)
			assert.Empty(t, trail.events)
		})
	}
}

// TestDecide_TwoHostsDecideOnlyTheirOwn has two hooks that each know one
// device: both see every order the other leaves, and each decides its own.
func TestDecide_TwoHostsDecideOnlyTheirOwn(t *testing.T) {
	host := func(name, device string, answer Answer) Hook {
		return &testHook{name: name, version: "v1", admit: func(_ context.Context, req Request) (Decision, error) {
			if req.Order.Identifiers[0].Value != device {
				return Decision{Answer: NoDecision}, nil
			}
			return Decision{Answer: answer}, nil
		}}
	}
	r := registryOf(t, host("one", "device-1", Allow), host("two", "device-2", Pending))

	for device, want := range map[string]Outcome{
		"device-1": {Answer: Allow, Hook: "one", Version: "v1"},
		"device-2": {Answer: Pending, Hook: "two", Version: "v1"},
		"device-3": {Answer: NoDecision},
	} {
		req := requestAt(PointNewOrder)
		req.Order.Identifiers[0].Value = device
		outcome, err := r.Decide(context.Background(), &memoryTrail{}, req)
		require.NoError(t, err, device)
		assert.Equal(t, want, outcome, device)
	}
}

func TestDecide_FailedHookRefuses(t *testing.T) {
	broken := errors.New("inventory unreachable")
	var typedNil *os.PathError
	tests := map[string]struct {
		admit  func(context.Context, Request) (Decision, error)
		want   error
		reason string
	}{
		"error":             {func(context.Context, Request) (Decision, error) { return Decision{}, broken }, broken, "hook-error"},
		"error with allow":  {func(context.Context, Request) (Decision, error) { return Decision{Answer: Allow}, broken }, broken, "hook-error"},
		"typed nil error":   {func(context.Context, Request) (Decision, error) { return Decision{Answer: Allow}, typedNil }, typedNil, "hook-error"},
		"panic":             {func(context.Context, Request) (Decision, error) { panic("boom") }, ErrHookPanicked, "hook-panic"},
		"panic, typed nil":  {func(context.Context, Request) (Decision, error) { panic(typedNil) }, ErrHookPanicked, "hook-panic"},
		"zero answer":       {func(context.Context, Request) (Decision, error) { return Decision{}, nil }, ErrInvalidAnswer, "invalid-answer"},
		"answer out of set": {func(context.Context, Request) (Decision, error) { return Decision{Answer: NoDecision + 1}, nil }, ErrInvalidAnswer, "invalid-answer"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var secondAsked int
			trail := &memoryTrail{}
			r := registryOf(t,
				&testHook{name: "first", version: "v2", admit: tc.admit},
				answering("second", Decision{Answer: Allow}, &secondAsked))

			outcome, err := r.Decide(context.Background(), trail, requestAt(PointFinalize))

			assert.Equal(t, Outcome{Hook: "first", Version: "v2"}, outcome)
			var failed *HookFailedError
			require.ErrorAs(t, err, &failed)
			require.ErrorIs(t, err, tc.want)
			assert.Equal(t, http.StatusInternalServerError, failed.Problem().Status)
			assert.Equal(t, "The server cannot decide on this order", failed.Problem().Detail)
			assert.Contains(t, err.Error(), fmt.Sprint(tc.want))
			assert.Zero(t, secondAsked)

			event := trail.only(t)
			assert.Equal(t, audit.ResultFailure, event.result)
			assert.Equal(t, "failed", event.details["answer"])
			assert.Equal(t, "first", event.details["hook"])
			assert.Equal(t, "v2", event.details["hook_version"])
			assert.Equal(t, tc.reason, event.details["reason"])
		})
	}
}

func TestDecide_CancelledContext(t *testing.T) {
	t.Run("before the first hook", func(t *testing.T) {
		var asked int
		trail := &memoryTrail{}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		outcome, err := registryOf(t, answering("a", Decision{Answer: Allow}, &asked)).Decide(ctx, trail, requestAt(PointNewOrder))
		require.ErrorIs(t, err, context.Canceled)
		assert.Zero(t, outcome)
		assert.Zero(t, asked)
		assert.Empty(t, trail.events)
	})

	// The first hook cancels and makes no decision: whether or not a hook
	// follows, the walk ends with an error and not with NoDecision.
	for _, followed := range []bool{true, false} {
		t.Run(fmt.Sprintf("during the walk, hook follows=%t", followed), func(t *testing.T) {
			var asked int
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := registryOf(t, &testHook{name: "a", version: "v1", admit: func(context.Context, Request) (Decision, error) {
				cancel()
				return Decision{Answer: NoDecision}, nil
			}})
			if followed {
				require.NoError(t, r.Register(answering("b", Decision{Answer: Allow}, &asked)))
			}
			outcome, err := r.Decide(ctx, nil, requestAt(PointNewOrder))
			require.ErrorIs(t, err, context.Canceled)
			assert.Zero(t, outcome)
			assert.Zero(t, asked)
		})
	}

	for _, answer := range []Answer{Allow, Pending} {
		t.Run("before the hook answers "+answer.String(), func(t *testing.T) {
			trail := &memoryTrail{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := registryOf(t, &testHook{name: "a", version: "v1", admit: func(context.Context, Request) (Decision, error) {
				cancel()
				return Decision{Answer: answer}, nil
			}})
			outcome, err := r.Decide(ctx, trail, requestAt(PointFinalize))
			require.ErrorIs(t, err, context.Canceled)
			assert.Zero(t, outcome)
			assert.Empty(t, trail.events)
		})
	}

	t.Run("a refusal is still recorded", func(t *testing.T) {
		trail := &memoryTrail{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r := registryOf(t, &testHook{name: "a", version: "v1", admit: func(context.Context, Request) (Decision, error) {
			cancel()
			return Decision{Answer: Deny}, nil
		}})
		_, err := r.Decide(ctx, trail, requestAt(PointNewOrder))
		var denied *DeniedError
		require.ErrorAs(t, err, &denied)
		assert.NoError(t, trail.only(t).ctxErr)
	})
}

// TestDecide_AuditWriteFails: no answer admits an order when the decision
// cannot be recorded.
func TestDecide_AuditWriteFails(t *testing.T) {
	sink := errors.New("disk full")
	for _, answer := range []Answer{Allow, Deny, Pending, NoDecision} {
		t.Run(answer.String(), func(t *testing.T) {
			outcome, err := registryOf(t, answering("a", Decision{Answer: answer}, nil)).
				Decide(context.Background(), &memoryTrail{err: sink}, requestAt(PointFinalize))

			var notWritten *audit.ErrAuditWriteFailed
			require.ErrorAs(t, err, &notWritten)
			assert.Equal(t, audit.EventAdmissionDecided, notWritten.EventType)
			require.ErrorIs(t, err, sink)

			var denied *DeniedError
			if answer == Deny {
				require.ErrorAs(t, err, &denied)
				assert.Equal(t, Deny, outcome.Answer)
			} else {
				assert.Zero(t, outcome.Answer)
			}
		})
	}
}

// TestDecide_TrailCannotRecord: a trail that is absent, disabled or only
// queues admits nothing.
func TestDecide_TrailCannotRecord(t *testing.T) {
	var nilFile *audit.FileAuditLogger
	for name, tc := range map[string]struct {
		trail audit.AuditLogger
		want  error
	}{
		"nil":         {nil, audit.ErrNoTrail},
		"nil pointer": {nilFile, audit.ErrNoTrail},
		"disabled":    {audit.NewNoOpLogger(), audit.ErrNoTrail},
		"only queues": {&queueingTrail{}, audit.ErrNotAcknowledged},
	} {
		for _, answer := range []Answer{Allow, Deny, Pending, NoDecision} {
			t.Run(name+"/"+answer.String(), func(t *testing.T) {
				outcome, err := registryOf(t, answering("a", Decision{Answer: answer}, nil)).
					Decide(context.Background(), tc.trail, requestAt(PointFinalize))

				var notWritten *audit.ErrAuditWriteFailed
				require.ErrorAs(t, err, &notWritten)
				require.ErrorIs(t, err, tc.want)
				if answer != Deny {
					assert.Zero(t, outcome.Answer)
				}
			})
		}
		t.Run(name+"/no hook registered", func(t *testing.T) {
			outcome, err := NewRegistry().Decide(context.Background(), tc.trail, requestAt(PointFinalize))
			require.NoError(t, err)
			assert.Equal(t, Outcome{Answer: NoDecision}, outcome)
		})
	}
}

// TestDecide_FileTrail asks for a decision with the server's own file trail:
// when Decide returns, the record is in the file or the order is refused.
func TestDecide_FileTrail(t *testing.T) {
	fileTrail := func(t *testing.T) (audit.AuditLogger, string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "logs", "audit.log")
		trail, err := audit.NewFileAuditLogger(&audit.Config{Enabled: true, LogPath: path, FlushIntervalSeconds: 3600})
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, trail.Close()) })
		return trail, path
	}
	r := registryOf(t, answering("a", Decision{Answer: Allow}, nil))

	t.Run("written", func(t *testing.T) {
		trail, path := fileTrail(t)
		ctx := audit.ContextWithRequestID(context.Background(), "request-1")
		outcome, err := r.Decide(ctx, trail, requestAt(PointFinalize))
		require.NoError(t, err)
		assert.Equal(t, Allow, outcome.Answer)

		written, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(written), `"answer":"allow"`)
		assert.Contains(t, string(written), `"request_id":"request-1"`)
	})

	t.Run("write fails", func(t *testing.T) {
		trail, path := fileTrail(t)
		// The logger opens the file at its first write; a file in place of
		// the log directory makes that write fail.
		require.NoError(t, os.RemoveAll(filepath.Dir(path)))
		require.NoError(t, os.WriteFile(filepath.Dir(path), nil, 0o600))
		outcome, err := r.Decide(context.Background(), trail, requestAt(PointFinalize))
		var notWritten *audit.ErrAuditWriteFailed
		require.ErrorAs(t, err, &notWritten)
		assert.Zero(t, outcome.Answer)
	})
}

func TestDecide_InvalidRequest(t *testing.T) {
	noOrder, noAccount := requestAt(PointNewOrder), requestAt(PointNewOrder)
	noOrder.Order = nil
	noAccount.Account = nil
	for name, req := range map[string]Request{
		"no order":      noOrder,
		"no account":    noAccount,
		"no point":      requestAt(""),
		"unknown point": requestAt("renewal"),
	} {
		t.Run(name, func(t *testing.T) {
			var asked int
			outcome, err := registryOf(t, answering("a", Decision{Answer: Allow}, &asked)).Decide(context.Background(), nil, req)
			require.ErrorIs(t, err, ErrInvalidRequest)
			assert.Zero(t, outcome)
			assert.Zero(t, asked)
		})
	}
}

// TestDecide_HookCannotChangeTheOrder: what one hook changes reaches neither
// the caller nor the next hook.
func TestDecide_HookCannotChangeTheOrder(t *testing.T) {
	for name, tc := range map[string]struct {
		binding func() any
		change  func(binding any)
	}{
		"decoded JSON": {
			func() any {
				return map[string]any{"kid": "k1", "none": nil, "nested": map[string]any{"list": []any{"a", 1.5}}}
			},
			func(binding any) {
				m := binding.(map[string]any)
				m["nested"].(map[string]any)["list"].([]any)[0] = "other"
				m["kid"] = "other"
			},
		},
		"raw JSON": {
			func() any { return json.RawMessage(`{"kid":"k1"}`) },
			func(binding any) { binding.(json.RawMessage)[0] = 'x' },
		},
		"JWS": {
			func() any { return &entities.ExternalAccountBindingJWS{Protected: "p"} },
			func(binding any) { binding.(*entities.ExternalAccountBindingJWS).Protected = "other" },
		},
		"JWS by value": {
			func() any { return entities.ExternalAccountBindingJWS{Protected: "p", Payload: "l", Signature: "s"} },
			func(any) {},
		},
		"stored binding": {
			func() any {
				return entities.ExternalAccountBinding{
					ID: "k1", Contact: []string{"c"}, CreatedAt: time.Unix(1, 0).UTC(), Metadata: map[string]string{"a": "b"},
					DeviceInfo: &entities.EABDeviceInfo{DeviceID: "d"},
				}
			},
			func(binding any) {
				b := binding.(entities.ExternalAccountBinding)
				b.Contact[0] = "other"
				b.Metadata["a"] = "other"
				b.DeviceInfo.DeviceID = "other"
			},
		},
		"pointer to a stored binding": {
			func() any {
				return &entities.ExternalAccountBinding{
					ID: "k1", UsedAt: new(time.Time), ExpiresAt: new(time.Time),
					DeviceInfo: &entities.EABDeviceInfo{Metadata: map[string]string{"a": "b"}},
				}
			},
			func(binding any) {
				b := binding.(*entities.ExternalAccountBinding)
				b.ID = "other"
				*b.UsedAt = time.Unix(1, 0)
				*b.ExpiresAt = time.Unix(1, 0)
				b.DeviceInfo.Metadata["a"] = "other"
			},
		},
		"nil pointer to a stored binding": {
			func() any { return (*entities.ExternalAccountBinding)(nil) },
			func(any) {},
		},
		"key ID": {func() any { return "k1" }, func(any) {}},
		"one object twice": {
			func() any {
				shared := map[string]any{"a": "b"}
				return map[string]any{"first": shared, "second": []any{shared, shared}, "empty": []any{[]any{}}}
			},
			func(binding any) { binding.(map[string]any)["first"].(map[string]any)["a"] = "other" },
		},
		"unbound": {func() any { return nil }, func(any) {}},
	} {
		t.Run(name, func(t *testing.T) { hookCannotChange(t, tc.binding, tc.change) })
	}
}

// hookCannotChange has a first hook change every part of an order whose
// account has binding, which change changes.
func hookCannotChange(t *testing.T, binding func() any, change func(binding any)) {
	t.Helper()
	full := func() Request {
		req := requestAt(PointFinalize)
		req.Order.Error = &entities.Error{
			Identifier:  &entities.ACMEIdentifier{Value: "device-1"},
			SubProblems: []entities.SubProblem{{Identifier: &entities.ACMEIdentifier{Value: "device-1"}}},
		}
		req.Order.Authorizations = []string{"authz-1"}
		req.Order.DeviceConfiguration = &entities.DeviceConfigurationMatch{MAC: "mac", EKDigest: []byte{9}}
		req.Order.XSignedOrder = &entities.ACMEOrder{Status: "ready"}
		req.Account.ExternalAccountBinding = binding()
		return req
	}
	want := full()
	want.ValidatedChallenges[0].Device.EKActivation = ""

	var second Request
	r := registryOf(t,
		&testHook{name: "a", version: "v1", admit: func(_ context.Context, req Request) (Decision, error) {
			req.Order.Status = "valid"
			req.Order.Identifiers[0].Value = "other"
			req.Order.Authorizations[0] = "other"
			req.Order.Error.Identifier.Value = "other"
			req.Order.Error.SubProblems[0].Identifier.Value = "other"
			req.Order.DeviceConfiguration.EKDigest[0] = 0
			req.Order.XSignedOrder.Status = "other"
			req.Account.TenantID = "other"
			req.Account.Contact[0] = "other"
			change(req.Account.ExternalAccountBinding)
			req.ValidatedChallenges[0].Type = "other"
			req.ValidatedChallenges[0].Device.LeafDER[0] = 0
			return Decision{Answer: NoDecision}, nil
		}},
		&testHook{name: "b", version: "v1", admit: func(_ context.Context, req Request) (Decision, error) {
			second = req
			return Decision{Answer: Allow}, nil
		}})

	req := full()
	_, err := r.Decide(context.Background(), &memoryTrail{}, req)
	require.NoError(t, err)
	assert.Equal(t, want, second)
	assert.Equal(t, full(), req)
}

// hiddenState is a binding with mutable data behind an unexported field.
type hiddenState struct{ state map[string]string }

// TestDecide_BindingThatCannotBeCopied: an order whose account has a binding
// of a type the copy does not know is refused, and no hook sees it.
func TestDecide_BindingThatCannotBeCopied(t *testing.T) {
	hidden := hiddenState{state: map[string]string{"a": "b"}}
	object := map[string]any{"kid": "k1"}
	object["self"] = object
	list := []any{"a", nil}
	list[1] = list
	inner := map[string]any{}
	outer := map[string]any{"list": []any{inner}}
	inner["outer"] = outer
	for name, binding := range map[string]any{
		"unexported field": hidden,
		"pointer":          &hidden,
		"array":            [1][]byte{{1}},
		"in an object":     map[string]any{"nested": map[string]any{"a": hidden}},
		"in a list":        map[string]any{"list": []any{"a", &hidden}},
		"object in itself": object,
		"list in itself":   list,
		"longer cycle":     outer,
	} {
		t.Run(name, func(t *testing.T) {
			var asked int
			trail := &memoryTrail{}
			req := requestAt(PointNewOrder)
			req.Account.ExternalAccountBinding = binding

			outcome, err := registryOf(t, answering("a", Decision{Answer: Allow}, &asked)).Decide(context.Background(), trail, req)

			require.ErrorIs(t, err, ErrInvalidRequest)
			assert.Zero(t, outcome)
			assert.Zero(t, asked)

			for name, r := range map[string]*Registry{"empty": NewRegistry(), "nil": nil} {
				outcome, err := r.Decide(context.Background(), trail, req)
				require.ErrorIs(t, err, ErrInvalidRequest, "%s registry", name)
				assert.Zero(t, outcome)
			}
			assert.Empty(t, trail.events)
		})
	}
}

// TestDecide_BindingFromTheAccountStore: an account's binding as the store
// returns it is one that can be copied.
func TestDecide_BindingFromTheAccountStore(t *testing.T) {
	kv, err := kvadapter.New(storage.NewMemory())
	require.NoError(t, err)
	factory, err := objstore.NewFactoryFromKVStore(kv)
	require.NoError(t, err)
	accounts, err := factory.AccountDAO()
	require.NoError(t, err)
	account := requestAt(PointNewOrder).Account
	require.NoError(t, json.Unmarshal([]byte(`{"protected":"p","n":1,"list":[true,null,{"a":"b"}]}`), &account.ExternalAccountBinding))
	require.NoError(t, accounts.Save(context.Background(), account))

	req := requestAt(PointNewOrder)
	req.Account, err = accounts.Get(context.Background(), account.ID)
	require.NoError(t, err)
	var seen any
	hook := &testHook{name: "a", version: "v1", admit: func(_ context.Context, req Request) (Decision, error) {
		seen = req.Account.ExternalAccountBinding
		return Decision{Answer: Allow}, nil
	}}
	_, err = registryOf(t, hook).Decide(context.Background(), &memoryTrail{}, req)

	require.NoError(t, err)
	assert.Equal(t, account.ExternalAccountBinding, seen)
}

// TestCloneBinding_JWSByValueSharesNoData: a copy of the JWS is one of all its
// data, because each field is a string.
func TestCloneBinding_JWSByValueSharesNoData(t *testing.T) {
	binding := entities.ExternalAccountBindingJWS{Protected: "p", Payload: "l", Signature: "s"}

	copied, err := cloneBinding(binding)

	require.NoError(t, err)
	assert.Equal(t, binding, copied)
	for _, field := range reflect.VisibleFields(reflect.TypeOf(binding)) {
		assert.Equal(t, reflect.String, field.Type.Kind(), field.Name)
	}
}

// TestDecide_PanicNamesTheOrderAskedAbout: a hook that changes the ID in its
// copy of the order and then panics is logged with the ID it was asked about.
func TestDecide_PanicNamesTheOrderAskedAbout(t *testing.T) {
	var log bytes.Buffer
	former := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(former) })
	hook := &testHook{name: "a", version: "v1", admit: func(_ context.Context, req Request) (Decision, error) {
		req.Order.ID = 99
		panic("boom")
	}}

	_, err := registryOf(t, hook).Decide(context.Background(), &memoryTrail{}, requestAt(PointFinalize))

	require.ErrorIs(t, err, ErrHookPanicked)
	var line struct {
		Msg   string `json:"msg"`
		Order uint64 `json:"order"`
	}
	require.NoError(t, json.NewDecoder(&log).Decode(&line))
	assert.Equal(t, "admission hook panicked", line.Msg)
	assert.Equal(t, uint64(7), line.Order)
}

func TestDeniedError_ProblemIsSendable(t *testing.T) {
	general := &entities.Error{Type: "urn:ietf:params:acme:error:unauthorized", Detail: defaultDenyDetail, Status: http.StatusForbidden}
	tests := map[string]struct {
		problem *entities.Error
		want    *entities.Error
	}{
		"none":      {nil, general},
		"empty":     {&entities.Error{}, general},
		"status ok": {&entities.Error{Type: "t", Detail: "d", Status: http.StatusOK}, &entities.Error{Type: "t", Detail: "d", Status: http.StatusForbidden}},
		"complete":  {&entities.Error{Type: "t", Detail: "d", Status: http.StatusNotFound}, &entities.Error{Type: "t", Detail: "d", Status: http.StatusNotFound}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := registryOf(t, answering("a", Decision{Answer: Deny, Problem: tc.problem}, nil)).
				Decide(context.Background(), &memoryTrail{}, requestAt(PointNewOrder))
			var denied *DeniedError
			require.ErrorAs(t, err, &denied)
			assert.Equal(t, tc.want, denied.Problem())
			assert.Contains(t, err.Error(), tc.want.Detail)
		})
	}
}

func TestRegister_Refusals(t *testing.T) {
	var nilHook *testHook
	unnamed := answering("", Decision{Answer: Allow}, nil)
	blank := answering(" ", Decision{Answer: Allow}, nil)
	unversioned := answering("a", Decision{Answer: Allow}, nil)
	unversioned.version = ""
	for name, tc := range map[string]struct {
		hook Hook
		want error
	}{
		"nil":           {nil, ErrNilHook},
		"nil pointer":   {nilHook, ErrNilHook},
		"empty name":    {unnamed, ErrEmptyHookName},
		"blank name":    {blank, ErrEmptyHookName},
		"empty version": {unversioned, ErrEmptyHookVersion},
	} {
		t.Run(name, func(t *testing.T) {
			r := NewRegistry()
			require.ErrorIs(t, r.Register(tc.hook), tc.want)
			assert.Empty(t, r.snapshot())
		})
	}

	t.Run("second hook of the same name", func(t *testing.T) {
		r := registryOf(t, answering("a", Decision{Answer: Allow}, nil))
		second := answering("a", Decision{Answer: Deny}, nil)
		second.version = "v2"
		var duplicate *DuplicateHookError
		require.ErrorAs(t, r.Register(second), &duplicate)
		assert.Equal(t, DuplicateHookError{Name: "a", Registered: "v1", Refused: "v2"}, *duplicate)

		outcome, err := r.Decide(context.Background(), &memoryTrail{}, requestAt(PointNewOrder))
		require.NoError(t, err)
		assert.Equal(t, Outcome{Answer: Allow, Hook: "a", Version: "v1"}, outcome)
	})
}

func TestRequire(t *testing.T) {
	r := registryOf(t, answering("a", Decision{Answer: Allow}, nil))
	require.NoError(t, r.Require("a"))

	for name, tc := range map[string]struct {
		registry *Registry
		required string
	}{
		"absent":       {r, "b"},
		"empty name":   {r, ""},
		"nil registry": {nil, "a"},
	} {
		t.Run(name, func(t *testing.T) {
			var missing *MissingHookError
			require.ErrorAs(t, tc.registry.Require(tc.required), &missing)
			assert.Equal(t, tc.required, missing.Name)
			assert.Equal(t, http.StatusInternalServerError, missing.Problem().Status)
		})
	}
}

// TestRegistry_Concurrent registers and decides from many goroutines; -race
// finds an unguarded access.
func TestRegistry_Concurrent(t *testing.T) {
	const n = 32
	r := registryOf(t, answering("base", Decision{Answer: NoDecision}, nil))
	trail := &memoryTrail{}
	req := requestAt(PointNewOrder)

	var wg sync.WaitGroup
	for i := range n {
		name := fmt.Sprintf("hook-%d", i)
		wg.Add(2)
		go func() {
			defer wg.Done()
			assert.NoError(t, r.Register(answering(name, Decision{Answer: NoDecision}, nil)))
			assert.NoError(t, r.Require(name))
		}()
		go func() {
			defer wg.Done()
			outcome, err := r.Decide(context.Background(), trail, req)
			assert.NoError(t, err)
			assert.Equal(t, NoDecision, outcome.Answer)
		}()
	}
	wg.Wait()

	assert.Len(t, r.snapshot(), n+1)
	assert.Len(t, trail.events, n)
}
