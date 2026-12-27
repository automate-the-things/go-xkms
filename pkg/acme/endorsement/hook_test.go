package endorsement

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
)

func testHookRequest(t *testing.T) ApprovalHookRequest {
	t.Helper()
	return ApprovalHookRequest{Request: testRequest(t), Approver: testAdmin(), Basis: BasisEndorsed}
}

// Every hook is asked in registration order, with the request, the approver
// and the basis, until one does not allow the approval.
func TestApprovalHooks_AskStopsAtTheFirstRefusal(t *testing.T) {
	req := testHookRequest(t)
	var asked []string
	answer := func(name string, err error) ApprovalHook {
		return func(_ context.Context, got ApprovalHookRequest) error {
			asked = append(asked, name)
			assert.Equal(t, req, got)
			return err
		}
	}

	hooks := NewApprovalHooks()
	require.NoError(t, hooks.RegisterHook(answer("first", nil)))
	require.NoError(t, hooks.Ask(t.Context(), req), "the only hook allows")

	asked = nil
	require.NoError(t, hooks.RegisterHook(answer("second", DenyApproval("no slot"))))
	require.NoError(t, hooks.RegisterHook(answer("third", nil)))
	err := hooks.Ask(t.Context(), req)
	require.ErrorIs(t, err, ErrApprovalDenied)
	assert.Equal(t, []string{"first", "second"}, asked)
}

func TestApprovalHooks_AskTypesTheRefusal(t *testing.T) {
	down := errors.New("inventory unavailable")
	cases := []struct {
		name       string
		answer     error
		wantDenied bool
		wantReason string
		wantText   string
	}{
		{"deny", DenyApproval("no slot"), true, "no slot", "endorsement: approval denied by the host: no slot"},
		{"deny without a reason", DenyApproval(""), true, "", "endorsement: approval denied by the host"},
		{"wrapped deny", fmt.Errorf("inventory: %w", DenyApproval("no slot")), true, "no slot", "endorsement: approval denied by the host: no slot"},
		{"failed hook", down, false, "", "endorsement: approval hook failed: inventory unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hooks := NewApprovalHooks()
			require.NoError(t, hooks.RegisterHook(func(context.Context, ApprovalHookRequest) error { return tc.answer }))

			err := hooks.Ask(t.Context(), testHookRequest(t))

			require.EqualError(t, err, tc.wantText)
			var denied *ApprovalDeniedError
			var failed *ApprovalHookError
			if tc.wantDenied {
				require.ErrorAs(t, err, &denied)
				assert.Equal(t, tc.wantReason, denied.Reason)
				assert.NotErrorAs(t, err, &failed)
				return
			}
			require.ErrorAs(t, err, &failed)
			assert.ErrorIs(t, err, down)
			assert.NotErrorIs(t, err, ErrApprovalDenied)
		})
	}
}

// logLines makes the test's default logger write to the returned buffer.
func logLines(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

// A hook that panics, with whatever value, is a failed hook: the approval is
// refused, no later hook is asked, and the panic is logged with the hook's
// position.
func TestApprovalHooks_AskContainsAPanic(t *testing.T) {
	for name, value := range map[string]any{"text": "host bug", "abort handler": http.ErrAbortHandler} {
		t.Run(name, func(t *testing.T) {
			logs := logLines(t)
			hooks := NewApprovalHooks()
			var asked []int
			for i := range 3 {
				require.NoError(t, hooks.RegisterHook(func(context.Context, ApprovalHookRequest) error {
					asked = append(asked, i)
					if i == 1 {
						panic(value)
					}
					return nil
				}))
			}

			var err error
			require.NotPanics(t, func() { err = hooks.Ask(t.Context(), testHookRequest(t)) })

			var failed *ApprovalHookError
			require.ErrorAs(t, err, &failed)
			assert.ErrorContains(t, err, fmt.Sprint(value))
			assert.NotErrorIs(t, err, ErrApprovalDenied)
			assert.Equal(t, []int{0, 1}, asked)
			var line map[string]any
			require.NoError(t, json.Unmarshal(logs.Bytes(), &line), "one log line: %s", logs.String())
			assert.Equal(t, "ERROR", line["level"])
			assert.EqualValues(t, 1, line["hook"])
			assert.Equal(t, testAdmin().Tenant, line["tenant"])
		})
	}
}

func TestApprovalHooks_RegisterRefusesNil(t *testing.T) {
	hooks := NewApprovalHooks()
	require.ErrorIs(t, hooks.RegisterHook(nil), ErrNilApprovalHook)
	require.ErrorIs(t, hooks.RegisterObserver(nil), ErrNilApprovalHook)
	assert.False(t, hooks.Observed())
	require.NoError(t, hooks.Ask(t.Context(), testHookRequest(t)))
}

func TestApprovalHooks_NilHoldsNone(t *testing.T) {
	var hooks *ApprovalHooks
	require.NoError(t, hooks.Ask(t.Context(), testHookRequest(t)))
	assert.False(t, hooks.Observed())
	assert.NotPanics(t, func() { hooks.Notify(t.Context(), ApprovalEvent{}) })
}

// A hook that writes to what it is given changes neither what the next hook
// is asked nor the caller's request.
func TestApprovalHooks_AskGivesEachHookItsOwnCopy(t *testing.T) {
	req := testHookRequest(t)
	ek, mac, nonce := bytes.Clone(req.Request.EKPublic), bytes.Clone(req.Request.MAC), bytes.Clone(req.Request.Nonce)

	hooks := NewApprovalHooks()
	for range 2 {
		require.NoError(t, hooks.RegisterHook(func(_ context.Context, got ApprovalHookRequest) error {
			assert.Equal(t, req, got)
			got.Request.EKPublic[0] ^= 0xff
			got.Request.MAC[0] ^= 0xff
			got.Request.Nonce[0] ^= 0xff
			return nil
		}))
	}
	require.NoError(t, hooks.Ask(t.Context(), req))

	assert.Equal(t, ek, req.Request.EKPublic)
	assert.EqualValues(t, mac, req.Request.MAC)
	assert.EqualValues(t, nonce, req.Request.Nonce)
}

// Every observer is told, in registration order, each with its own copy.
func TestApprovalHooks_NotifyGivesEachObserverItsOwnCopy(t *testing.T) {
	approval := testApproval(t, testAdmin())
	event := ApprovalEvent{
		Approval: approval,
		EKPublic: []byte("ek"),
		DeviceConfiguration: &deviceconfig.DeviceConfiguration{
			TenantID: "tenant-a", EKPublicKey: []byte("ek"), EKDigest: []byte("digest"), Template: []byte("template"),
		},
	}
	want := ApprovalEvent{
		Approval: approval,
		EKPublic: []byte("ek"),
		DeviceConfiguration: &deviceconfig.DeviceConfiguration{
			TenantID: "tenant-a", EKPublicKey: []byte("ek"), EKDigest: []byte("digest"), Template: []byte("template"),
		},
	}
	want.Approval.MAC = bytes.Clone(approval.MAC)
	want.Approval.Nonce = bytes.Clone(approval.Nonce)

	hooks := NewApprovalHooks()
	var told []int
	for i := range 2 {
		require.NoError(t, hooks.RegisterObserver(func(_ context.Context, got ApprovalEvent) {
			told = append(told, i)
			assert.Equal(t, want, got)
			got.EKPublic[0] ^= 0xff
			got.Approval.MAC[0] ^= 0xff
			got.Approval.Nonce[0] ^= 0xff
			got.DeviceConfiguration.TenantID = "tenant-b"
			got.DeviceConfiguration.EKPublicKey[0] ^= 0xff
			got.DeviceConfiguration.EKDigest[0] ^= 0xff
			got.DeviceConfiguration.Template[0] ^= 0xff
		}))
	}
	require.True(t, hooks.Observed())
	hooks.Notify(t.Context(), event)

	assert.Equal(t, []int{0, 1}, told)
	assert.Equal(t, want, event)
}

// An observer that panics is logged with its position, and the others are
// still told.
func TestApprovalHooks_NotifyContainsAPanic(t *testing.T) {
	logs := logLines(t)
	hooks := NewApprovalHooks()
	var told []int
	for i := range 3 {
		require.NoError(t, hooks.RegisterObserver(func(context.Context, ApprovalEvent) {
			told = append(told, i)
			if i == 1 {
				panic("host bug")
			}
		}))
	}
	require.NotPanics(t, func() { hooks.Notify(t.Context(), ApprovalEvent{Approval: testApproval(t, testAdmin())}) })

	assert.Equal(t, []int{0, 1, 2}, told)
	var line map[string]any
	require.NoError(t, json.Unmarshal(logs.Bytes(), &line), "one log line: %s", logs.String())
	assert.Equal(t, "ERROR", line["level"])
	assert.EqualValues(t, 1, line["observer"])
	assert.Equal(t, testAdmin().Tenant, line["tenant"])
	assert.Equal(t, "host bug", line["panic"])
}

// An observer that ignores the end of its context is left behind: Notify logs
// it, tells the next one and returns, and what the late observer then does to
// its event reaches nobody else (run with -race).
func TestApprovalHooks_NotifyLeavesALateObserver(t *testing.T) {
	logs := logLines(t)
	approval := testApproval(t, testAdmin())
	synctest.Test(t, func(t *testing.T) {
		event := ApprovalEvent{
			Approval: approval, EKPublic: []byte("ek"),
			DeviceConfiguration: &deviceconfig.DeviceConfiguration{TenantID: "tenant-a", Template: []byte("template")},
		}
		release := make(chan struct{})
		told := 0
		hooks := NewApprovalHooks()
		require.NoError(t, hooks.RegisterObserver(func(_ context.Context, late ApprovalEvent) {
			<-release
			late.EKPublic[0] ^= 0xff
			late.Approval.Nonce[0] ^= 0xff
			late.DeviceConfiguration.TenantID = "tenant-b"
			late.DeviceConfiguration.Template[0] ^= 0xff
		}))
		require.NoError(t, hooks.RegisterObserver(func(ctx context.Context, _ ApprovalEvent) {
			deadline, ok := ctx.Deadline()
			assert.True(t, ok)
			assert.Equal(t, observerTimeout, time.Until(deadline), "each observer has its own time")
			told++
		}))

		began := time.Now()
		hooks.Notify(t.Context(), event)

		assert.Equal(t, observerTimeout, time.Since(began))
		assert.Equal(t, 1, told)
		close(release)
		assert.Equal(t, []byte("ek"), event.EKPublic)
		assert.Equal(t, approval.Nonce, event.Approval.Nonce)
		assert.Equal(t, "tenant-a", event.DeviceConfiguration.TenantID)
		assert.Equal(t, []byte("template"), event.DeviceConfiguration.Template)
		synctest.Wait()
	})

	var line map[string]any
	require.NoError(t, json.Unmarshal(logs.Bytes(), &line), "one log line: %s", logs.String())
	assert.Equal(t, "WARN", line["level"])
	assert.EqualValues(t, 0, line["observer"])
	assert.Equal(t, testAdmin().Tenant, line["tenant"])
}

// Registering while approvals are asked about and told of is safe, also from
// inside a hook (run with -race).
func TestApprovalHooks_ConcurrentUse(t *testing.T) {
	req := testHookRequest(t)
	allow := func(context.Context, ApprovalHookRequest) error { return nil }
	hooks := NewApprovalHooks()
	require.NoError(t, hooks.RegisterHook(func(context.Context, ApprovalHookRequest) error {
		return hooks.RegisterHook(allow)
	}))

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			assert.NoError(t, hooks.RegisterObserver(func(context.Context, ApprovalEvent) {}))
			assert.NoError(t, hooks.Ask(context.Background(), req))
			hooks.Notify(context.Background(), ApprovalEvent{EKPublic: req.Request.EKPublic})
		})
	}
	wg.Wait()
	assert.Len(t, hooks.hooks, 9, "one hook, and one registered by each Ask")
	assert.Len(t, hooks.observers, 8)
}
