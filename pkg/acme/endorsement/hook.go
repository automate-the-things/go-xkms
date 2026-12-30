package endorsement

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"runtime/debug"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
)

var (
	// ErrApprovalDenied is matched (errors.Is) by the *ApprovalDeniedError a
	// hook denies an approval with.
	ErrApprovalDenied = errors.New("endorsement: approval denied by the host")

	// ErrNilApprovalHook is returned when a nil ApprovalHook or
	// ApprovalObserver is registered.
	ErrNilApprovalHook = errors.New("endorsement: nil approval hook")
)

// ApprovalDeniedError is a hook's refusal of an approval.
type ApprovalDeniedError struct {
	// Reason is shown to the admin who approved the request.
	Reason string
}

// Error describes the refusal.
func (e *ApprovalDeniedError) Error() string {
	if e.Reason == "" {
		return ErrApprovalDenied.Error()
	}
	return ErrApprovalDenied.Error() + ": " + e.Reason
}

// Unwrap returns ErrApprovalDenied.
func (e *ApprovalDeniedError) Unwrap() error { return ErrApprovalDenied }

// ApprovalHookError reports a hook that failed without an answer. The
// approval is refused, as on a deny.
type ApprovalHookError struct {
	Err error
}

// Error describes the failure.
func (e *ApprovalHookError) Error() string {
	return "endorsement: approval hook failed: " + e.Err.Error()
}

// Unwrap returns the hook's error.
func (e *ApprovalHookError) Unwrap() error { return e.Err }

// DenyApproval is the error an ApprovalHook returns to deny an approval.
// The admin is shown reason.
func DenyApproval(reason string) error {
	return &ApprovalDeniedError{Reason: reason}
}

// ApprovalHookRequest is an approval a host is asked about before it is
// stored.
type ApprovalHookRequest struct {
	// Request is the endorsement request the device shows. Its EKPublic is
	// the device's EK (PKIX DER).
	Request Request
	// Approver is the approving admin, and the tenant whose endorse-01
	// orders the approval is for.
	Approver Endorser
	// Basis is how the admin vouches for the device.
	Basis Basis
}

// ApprovalHook answers whether an approval may take effect: nil allows it,
// DenyApproval denies it, and any other error refuses it as a failed hook. An
// allowed approval is not stored yet and may still fail to be; an
// ApprovalObserver is told of the stored one.
type ApprovalHook func(ctx context.Context, req ApprovalHookRequest) error

// ApprovalEvent is a stored approval.
type ApprovalEvent struct {
	// Approval is the stored approval. It names the approver.
	Approval Approval
	// EKPublic is the approved device's EK (PKIX DER).
	EKPublic []byte
	// DeviceConfiguration is the configuration the approval's tenant holds
	// for the device's EK and MAC, or nil when it holds none.
	DeviceConfiguration *deviceconfig.DeviceConfiguration
	// DeviceConfigurationErr is set when the configuration could not be
	// read: a nil DeviceConfiguration then does not mean there is none.
	DeviceConfigurationErr error
}

// ApprovalObserver is told of an approval after it is stored. It runs before
// the approve route answers, and cannot undo the approval: a panic is logged
// and the next observer is told.
type ApprovalObserver func(ctx context.Context, event ApprovalEvent)

// ApprovalHooks holds a host's approval hooks and observers. It is safe for
// concurrent use; a nil *ApprovalHooks holds none and allows every approval.
type ApprovalHooks struct {
	mu        sync.RWMutex
	hooks     []ApprovalHook
	observers []ApprovalObserver
}

// NewApprovalHooks returns an ApprovalHooks that holds none.
func NewApprovalHooks() *ApprovalHooks {
	return &ApprovalHooks{}
}

// RegisterHook adds hook. Hooks are asked in registration order.
func (h *ApprovalHooks) RegisterHook(hook ApprovalHook) error {
	if hook == nil {
		return ErrNilApprovalHook
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hooks = append(h.hooks, hook)
	return nil
}

// RegisterObserver adds observer. Observers are told in registration order.
func (h *ApprovalHooks) RegisterObserver(observer ApprovalObserver) error {
	if observer == nil {
		return ErrNilApprovalHook
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.observers = append(h.observers, observer)
	return nil
}

// Ask asks every hook about req and stops at the first that does not allow
// it. The error is an *ApprovalDeniedError for a deny and an
// *ApprovalHookError for a hook that failed. Each hook gets its own copy of
// the request.
func (h *ApprovalHooks) Ask(ctx context.Context, req ApprovalHookRequest) error {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	hooks := h.hooks[:len(h.hooks):len(h.hooks)]
	h.mu.RUnlock()

	for _, hook := range hooks {
		own := req
		own.Request.EKPublic = bytes.Clone(req.Request.EKPublic)
		own.Request.MAC = bytes.Clone(req.Request.MAC)
		own.Request.Nonce = bytes.Clone(req.Request.Nonce)
		err := hook(ctx, own)
		if err == nil {
			continue
		}
		var denied *ApprovalDeniedError
		if errors.As(err, &denied) {
			return denied
		}
		return &ApprovalHookError{Err: err}
	}
	return nil
}

// Observed reports whether an observer is registered.
func (h *ApprovalHooks) Observed() bool {
	if h == nil {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.observers) > 0
}

// Notify tells every observer of event. Each observer gets its own copy, and
// one that panics does not keep the event from the next.
func (h *ApprovalHooks) Notify(ctx context.Context, event ApprovalEvent) {
	if h == nil {
		return
	}
	h.mu.RLock()
	observers := h.observers[:len(h.observers):len(h.observers)]
	h.mu.RUnlock()

	for i, observer := range observers {
		own := event
		own.EKPublic = bytes.Clone(event.EKPublic)
		own.Approval.MAC = bytes.Clone(event.Approval.MAC)
		own.Approval.Nonce = bytes.Clone(event.Approval.Nonce)
		if cfg := event.DeviceConfiguration; cfg != nil {
			c := *cfg
			c.EKPublicKey = bytes.Clone(cfg.EKPublicKey)
			c.EKDigest = bytes.Clone(cfg.EKDigest)
			c.Template = bytes.Clone(cfg.Template)
			own.DeviceConfiguration = &c
		}
		tellObserver(ctx, i, observer, own)
	}
}

// tellObserver calls observer and logs a panic with the observer's position
// in registration order, counted from 0.
func tellObserver(ctx context.Context, position int, observer ApprovalObserver, event ApprovalEvent) {
	defer func() {
		if p := recover(); p != nil {
			slog.ErrorContext(ctx, "endorsement approval observer panicked",
				slog.Int("observer", position),
				slog.String("tenant", event.Approval.Tenant),
				slog.Any("panic", p),
				slog.String("stack", string(debug.Stack())))
		}
	}()
	observer(ctx, event)
}
