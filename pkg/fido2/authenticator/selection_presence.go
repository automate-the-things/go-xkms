package authenticator

import (
	"context"
	"errors"
	"log/slog"
)

// PresenceOperationSelect is the UserPresenceRequest.Operation of
// authenticatorSelection (CTAP 2.1 §6.9).
const PresenceOperationSelect = "select"

// waitForSelectionPresence asks for user presence for a selection (Selection
// itself or the CTAP 2.0 zero-length pinUvAuthParam idiom) and maps the
// outcome to the CTAP 2.1 §6.9 errors: a decline is ErrUserPresenceDenied
// (CTAP2_ERR_OPERATION_DENIED), no answer within UserPresenceTimeout is
// ErrUserPresenceTimeout (CTAP2_ERR_USER_ACTION_TIMEOUT), and CTAPHID_CANCEL
// is context.Canceled (CTAP2_ERR_KEEPALIVE_CANCEL).
//
// An approved selection leaves nothing behind: the prompt carries no
// relying party, so the MakeCredential or GetAssertion that follows asks
// for presence again and shows its RP (CTAP 2.1 §6.9 does not let
// Selection stand in for a later presence check).
func (a *Authenticator) waitForSelectionPresence(ctx context.Context, rpID, rpName, userName, operation string) error {
	waitCtx := ctx
	if a.config.UserPresenceTimeout > 0 {
		var cancel context.CancelFunc
		waitCtx, cancel = context.WithTimeout(ctx, a.config.UserPresenceTimeout)
		defer cancel()
	}

	err := a.askUserPresence(waitCtx, rpID, rpName, userName, operation)
	switch {
	case err == nil && ctx.Err() == nil:
		return nil
	case err == nil, ctx.Err() != nil:
		// The host cancelled the command (CTAPHID_CANCEL).
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return ErrUserPresenceTimeout
	case errors.Is(err, ErrUserPresenceRequired):
		return ErrUserPresenceDenied
	default:
		return err
	}
}

// handleEmptyPinUvAuthParam answers the CTAP 2.0 selection idiom: a
// MakeCredential with a zero-length pinUvAuthParam (CTAP 2.1 §6.1.2 step 1).
// It waits for user presence first, then returns CTAP2_ERR_PIN_INVALID when
// a PIN is set and CTAP2_ERR_PIN_NOT_SET when not; it never succeeds and
// never returns a PIN error before the touch. The wait ends when ctx does.
func (a *Authenticator) handleEmptyPinUvAuthParam(ctx context.Context, rpID, rpName, userName string) error {
	if a.logger != nil {
		a.logger.Info("MakeCredential zero-length pinUvAuthParam: waiting for selection presence",
			slog.String("rp", rpID))
	}
	if err := a.waitForSelectionPresence(ctx, rpID, rpName, userName, "register"); err != nil {
		return err
	}
	if a.IsPINSet() {
		return ErrPINInvalid
	}
	return ErrPINNotSet
}
