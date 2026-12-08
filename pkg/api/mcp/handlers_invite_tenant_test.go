package mcp

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestMapInviteError_TenantNotServedIsForbidden: a valid invitation outside
// the relying party's tenant is refused as REST refuses it (403), not
// reported as an internal failure.
func TestMapInviteError_TenantNotServedIsForbidden(t *testing.T) {
	err := mapInviteError(fmt.Errorf("begin: %w", xkms.ErrInviteTenantNotServed))
	var opErr *KeyOpError
	if !errors.As(err, &opErr) {
		t.Fatalf("mapInviteError = %T, want *KeyOpError", err)
	}
	if opErr.Code != ErrCodeForbidden {
		t.Fatalf("code = %d, want ErrCodeForbidden (%d)", opErr.Code, ErrCodeForbidden)
	}
}
