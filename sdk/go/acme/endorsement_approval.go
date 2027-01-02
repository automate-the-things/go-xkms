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

package trustedca

// This file re-exports what a host needs to be asked, and told, when an admin
// approves a device's endorsement request: the hooks, and the tenant admin
// handlers whose approve route calls them.

import (
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
)

// ACMEEndorsementApprovalHooks holds a host's approval hooks and observers.
// Register them with RegisterHook and RegisterObserver, and hand it to
// ACMETenantHandlers.WithEndorsementApprovalHooks.
type ACMEEndorsementApprovalHooks = endorsement.ApprovalHooks

// NewACMEEndorsementApprovalHooks returns an ACMEEndorsementApprovalHooks
// that holds none.
var NewACMEEndorsementApprovalHooks = endorsement.NewApprovalHooks

// ACMEEndorsementApprovalHook is asked before an approval is stored: nil
// allows it, ACMEDenyEndorsementApproval denies it, and any other error
// refuses it as a failed hook.
type ACMEEndorsementApprovalHook = endorsement.ApprovalHook

// ACMEEndorsementApprovalHookRequest is what a hook is asked about: the
// device's request with its EK, the approver and the basis.
type ACMEEndorsementApprovalHookRequest = endorsement.ApprovalHookRequest

// ACMEDenyEndorsementApproval is the error a hook denies an approval with.
// The admin is shown its reason.
var ACMEDenyEndorsementApproval = endorsement.DenyApproval

// ACMEEndorsementApprovalObserver is told of an approval after it is stored.
type ACMEEndorsementApprovalObserver = endorsement.ApprovalObserver

// ACMEEndorsementApprovalEvent is a stored approval, which names the
// approver, with the device's EK and the configuration held for it.
type ACMEEndorsementApprovalEvent = endorsement.ApprovalEvent

// ACMEEndorsementApprovalDeniedError is a hook's deny. It unwraps to
// ACMEErrEndorsementApprovalDenied.
type ACMEEndorsementApprovalDeniedError = endorsement.ApprovalDeniedError

// ACMEEndorsementApprovalHookError reports a hook that failed; it unwraps to
// the hook's error.
type ACMEEndorsementApprovalHookError = endorsement.ApprovalHookError

var (
	// ACMEErrEndorsementApprovalDenied is matched by a hook's deny.
	ACMEErrEndorsementApprovalDenied = endorsement.ErrApprovalDenied

	// ACMEErrNilEndorsementApprovalHook is returned when a nil hook or
	// observer is registered.
	ACMEErrNilEndorsementApprovalHook = endorsement.ErrNilApprovalHook
)

// ACMEEndorsementRequest is the endorsement request a device shows.
type ACMEEndorsementRequest = endorsement.Request

// ACMEEndorser is the approving admin and the tenant they approve for.
type ACMEEndorser = endorsement.Endorser

// ACMEEndorsementApproval is an admin's approval of an endorsement request.
type ACMEEndorsementApproval = endorsement.Approval

// ACMEEndorsementBasis is how the approver vouches for the device.
type ACMEEndorsementBasis = endorsement.Basis

const (
	// ACMEEndorsementBasisEndorsed is the approver's own endorsement.
	ACMEEndorsementBasisEndorsed = endorsement.BasisEndorsed

	// ACMEEndorsementBasisTOFU is an EK accepted trust-on-first-use.
	ACMEEndorsementBasisTOFU = endorsement.BasisTOFU
)

// ACMEDeviceConfiguration is the configuration a tenant holds for a device.
type ACMEDeviceConfiguration = deviceconfig.DeviceConfiguration

// ACMETenantHandlers serves the tenant admin routes, the endorsement approve
// route among them.
type ACMETenantHandlers = admin.TenantHandlers

// ACMETenantService is the tenant administration ACMETenantHandlers serves.
type ACMETenantService = admin.TenantService

// NewACMETenantHandlers returns the tenant admin handlers over a service.
var NewACMETenantHandlers = admin.NewTenantHandlers

// ACMEEndorsementApprovalStore keeps the approvals endorse-01 finalize takes.
type ACMEEndorsementApprovalStore = endorsement.ApprovalStore

// NewACMEEndorsementApprovalStore returns the approval store over a go-qrdb
// DAO factory.
var NewACMEEndorsementApprovalStore = endorsement.NewApprovalStore

// ACMEAdminPermissionGate authorizes each admin route against its go-qrdb
// permission.
type ACMEAdminPermissionGate = admin.PermissionGate

// NewACMEAdminPermissionGate returns a gate over a go-qrdb authorizer.
var NewACMEAdminPermissionGate = admin.NewPermissionGate

// ACMEAdminUser is the authenticated caller of an admin route. A host's
// authentication middleware puts it in the request context under
// ACMEAdminUserContextKey; its UserID is the approver an approval names.
type ACMEAdminUser = admin.AuthenticatedUser

// ACMEAdminUserContextKey is the request context key of the *ACMEAdminUser.
const ACMEAdminUserContextKey = admin.ContextKeyUser
