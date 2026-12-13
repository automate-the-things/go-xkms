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

package authenticator

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if COSEAlgES384 != authenticator.COSEAlgES384 ||
		ClientDataHashSize != authenticator.ClientDataHashSize ||
		CmdGetAssertion != authenticator.CmdGetAssertion ||
		CmdMakeCredential != authenticator.CmdMakeCredential ||
		VendorCmdSetSOPIN != authenticator.VendorCmdSetSOPIN {
		t.Error("a CTAP constant differs from pkg/fido2/authenticator")
	}
	tys := map[string][2]reflect.Type{
		"AuditLogger":        {reflect.TypeFor[AuditLogger](), reflect.TypeFor[authenticator.AuditLogger]()},
		"AuthenticatorState": {reflect.TypeFor[AuthenticatorState](), reflect.TypeFor[authenticator.AuthenticatorState]()},
		"AutoGrantHandler":   {reflect.TypeFor[AutoGrantHandler](), reflect.TypeFor[authenticator.AutoGrantHandler]()},
		"InteractiveHandler": {reflect.TypeFor[InteractiveHandler](), reflect.TypeFor[authenticator.InteractiveHandler]()},
		"MemoryStorage":      {reflect.TypeFor[MemoryStorage](), reflect.TypeFor[authenticator.MemoryStorage]()},
	}
	for name, ty := range tys {
		if ty[0] != ty[1] {
			t.Errorf("%s is not pkg/fido2/authenticator.%s", name, name)
		}
	}
	funcs := map[string][2]any{
		"DefaultConfig":         {DefaultConfig, authenticator.DefaultConfig},
		"NewAuthenticatorState": {NewAuthenticatorState, authenticator.NewAuthenticatorState},
	}
	for name, f := range funcs {
		if reflect.ValueOf(f[0]).Pointer() != reflect.ValueOf(f[1]).Pointer() {
			t.Errorf("%s is not pkg/fido2/authenticator.%s", name, name)
		}
	}
	errs := map[string][2]error{
		"ErrAttestationCertNotIssuedForKey": {ErrAttestationCertNotIssuedForKey, authenticator.ErrAttestationCertNotIssuedForKey},
		"ErrConfigInvalidVendorCmd":         {ErrConfigInvalidVendorCmd, authenticator.ErrConfigInvalidVendorCmd},
		"ErrInvalidParameter":               {ErrInvalidParameter, authenticator.ErrInvalidParameter},
		"ErrKeyManagerLocked":               {ErrKeyManagerLocked, authenticator.ErrKeyManagerLocked},
		"ErrKeyManagerNoAttestKey":          {ErrKeyManagerNoAttestKey, authenticator.ErrKeyManagerNoAttestKey},
		"ErrNilStorage":                     {ErrNilStorage, authenticator.ErrNilStorage},
		"ErrPINPolicyViolation":             {ErrPINPolicyViolation, authenticator.ErrPINPolicyViolation},
		"ErrRPPolicyInvalidRPID":            {ErrRPPolicyInvalidRPID, authenticator.ErrRPPolicyInvalidRPID},
		"ErrRPPolicyNotFound":               {ErrRPPolicyNotFound, authenticator.ErrRPPolicyNotFound},
		"ErrSOPINInvalid":                   {ErrSOPINInvalid, authenticator.ErrSOPINInvalid},
		"ErrSOPINPolicyViolation":           {ErrSOPINPolicyViolation, authenticator.ErrSOPINPolicyViolation},
		"ErrUserVerificationDenied":         {ErrUserVerificationDenied, authenticator.ErrUserVerificationDenied},
	}
	for name, e := range errs {
		if e[0] != e[1] {
			t.Errorf("%s is not pkg/fido2/authenticator.%s", name, name)
		}
	}
}
