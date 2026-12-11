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

package pairingproto_test

import (
	"reflect"
	"testing"

	pkg "github.com/jeremyhahn/go-xkms/pkg/pairingproto"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// TestXkeyAliases_AreIdenticalToPkg asserts that each alias xkey reaches
// through the SDK is the go-xkms symbol itself, not a copy.
func TestXkeyAliases_AreIdenticalToPkg(t *testing.T) {
	ints := map[string][2]int64{
		"AttestChannelBindingSize": {int64(pairingproto.AttestChannelBindingSize), int64(pkg.AttestChannelBindingSize)},
		"AttestProtocolV1":         {int64(pairingproto.AttestProtocolV1), int64(pkg.AttestProtocolV1)},
		"AttestStaticKeySize":      {int64(pairingproto.AttestStaticKeySize), int64(pkg.AttestStaticKeySize)},
		"ErrorCodeUserCancelled":   {int64(pairingproto.ErrorCodeUserCancelled), int64(pkg.ErrorCodeUserCancelled)},
		"FlagFirstFragment":        {int64(pairingproto.FlagFirstFragment), int64(pkg.FlagFirstFragment)},
		"FlagLastFragment":         {int64(pairingproto.FlagLastFragment), int64(pkg.FlagLastFragment)},
		"FragmentHeaderSize":       {int64(pairingproto.FragmentHeaderSize), int64(pkg.FragmentHeaderSize)},
	}
	for name, v := range ints {
		if v[0] != v[1] {
			t.Errorf("pairingproto.%s = %d, want %d", name, v[0], v[1])
		}
	}

	errs := map[string][2]error{
		"ErrAttestGenesisChallenge": {pairingproto.ErrAttestGenesisChallenge, pkg.ErrAttestGenesisChallenge},
		"ErrAttestSignatureInvalid": {pairingproto.ErrAttestSignatureInvalid, pkg.ErrAttestSignatureInvalid},
		"ErrAttestSignatureMissing": {pairingproto.ErrAttestSignatureMissing, pkg.ErrAttestSignatureMissing},
	}
	for name, v := range errs {
		if v[0] != v[1] {
			t.Errorf("pairingproto.%s is not pkg.%s", name, name)
		}
	}

	funcs := map[string][2]any{
		"ComputeAttestChannelBinding": {pairingproto.ComputeAttestChannelBinding, pkg.ComputeAttestChannelBinding},
		"IsLocalMethod":               {pairingproto.IsLocalMethod, pkg.IsLocalMethod},
	}
	for name, v := range funcs {
		if reflect.ValueOf(v[0]).Pointer() != reflect.ValueOf(v[1]).Pointer() {
			t.Errorf("pairingproto.%s is not pkg.%s", name, name)
		}
	}

	if pairingproto.PIVSlotAuthentication != pkg.PIVSlotAuthentication {
		t.Errorf("pairingproto.PIVSlotAuthentication = %q, want %q", pairingproto.PIVSlotAuthentication, pkg.PIVSlotAuthentication)
	}

	if reflect.TypeOf(pairingproto.RemoteListBackupsParams{}) != reflect.TypeOf(pkg.RemoteListBackupsParams{}) {
		t.Error("pairingproto.RemoteListBackupsParams is not pkg.RemoteListBackupsParams")
	}
}
