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

package authenticator

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// pinKeyDeriver derives the key a PIN protects, together with the record that
// says how it was derived.
type pinKeyDeriver interface {
	NewKeyParams() (*kdf.PasswordKeyParams, error)
	DeriveKeyFromParams(password []byte, params *kdf.PasswordKeyParams) ([]byte, error)
}

// pinHasher derives the Storage Master Key and the User Master Key. It picks
// Argon2id outside FIPS mode and PBKDF2 inside it, at the costs pkg/crypto/kdf
// pins. It is a variable only so that this package's test binary can lower the
// cost of a derivation.
var pinHasher pinKeyDeriver = kdf.NewFIPSAwareHasher()

// The PINs whose records derivePINKey names in an error.
const (
	soPINName   = "SO PIN"
	userPINName = "user PIN"
)

// derivePINKey derives the key that the PIN called name protects, as the stored
// record params names it. A record that is missing, or that the hasher refuses
// in this mode, is an error of its own: the PIN is set, and it must never look
// as if it were not.
func derivePINKey(name string, pin []byte, params *kdf.PasswordKeyParams) ([]byte, error) {
	if params == nil {
		return nil, &errs.Wrapped{
			Msg: "authenticator: the stored " + name + " names no key derivation; it has an earlier layout, " +
				"so remove the stored authenticator state and set the PIN again",
			Err: ErrInvalidWrappedData,
		}
	}
	key, err := pinHasher.DeriveKeyFromParams(pin, params)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "authenticator: cannot derive the " + name + "'s key from its record", Err: err}
	}
	return key, nil
}

// checkPINRecord reports whether a key can be derived from the stored record of
// the PIN called name. The hasher checks a record before it looks at the
// password, so an empty one gets that answer without deriving anything.
func checkPINRecord(name string, params *kdf.PasswordKeyParams) error {
	if _, err := derivePINKey(name, nil, params); !errors.Is(err, kdf.ErrHasherInvalidPassword) {
		return err
	}
	return nil
}

// checkPINRecords checks the record of every PIN that protects a key in state.
func checkPINRecords(state *AuthenticatorState) error {
	if m := state.SOPINManager; m != nil && m.IsSet {
		if err := checkPINRecord(soPINName, m.derivation); err != nil {
			return err
		}
	}
	if len(state.WrappedCMKUser) > 0 || state.userPINDerivation != nil {
		return checkPINRecord(userPINName, state.userPINDerivation)
	}
	return nil
}

// newPINKeyWrapper creates the wrapper for a key that protects another and was
// derived from a PIN. The record of that derivation is authenticated with what
// the key wraps, so a record that was changed does not unwrap it.
func newPINKeyWrapper(key []byte, params *kdf.PasswordKeyParams) (*AESGCMKeyWrapper, error) {
	wrapper, err := NewAESGCMKeyWrapper(key)
	if err != nil {
		return nil, err
	}
	if wrapper.additionalData, err = json.Marshal(params); err != nil {
		return nil, ErrSerializationFailed
	}
	return wrapper, nil
}

// clonePINRecord returns a copy of params that shares no memory with it.
func clonePINRecord(params *kdf.PasswordKeyParams) *kdf.PasswordKeyParams {
	if params == nil {
		return nil
	}
	clone := *params
	clone.Salt = bytes.Clone(params.Salt)
	return &clone
}
