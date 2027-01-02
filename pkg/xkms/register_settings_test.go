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

package xkms

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// FactoryConfigs holds, for each built-in factory this test binary was built
// with, the function that turns a settings map into the backend's
// configuration. The tests that need pkg/config, which imports this package,
// read it from outside.
var FactoryConfigs = map[BackendType]func(map[string]interface{}) (interface{}, error){
	BackendSoftware: func(c map[string]interface{}) (interface{}, error) { return softwareFactoryConfig(c) },
	BackendPKCS8:    func(c map[string]interface{}) (interface{}, error) { return pkcs8FactoryConfig(c) },
	BackendTPM2: func(c map[string]interface{}) (interface{}, error) {
		own, _, err := tpm2FactoryConfig(c)
		return own, err
	},
}

// testSecret seals value as a host does for a secret setting.
func testSecret(t *testing.T, value string) *types.SecretValue {
	t.Helper()
	secret, err := types.NewLiteralSecretValue(context.Background(), []byte(value))
	require.NoError(t, err)
	return secret
}

func TestSettingsReader_WholeNumbers(t *testing.T) {
	for _, v := range []interface{}{7, int64(7), uint(7), uint32(7), uint64(7), float64(7), json.Number("7")} {
		r := readSettings(map[string]interface{}{"n": v}, "test")
		require.Equal(t, 7, r.count("n"), "%T", v)
		require.NoError(t, r.err, "%T", v)
	}
	for _, v := range []interface{}{"7", true, 7.5, math.NaN(), math.Inf(1), 1e300, uint64(math.MaxUint64), json.Number("7.5"), []int{7}} {
		r := readSettings(map[string]interface{}{"n": v}, "test")
		require.Zero(t, r.count("n"), "%T %v", v, v)
		require.ErrorIs(t, r.err, ErrInvalidBackendConfigValue, "%T %v", v, v)
		require.ErrorContains(t, r.err, "test: n must be a whole number")
	}
	for _, v := range []interface{}{-1, int64(math.MaxUint32) + 1} {
		r := readSettings(map[string]interface{}{"n": v}, "test")
		require.Zero(t, r.integer("n", 0, math.MaxUint32))
		require.ErrorIs(t, r.err, ErrInvalidBackendConfigValue)
	}
}

// TestSettingsReader_JSONNumberSpellings proves a json.Number is read by its
// value, not its spelling, and exactly: nothing is rounded to a float64, and an
// exponent of any size is answered at once.
func TestSettingsReader_JSONNumberSpellings(t *testing.T) {
	for text, want := range map[json.Number]int64{
		"2": 2, "2.0": 2, "2e0": 2, "2E+0": 2, "20e-1": 2, "0.02e2": 2, "-2.00": -2, "1200": 1200, "1.2e3": 1200,
		"0": 0, "-0.0": 0, "0e1000000000": 0, "0e-99999999999999999999": 0,
		"9007199254740993":         9007199254740993,
		"9007199254740993.0":       9007199254740993,
		"9223372036854775807":      math.MaxInt64,
		"9.223372036854775807e18":  math.MaxInt64,
		"9223372036854775807.0":    math.MaxInt64,
		"-9223372036854775808":     math.MinInt64,
		"-92233720368547758080e-1": math.MinInt64,
	} {
		r := readSettings(map[string]interface{}{"n": text}, "test")
		require.Equal(t, want, r.integer("n", math.MinInt64, math.MaxInt64), text)
		require.NoError(t, r.err, text)
	}
	for _, text := range []json.Number{
		"2.5", "25e-1", "1e-1", "0.1", "9223372036854775808", "-9223372036854775809", "9223372036854775808.0", "1e19",
		"1e1000000000", "-1e1000000000", "1e-1000000000", "1e99999999999999999999", "1e-99999999999999999999",
		"", " 2", "2 ", "+2", "02", "0x2", "true", "\"2\"", "NaN",
	} {
		r := readSettings(map[string]interface{}{"n": text}, "test")
		require.Zero(t, r.integer("n", math.MinInt64, math.MaxInt64), "%q", text)
		require.ErrorIs(t, r.err, ErrInvalidBackendConfigValue, "%q", text)
	}
}

func TestSettingsReader_Lists(t *testing.T) {
	r := readSettings(map[string]interface{}{
		"texts": []string{"a"}, "decoded": []interface{}{"a", "b"},
		"set": pkgtpm2.PCRSet{1}, "uints": []uint{2}, "pcrs": []interface{}{7, float64(11)}, "unset": pkgtpm2.PCRSet(nil),
	}, "test")
	require.Equal(t, []string{"a"}, r.texts("texts"))
	require.Equal(t, []string{"a", "b"}, r.texts("decoded"))
	require.Equal(t, pkgtpm2.PCRSet{1}, r.pcrs("set"))
	require.Equal(t, pkgtpm2.PCRSet{2}, r.pcrs("uints"))
	require.Equal(t, pkgtpm2.PCRSet{7, 11}, r.pcrs("pcrs"))
	require.Nil(t, r.pcrs("unset"))
	require.Nil(t, r.texts("absent"))
	require.NoError(t, r.err)

	for _, v := range []interface{}{"a", []interface{}{"a", 1}} {
		r := readSettings(map[string]interface{}{"l": v}, "test")
		require.Nil(t, r.texts("l"))
		require.ErrorIs(t, r.err, ErrInvalidBackendConfigValue)
	}
	for _, v := range []interface{}{7, []interface{}{"7"}, []interface{}{-1}} {
		r := readSettings(map[string]interface{}{"l": v}, "test")
		require.Nil(t, r.pcrs("l"))
		require.ErrorIs(t, r.err, ErrInvalidBackendConfigValue)
	}
	for want, v := range map[error]interface{}{
		pkgtpm2.ErrPlatformPCRSetEmpty:   []interface{}{},
		pkgtpm2.ErrPlatformPCRDuplicate:  []interface{}{7, 7},
		pkgtpm2.ErrPlatformPCROutOfRange: []interface{}{24},
	} {
		r := readSettings(map[string]interface{}{"l": v}, "test")
		require.Nil(t, r.pcrs("l"))
		require.ErrorIs(t, r.err, want)
	}
}

// TestSettingsReader_Secrets proves a secret comes only from a secret value,
// and that a reference nobody resolved is an error, not an empty secret.
func TestSettingsReader_Secrets(t *testing.T) {
	secret := testSecret(t, "sealed")
	r := readSettings(map[string]interface{}{"s": secret, "null": nil, "unset": (*types.SecretValue)(nil)}, "test")
	require.Same(t, secret, r.secret("s"))
	require.Equal(t, "sealed", r.secretText("s"))
	require.Nil(t, r.secret("null"))
	require.Empty(t, r.secretText("unset"))
	require.NoError(t, r.err)

	r = readSettings(map[string]interface{}{"s": "in the clear"}, "test")
	require.Empty(t, r.secretText("s"))
	require.ErrorIs(t, r.err, ErrInvalidBackendConfigValue)
	require.ErrorContains(t, r.err, "test: s must be a *types.SecretValue, got string")
	require.False(t, strings.Contains(r.err.Error(), "in the clear"))

	r = readSettings(map[string]interface{}{"s": &types.SecretValue{Raw: "env://NOT_RESOLVED"}}, "test")
	require.Empty(t, r.secretText("s"))
	var unresolved *types.SecretReferenceUnresolvedError
	require.ErrorAs(t, r.err, &unresolved)
	require.ErrorContains(t, r.err, "test: s")
}

func TestHostObject_RefusesNilAndWrongType(t *testing.T) {
	for name, v := range map[string]interface{}{"nil": nil, "nil pointer": (*types.SecretValue)(nil), "wrong type": "x"} {
		r := readSettings(map[string]interface{}{"o": v}, "test")
		_, ok := hostObject[*types.SecretValue](r, "o")
		require.False(t, ok, name)
		require.ErrorIs(t, r.err, ErrInvalidBackendConfigValue, name)
		require.ErrorContains(t, r.err, "test: o", name)
	}
	r := readSettings(nil, "test")
	_, ok := hostObject[storage.Backend](r, "o")
	require.False(t, ok)
	require.NoError(t, r.err)
}

// TestWithoutSealCredentialName proves only the names an xkmsd block has and a
// null are taken out, and the caller's map stays as it was.
func TestWithoutSealCredentialName(t *testing.T) {
	for _, name := range []interface{}{nil, "", "instance", "preseal"} {
		config := map[string]interface{}{"credential_source": name, "region": "r"}
		require.Equal(t, map[string]interface{}{"region": "r"}, withoutSealCredentialName(config))
		require.Equal(t, name, config["credential_source"])
	}
	for _, v := range []interface{}{"other", 1, (*types.SecretValue)(nil)} {
		config := map[string]interface{}{"credential_source": v}
		require.Equal(t, config, withoutSealCredentialName(config))
	}
}
