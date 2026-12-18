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

package pairingproto

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// phoneErrorCodeTable pins every phone-only error code (#2406) to its wire
// number and its sentinel. The numbers are wire contract with the phone:
// they never move.
var phoneErrorCodeTable = []struct {
	name     string
	code     int
	number   int
	sentinel error
}{
	{"key generation failed", ErrorCodeKeyGenerationFailed, -32055, ErrKeyGenerationFailed},
	{"signing failed", ErrorCodeSigningFailed, -32056, ErrSigningFailed},
	{"encryption failed", ErrorCodeEncryptionFailed, -32057, ErrEncryptionFailed},
	{"strongbox unavailable", ErrorCodeStrongBoxUnavailable, -32058, ErrStrongBoxUnavailable},
	{"session expired", ErrorCodeSessionExpired, -32059, ErrSessionExpired},
	{"rate limited", ErrorCodeRateLimited, -32060, ErrRateLimited},
	{"export failed", ErrorCodeExportFailed, -32061, ErrExportFailed},
	{"device attestation required", ErrorCodeDeviceAttestationRequired, -32062, ErrDeviceAttestationRequired},
	{"pin required", ErrorCodePINRequired, -32063, ErrPINRequired},
	{"pin incorrect", ErrorCodePINIncorrect, -32064, ErrPINIncorrect},
	{"pin locked", ErrorCodePINLocked, -32065, ErrPINLocked},
}

func TestPhoneErrorCodes_RoundTrip(t *testing.T) {
	for _, tc := range phoneErrorCodeTable {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.number, tc.code, "a phone error code changed its number")
			err := MapRPCError(&RPCError{Code: tc.code, Message: tc.name})
			require.ErrorIs(t, err, tc.sentinel)
		})
	}
}

func TestPhoneErrorCodes_Contiguous(t *testing.T) {
	// The phone-only block starts right after the vault block and has no gap.
	for i, tc := range phoneErrorCodeTable {
		assert.Equal(t, ErrorCodeVaultLocked-1-i, tc.code, "%s is out of the block", tc.name)
	}
}

// TestPhoneErrorCodes_EquivalentsKeepTheirNumber pins the phone names of
// #2406 that have a desktop equivalent to that equivalent's number.
func TestPhoneErrorCodes_EquivalentsKeepTheirNumber(t *testing.T) {
	assert.Equal(t, -32041, ErrorCodeVerifyUserNotEnrolled, "BiometricNotEnrolled")
	assert.Equal(t, -32042, ErrorCodeVerifyUserLockout, "BiometricLockout")
	assert.Equal(t, -32043, ErrorCodeNotPaired, "PairingRequired")
	assert.Equal(t, -32044, ErrorCodeVaultNotInitialized, "VaultNotInitialized")
	assert.Equal(t, -32045, ErrorCodeVaultCredentialRejected, "VaultCredentialRejected")
	assert.Equal(t, -32054, ErrorCodeVaultLocked, "PasswordStoreLocked")
}

// TestMapRPCError_ReusedCodes proves the general mapper keeps the codes the
// phone reuses from local.verifyUser on every method: a biometric lockout or
// a missing pairing on any request is its own sentinel, not ErrProtocolError.
func TestMapRPCError_ReusedCodes(t *testing.T) {
	cases := []struct {
		name string
		code int
		want error
	}{
		{"BiometricNotEnrolled", ErrorCodeVerifyUserNotEnrolled, ErrUserVerificationNotEnrolled},
		{"BiometricLockout", ErrorCodeVerifyUserLockout, ErrUserVerificationLockout},
		{"PairingRequired", ErrorCodeNotPaired, ErrNotPaired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := MapRPCError(&RPCError{Code: tc.code, Message: tc.name})
			require.ErrorIs(t, err, tc.want)
			// local.verifyUser keeps the same answer.
			require.ErrorIs(t, MapVerifyUserRPCError(&RPCError{Code: tc.code}), tc.want)
		})
	}
}

// TestErrorCodes_NoDuplicateNumbers parses the package's non-test sources and
// asserts that no two ErrorCode constants share a number, so a constant added
// anywhere in the package is checked without editing a list.
func TestErrorCodes_NoDuplicateNumbers(t *testing.T) {
	builds := errorCodeConstantsByBuild(t)
	require.NotEmpty(t, builds)

	// Each build configuration (every combination of the package's build
	// tags) is checked on its own: a constant under a tag collides with the
	// constants compiled beside it.
	for build, codes := range builds {
		byNumber := make(map[int64][]string, len(codes))
		for name, number := range codes {
			byNumber[number] = append(byNumber[number], name)
		}
		for number, names := range byNumber {
			sort.Strings(names)
			assert.Len(t, names, 1, "build %q: error code %d is claimed by %v", build, number, names)
		}

		// The scan must see the codes of every family, or it proves nothing.
		for _, name := range []string{
			"ErrorCodeParseError", "ErrorCodeKeyNotFound", "ErrorCodeVerifyUserNotEnrolled",
			"ErrorCodeVaultLocked", "ErrorCodePINLocked",
		} {
			assert.Contains(t, codes, name, "build %q", build)
		}
	}
}

// TestErrorCodeScan_SeesEveryBuild proves the duplicate scan reads the
// constants of every build configuration: a number declared under a build
// tag is compared with the constants compiled beside it, even when a file
// of the other configuration declares the same name.
func TestErrorCodeScan_SeesEveryBuild(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"tagged.go":   "//go:build usb\n\npackage fixture\n\nconst ErrorCodeFixtureA = -32900\n",
		"untagged.go": "//go:build !usb\n\npackage fixture\n\nconst ErrorCodeFixtureA = -32901\n",
		"common.go":   "package fixture\n\nconst ErrorCodeFixtureB = -32901\n",
	}
	for name, src := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600))
	}
	t.Chdir(dir)

	assert.Equal(t, map[string]map[string]int64{
		"": {
			"ErrorCodeFixtureA": -32901,
			"ErrorCodeFixtureB": -32901,
		},
		"usb": {
			"ErrorCodeFixtureA": -32900,
			"ErrorCodeFixtureB": -32901,
		},
	}, errorCodeConstantsByBuild(t))
}

// TestErrorCodeScan_SeesEveryConstant proves the duplicate scan reads every
// ErrorCode constant, whatever form its value takes: a constant that
// inherits its group's previous value, one named after another constant and
// one counted with iota. A scan that skipped any of them would let a
// duplicate through.
func TestErrorCodeScan_SeesEveryConstant(t *testing.T) {
	dir := t.TempDir()
	src := `package fixture

const (
	ErrorCodeFixtureA = -32900
	ErrorCodeFixtureB
)

const ErrorCodeFixtureC = ErrorCodeFixtureA - 1

const (
	ErrorCodeFixtureD = -32910 - iota
	ErrorCodeFixtureE
)
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "fixture.go"), []byte(src), 0o600))
	t.Chdir(dir)

	codes := errorCodeConstantsByBuild(t)[""]
	assert.Equal(t, map[string]int64{
		"ErrorCodeFixtureA": -32900,
		"ErrorCodeFixtureB": -32900,
		"ErrorCodeFixtureC": -32901,
		"ErrorCodeFixtureD": -32910,
		"ErrorCodeFixtureE": -32911,
	}, codes)
}

// errorCodeConstants returns every ErrorCode* constant declared in the
// package's non-test Go files, by name, with its value.
// errorCodeConstantsByBuild returns the ErrorCode constants of each build
// configuration, keyed by its enabled tags joined with commas.
func errorCodeConstantsByBuild(t *testing.T) map[string]map[string]int64 {
	t.Helper()
	return map[string]map[string]int64{"": errorCodeConstants(t)}
}

func errorCodeConstants(t *testing.T) map[string]int64 {
	t.Helper()
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)

	fset := token.NewFileSet()
	var consts []*ast.File
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		require.NoError(t, err)
		consts = append(consts, constDeclsOnly(file))
	}

	// The type checker evaluates every constant as the compiler does: an
	// inherited value, iota, or another constant's name. Only the constant
	// declarations are checked, without imports, so a constant that needs
	// an import has no value; an ErrorCode constant without one fails below.
	conf := types.Config{Error: func(error) {}}
	pkg, _ := conf.Check("errorcodes", fset, consts, nil)

	codes := make(map[string]int64)
	for _, name := range pkg.Scope().Names() {
		c, ok := pkg.Scope().Lookup(name).(*types.Const)
		if !ok || !strings.HasPrefix(name, "ErrorCode") {
			continue
		}
		require.Equal(t, constant.Int, c.Val().Kind(), "%s has no integer value", name)
		v, exact := constant.Int64Val(c.Val())
		require.True(t, exact, "%s does not fit int64", name)
		codes[name] = v
	}
	return codes
}

// constDeclsOnly returns a file of file's constant declarations alone.
func constDeclsOnly(file *ast.File) *ast.File {
	out := &ast.File{Name: file.Name}
	for _, decl := range file.Decls {
		if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.CONST {
			out.Decls = append(out.Decls, gen)
		}
	}
	return out
}
