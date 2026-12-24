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
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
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
	builds := errorCodeConstantsByBuild(t, ".")
	require.NotEmpty(t, builds)

	// Every build configuration (every combination of the package's build
	// tags) is checked: a constant under a tag collides with the constants
	// compiled beside it, and across builds a code keeps one meaning, so a
	// name never takes another number, nor a number another name, under a
	// build tag.
	assert.Empty(t, errorCodeConflictsIn(t, "."))
	for build, codes := range builds {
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
	}, errorCodeConstantsByBuild(t, "."))
}

// TestErrorCodeScan_SeesFileNameConstraints proves the duplicate scan
// reads a file whose build constraint is its name (_linux.go, _darwin.go,
// _windows_amd64.go) only in the builds that name enables: a code such
// files give different numbers is reported, not hidden behind one of them.
func TestErrorCodeScan_SeesFileNameConstraints(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"codes_darwin.go":        "package fixture\n\nconst ErrorCodeFixtureA = -32901\n",
		"codes_linux.go":         "package fixture\n\nconst ErrorCodeFixtureA = -32900\n",
		"codes_windows_amd64.go": "package fixture\n\nconst ErrorCodeFixtureB = -32900\n",
		"linux.go":               "package fixture\n\nconst ErrorCodeFixtureC = -32902\n",
	}
	for name, src := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600))
	}
	t.Chdir(dir)

	builds := errorCodeConstantsByBuild(t, ".")
	assert.Equal(t, map[string]int64{"ErrorCodeFixtureC": -32902}, builds[""])
	assert.Equal(t, map[string]int64{"ErrorCodeFixtureA": -32900, "ErrorCodeFixtureC": -32902}, builds["linux"])
	assert.Equal(t, map[string]int64{"ErrorCodeFixtureA": -32901, "ErrorCodeFixtureC": -32902}, builds["darwin"])
	assert.Equal(t, map[string]int64{"ErrorCodeFixtureB": -32900, "ErrorCodeFixtureC": -32902}, builds["windows,amd64"])
	assert.Equal(t, map[string]int64{"ErrorCodeFixtureC": -32902}, builds["windows"])

	conflicts := errorCodeConflicts(builds)
	assert.Contains(t, conflicts, "ErrorCodeFixtureA has numbers [-32901 -32900] across builds")
	assert.Contains(t, conflicts, "error code -32900 means [ErrorCodeFixtureA ErrorCodeFixtureB] across builds")
}

// TestErrorCodeScan_PlatformFilesNeverBuildTogether proves the scan builds
// one GOOS and one GOARCH at a time: files for two platforms that define the
// same name with the same number pass, as Go never builds both, while the
// same files with different numbers still fail.
func TestErrorCodeScan_PlatformFilesNeverBuildTogether(t *testing.T) {
	write := func(t *testing.T, files map[string]string) {
		t.Helper()
		dir := t.TempDir()
		for name, src := range files {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600))
		}
		t.Chdir(dir)
	}

	t.Run("same number", func(t *testing.T) {
		write(t, map[string]string{
			"codes_linux.go":   "package fixture\n\nconst ErrorCodeFixtureA = -32900\n",
			"codes_windows.go": "package fixture\n\nconst ErrorCodeFixtureA = -32900\n",
			"codes_amd64.go":   "package fixture\n\nconst ErrorCodeFixtureB = -32901\n",
			"codes_arm64.go":   "package fixture\n\nconst ErrorCodeFixtureB = -32901\n",
		})
		builds, redeclared := errorCodeScan(t, ".")
		assert.Empty(t, redeclared)
		assert.Empty(t, errorCodeConflicts(builds))
		assert.NotContains(t, builds, "linux,windows")
		assert.NotContains(t, builds, "amd64,arm64")
		assert.Equal(t, map[string]int64{"ErrorCodeFixtureA": -32900, "ErrorCodeFixtureB": -32901}, builds["windows,arm64"])
	})

	t.Run("different numbers", func(t *testing.T) {
		write(t, map[string]string{
			"codes_linux.go":   "package fixture\n\nconst ErrorCodeFixtureA = -32900\n",
			"codes_windows.go": "package fixture\n\nconst ErrorCodeFixtureA = -32902\n",
		})
		builds, redeclared := errorCodeScan(t, ".")
		assert.Empty(t, redeclared)
		assert.Contains(t, errorCodeConflicts(builds), "ErrorCodeFixtureA has numbers [-32902 -32900] across builds")
	})

	t.Run("implied OS", func(t *testing.T) {
		write(t, map[string]string{
			"codes_linux.go":   "package fixture\n\nconst ErrorCodeFixtureA = -32900\n",
			"codes_android.go": "package fixture\n\nconst ErrorCodeFixtureA = -32900\n",
		})
		_, redeclared := errorCodeScan(t, ".")
		assert.Equal(t, []string{`build "android": ErrorCodeFixtureA is declared 2 times`}, redeclared)
	})
}

func TestErrorCodeScan_SeesPlusBuildConstraints(t *testing.T) {
	fixture := func(t *testing.T, files map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		for name, src := range files {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600))
		}
		return dir
	}

	t.Run("a pair that never builds together", func(t *testing.T) {
		dir := fixture(t, map[string]string{
			"codes_a.go": "// +build linux\n\npackage fixture\n\nconst ErrorCodeFixtureA = -32900\n",
			"codes_b.go": "// +build !linux\n\npackage fixture\n\nconst ErrorCodeFixtureA = -32900\n",
		})
		builds := errorCodeConstantsByBuild(t, dir)
		assert.Equal(t, map[string]int64{"ErrorCodeFixtureA": -32900}, builds[""])
		assert.Equal(t, map[string]int64{"ErrorCodeFixtureA": -32900}, builds["linux"])
		assert.Empty(t, errorCodeConflictsIn(t, dir))
	})

	t.Run("a pair that builds together", func(t *testing.T) {
		dir := fixture(t, map[string]string{
			"codes_a.go": "// +build linux\n\npackage fixture\n\nconst ErrorCodeFixtureA = -32900\n",
			"codes_b.go": "package fixture\n\nconst ErrorCodeFixtureA = -32900\n",
		})
		assert.Equal(t, []string{
			"build \"linux\": ErrorCodeFixtureA is declared 2 times",
		}, errorCodeConflictsIn(t, dir))
	})

	t.Run("a pair that never builds together with two numbers", func(t *testing.T) {
		dir := fixture(t, map[string]string{
			"codes_a.go": "// +build linux\n\npackage fixture\n\nconst ErrorCodeFixtureA = -32900\n",
			"codes_b.go": "// +build !linux\n\npackage fixture\n\nconst ErrorCodeFixtureA = -32901\n",
		})
		assert.Equal(t, []string{
			"ErrorCodeFixtureA has numbers [-32901 -32900] across builds",
		}, errorCodeConflictsIn(t, dir))
	})

	t.Run("+build lines are ANDed", func(t *testing.T) {
		dir := fixture(t, map[string]string{
			"codes_a.go": "// +build linux\n// +build amd64\n\npackage fixture\n\nconst ErrorCodeFixtureA = -32900\n",
			"codes_b.go": "// +build !linux !amd64\n\npackage fixture\n\nconst ErrorCodeFixtureA = -32900\n",
		})
		builds := errorCodeConstantsByBuild(t, dir)
		assert.Equal(t, map[string]int64{"ErrorCodeFixtureA": -32900}, builds["linux"])
		assert.Equal(t, map[string]int64{"ErrorCodeFixtureA": -32900}, builds["linux,amd64"])
		assert.Empty(t, errorCodeConflictsIn(t, dir))
	})

	t.Run("a //go:build line wins over +build lines", func(t *testing.T) {
		dir := fixture(t, map[string]string{
			"codes_a.go": "//go:build linux\n// +build windows\n\npackage fixture\n\nconst ErrorCodeFixtureA = -32900\n",
		})
		builds := errorCodeConstantsByBuild(t, dir)
		assert.Empty(t, builds[""])
		assert.Equal(t, map[string]int64{"ErrorCodeFixtureA": -32900}, builds["linux"])
		assert.NotContains(t, builds, "windows")
	})
}

// TestErrorCodeScan_RefusesBuildDependentMeaning proves the duplicate scan
// holds the wire meaning of a code fixed across builds that never compile
// together: a name with another number under a build tag, or a number with
// another name under it, is a conflict, as a duplicate within one build is.
func TestErrorCodeScan_RefusesBuildDependentMeaning(t *testing.T) {
	cases := []struct {
		name   string
		builds map[string]map[string]int64
		want   []string
	}{
		{
			name: "same codes in every build",
			builds: map[string]map[string]int64{
				"":    {"ErrorCodeFixtureA": -32900},
				"usb": {"ErrorCodeFixtureA": -32900, "ErrorCodeFixtureB": -32901},
			},
		},
		{
			name: "a name with another number under a tag",
			builds: map[string]map[string]int64{
				"":    {"ErrorCodeFixtureA": -32901},
				"usb": {"ErrorCodeFixtureA": -32900},
			},
			want: []string{
				"ErrorCodeFixtureA has numbers [-32901 -32900] across builds",
			},
		},
		{
			name: "a number with another name under a tag",
			builds: map[string]map[string]int64{
				"":    {"ErrorCodeFixtureA": -32900},
				"usb": {"ErrorCodeFixtureB": -32900},
			},
			want: []string{
				"error code -32900 means [ErrorCodeFixtureA ErrorCodeFixtureB] across builds",
			},
		},
		{
			name: "a duplicate within one build",
			builds: map[string]map[string]int64{
				"": {"ErrorCodeFixtureA": -32900, "ErrorCodeFixtureB": -32900},
			},
			want: []string{
				"build \"\": error code -32900 is claimed by [ErrorCodeFixtureA ErrorCodeFixtureB]",
				"error code -32900 means [ErrorCodeFixtureA ErrorCodeFixtureB] across builds",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ElementsMatch(t, tc.want, errorCodeConflicts(tc.builds))
		})
	}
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

	codes := errorCodeConstantsByBuild(t, ".")[""]
	assert.Equal(t, map[string]int64{
		"ErrorCodeFixtureA": -32900,
		"ErrorCodeFixtureB": -32900,
		"ErrorCodeFixtureC": -32901,
		"ErrorCodeFixtureD": -32910,
		"ErrorCodeFixtureE": -32911,
	}, codes)
}

// A constant whose value depends on the size of int collides on a 32-bit
// target even when no file of the package is architecture-specific.
func TestErrorCodeScan_SeesIntSizes(t *testing.T) {
	dir := t.TempDir()
	src := `package fixture

const (
	ErrorCodeFixturePINLocked = -32065
	ErrorCodeFixtureNext      = -32065 - int(^uint(0)>>63)
)
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "fixture.go"), []byte(src), 0o600))
	t.Chdir(dir)

	builds := errorCodeConstantsByBuild(t, ".")
	assert.Equal(t, map[string]int64{"ErrorCodeFixturePINLocked": -32065, "ErrorCodeFixtureNext": -32066}, builds[""])
	assert.Equal(t, map[string]int64{"ErrorCodeFixturePINLocked": -32065, "ErrorCodeFixtureNext": -32065}, builds["32-bit"])
	assert.Contains(t, errorCodeConflicts(builds), `build "32-bit": error code -32065 is claimed by [ErrorCodeFixtureNext ErrorCodeFixturePINLocked]`)

	// A file for a named 32-bit architecture is sized for it.
	require.NoError(t, os.Rename(filepath.Join(dir, "fixture.go"), filepath.Join(dir, "fixture_386.go")))
	builds = errorCodeConstantsByBuild(t, ".")
	assert.Equal(t, map[string]int64{"ErrorCodeFixturePINLocked": -32065, "ErrorCodeFixtureNext": -32065}, builds["386"])
	assert.Contains(t, errorCodeConflicts(builds), `build "386": error code -32065 is claimed by [ErrorCodeFixtureNext ErrorCodeFixturePINLocked]`)
}

// The phone's embedded xkmsd runs the same vault and returns its refusals,
// so the code range table never names the desktop alone as the peer that
// raises a vault code.
func TestErrorCodeTable_VaultCodesRaisedByBothPeers(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "password-vault", "architecture.md"))
	require.NoError(t, err)
	vault := []int64{
		ErrorCodeVaultNotInitialized, ErrorCodeVaultCredentialRejected, ErrorCodeVaultInvalidCredential,
		ErrorCodeVaultFactorNotFound, ErrorCodeVaultLastFactor, ErrorCodeVaultRecoveryFactor,
		ErrorCodeVaultPasskeyExists, ErrorCodeVaultKeyExists, ErrorCodeVaultRelyingPartyMismatch,
		ErrorCodeVaultPasskeyUnavailable, ErrorCodeVaultLocked,
	}
	owners := make(map[int64]string)
	for _, line := range strings.Split(string(doc), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 7 {
			continue
		}
		var start, end int64
		if _, err := fmt.Sscan(strings.TrimSpace(cells[1]), &start); err != nil {
			continue
		}
		if _, err := fmt.Sscan(strings.TrimSpace(cells[2]), &end); err != nil {
			continue
		}
		for code := end; code <= start; code++ {
			owners[code] = strings.TrimSpace(cells[3])
		}
	}
	for _, code := range vault {
		assert.Equal(t, "shared", owners[code], "owner of vault code %d", code)
	}
}

// errorCodeConstantsByBuild returns the ErrorCode constants declared in the
// package's non-test Go files for each build configuration (every
// combination of the tags their build constraints and their file names
// name), keyed by the enabled tags joined with commas.
// errorCodeConstantsByBuild returns, for every combination of the build tags
// the non-test Go files of dir name, the ErrorCode constants that build
// compiles, keyed by the comma-joined enabled tags.
func errorCodeConstantsByBuild(t *testing.T, dir string) map[string]map[string]int64 {
	t.Helper()
	builds, _ := errorCodeScan(t, dir)
	return builds
}

// errorCodeSource is a non-test file of the scanned package, with its build
// constraint (nil when it has none).
type errorCodeSource struct {
	file       *ast.File
	constraint constraint.Expr
}

// errorCodeScan returns what errorCodeConstantsByBuild returns, and the
// ErrorCode constants a build declares more than once: the type checker keeps
// one declaration of a redeclared name, so its map alone cannot show them.
func errorCodeScan(t *testing.T, dir string) (map[string]map[string]int64, []string) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	require.NoError(t, err)

	// Each non-test file with its build constraint (nil when it has none),
	// and every tag any constraint names.
	fset := token.NewFileSet()
	var sources []errorCodeSource
	tagSet := make(map[string]bool)
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		require.NoError(t, err)
		src := errorCodeSource{file: constDeclsOnly(file), constraint: fileNameConstraint(path)}
		if src.constraint != nil {
			src.constraint.Eval(func(tag string) bool { tagSet[tag] = true; return false })
		}
		// As go/build does: a //go:build line is the constraint, and only a
		// file without one is constrained by its +build lines, ANDed.
		var goBuild, plusBuild constraint.Expr
		for _, group := range file.Comments {
			if group.Pos() > file.Package {
				break
			}
			for _, c := range group.List {
				switch {
				case constraint.IsGoBuild(c.Text):
					expr, err := constraint.Parse(c.Text)
					require.NoError(t, err, "%s: build constraint", path)
					goBuild = expr
				case constraint.IsPlusBuild(c.Text):
					expr, err := constraint.Parse(c.Text)
					require.NoError(t, err, "%s: build constraint", path)
					if plusBuild != nil {
						expr = &constraint.AndExpr{X: plusBuild, Y: expr}
					}
					plusBuild = expr
				}
			}
		}
		expr := goBuild
		if expr == nil {
			expr = plusBuild
		}
		if expr != nil {
			if src.constraint != nil {
				expr = &constraint.AndExpr{X: src.constraint, Y: expr}
			}
			src.constraint = expr
			// Eval visits every tag of the expression.
			expr.Eval(func(tag string) bool { tagSet[tag] = true; return false })
		}
		sources = append(sources, src)
	}
	// A target has exactly one GOOS and one GOARCH, so the OS and
	// architecture tags are not combined freely: each build takes one OS
	// named in a constraint (or one named nowhere, "") and one architecture
	// likewise, with the OS tags it implies. The other tags combine freely.
	oses, arches, tags := []string{""}, []string{""}, []string(nil)
	for tag := range tagSet {
		switch {
		case knownOS[tag]:
			oses = append(oses, tag)
		case knownArch[tag]:
			arches = append(arches, tag)
		default:
			tags = append(tags, tag)
		}
	}
	sort.Strings(oses)
	sort.Strings(arches)
	sort.Strings(tags)
	require.LessOrEqual(t, len(tags), 10, "too many build tags to check every combination: %v", tags)

	builds := make(map[string]map[string]int64)
	var redeclared []string
	for _, goos := range oses {
		for _, goarch := range arches {
			for mask := 0; mask < 1<<len(tags); mask++ {
				enabled, names := targetTags(goos, goarch)
				for i, tag := range tags {
					if mask&(1<<i) != 0 {
						enabled[tag] = true
						names = append(names, tag)
					}
				}
				redeclared = append(redeclared, scanBuild(t, fset, sources, enabled, goarch, strings.Join(names, ","), builds)...)
			}
		}
	}
	sort.Strings(redeclared)
	return builds, redeclared
}

// impliedOS names the OS tag each GOOS also satisfies, as go/build does.
var impliedOS = map[string]string{"android": "linux", "illumos": "solaris", "ios": "darwin"}

// targetTags returns the tags a target with goos and goarch satisfies (an
// empty value names no tag) and its build's label parts.
func targetTags(goos, goarch string) (map[string]bool, []string) {
	enabled := make(map[string]bool)
	var names []string
	if goos != "" {
		enabled[goos] = true
		if implied, ok := impliedOS[goos]; ok {
			enabled[implied] = true
		}
		names = append(names, goos)
	}
	if goarch != "" {
		enabled[goarch] = true
		names = append(names, goarch)
	}
	return enabled, names
}

// scanBuild records in builds, under build, the ErrorCode constants of the
// sources whose constraint the enabled tags satisfy, and returns a line for
// each such constant declared more than once in that build.
func scanBuild(t *testing.T, fset *token.FileSet, sources []errorCodeSource, enabled map[string]bool, goarch, build string, builds map[string]map[string]int64) []string {
	t.Helper()
	var files []*ast.File
	declared := make(map[string]int)
	for _, src := range sources {
		if src.constraint != nil && !src.constraint.Eval(func(tag string) bool { return enabled[tag] }) {
			continue
		}
		files = append(files, src.file)
		for _, decl := range src.file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				for _, ident := range spec.(*ast.ValueSpec).Names {
					if strings.HasPrefix(ident.Name, "ErrorCode") {
						declared[ident.Name]++
					}
				}
			}
		}
	}
	// The type checker sizes int and uint for one architecture. A build
	// that names its architecture is sized for it; one that names none
	// builds for every architecture, so it is sized for a 32-bit and a
	// 64-bit target, and the 32-bit values are kept beside the 64-bit ones
	// when they differ, as their own build.
	sizes := []types.Sizes{types.SizesFor("gc", goarch)}
	if goarch == "" || sizes[0] == nil {
		sizes = []types.Sizes{types.SizesFor("gc", "amd64"), types.SizesFor("gc", "386")}
	}
	builds[build] = errorCodeConstants(t, fset, files, sizes[0])
	if len(sizes) > 1 {
		if codes := errorCodeConstants(t, fset, files, sizes[1]); !maps.Equal(codes, builds[build]) {
			builds[strings.TrimPrefix(build+",32-bit", ",")] = codes
		}
	}
	var redeclared []string
	for name, n := range declared {
		if n > 1 {
			redeclared = append(redeclared, fmt.Sprintf("build %q: %s is declared %d times", build, name, n))
		}
	}
	return redeclared
}

// knownOS and knownArch list the GOOS and GOARCH values a file name suffix
// can name, as go/build's syslist does.
var (
	knownOS = map[string]bool{
		"aix": true, "android": true, "darwin": true, "dragonfly": true,
		"freebsd": true, "hurd": true, "illumos": true, "ios": true,
		"js": true, "linux": true, "nacl": true, "netbsd": true,
		"openbsd": true, "plan9": true, "solaris": true, "wasip1": true,
		"windows": true, "zos": true,
	}
	knownArch = map[string]bool{
		"386": true, "amd64": true, "amd64p32": true, "arm": true,
		"armbe": true, "arm64": true, "arm64be": true, "loong64": true,
		"mips": true, "mipsle": true, "mips64": true, "mips64le": true,
		"mips64p32": true, "mips64p32le": true, "ppc": true, "ppc64": true,
		"ppc64le": true, "riscv": true, "riscv64": true, "s390": true,
		"s390x": true, "sparc": true, "sparc64": true, "wasm": true,
	}
)

// fileNameConstraint returns the build constraint a Go file's name implies
// (name_GOOS.go, name_GOARCH.go, name_GOOS_GOARCH.go), or nil when its
// name implies none.
func fileNameConstraint(path string) constraint.Expr {
	parts := strings.Split(strings.TrimSuffix(filepath.Base(path), ".go"), "_")
	n := len(parts)
	if n >= 3 && knownOS[parts[n-2]] && knownArch[parts[n-1]] {
		return &constraint.AndExpr{X: &constraint.TagExpr{Tag: parts[n-2]}, Y: &constraint.TagExpr{Tag: parts[n-1]}}
	}
	if n >= 2 && (knownOS[parts[n-1]] || knownArch[parts[n-1]]) {
		return &constraint.TagExpr{Tag: parts[n-1]}
	}
	return nil
}

// errorCodeConflicts returns, sorted, every way the ErrorCode constants of
// builds give a code more than one wire meaning: a number two names share
// within one build, a name with different numbers in different builds, and
// a number different builds give to different names. A code's meaning on
// the wire may not depend on the build tags a peer was compiled with.
func errorCodeConflicts(builds map[string]map[string]int64) []string {
	var conflicts []string
	numbersOf := make(map[string]map[int64]bool)
	namesOf := make(map[int64]map[string]bool)
	for build, codes := range builds {
		byNumber := make(map[int64][]string, len(codes))
		for name, number := range codes {
			byNumber[number] = append(byNumber[number], name)
			if numbersOf[name] == nil {
				numbersOf[name] = make(map[int64]bool)
			}
			numbersOf[name][number] = true
			if namesOf[number] == nil {
				namesOf[number] = make(map[string]bool)
			}
			namesOf[number][name] = true
		}
		for number, names := range byNumber {
			if len(names) > 1 {
				sort.Strings(names)
				conflicts = append(conflicts, fmt.Sprintf("build %q: error code %d is claimed by %v", build, number, names))
			}
		}
	}
	for name, numbers := range numbersOf {
		if len(numbers) > 1 {
			list := make([]int64, 0, len(numbers))
			for number := range numbers {
				list = append(list, number)
			}
			sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
			conflicts = append(conflicts, fmt.Sprintf("%s has numbers %v across builds", name, list))
		}
	}
	for number, names := range namesOf {
		if len(names) > 1 {
			list := make([]string, 0, len(names))
			for name := range names {
				list = append(list, name)
			}
			sort.Strings(list)
			conflicts = append(conflicts, fmt.Sprintf("error code %d means %v across builds", number, list))
		}
	}
	sort.Strings(conflicts)
	return conflicts
}

// errorCodeConflictsIn returns every error code conflict among the non-test
// Go files of dir, across all of their build configurations.
func errorCodeConflictsIn(t *testing.T, dir string) []string {
	t.Helper()
	builds, redeclared := errorCodeScan(t, dir)
	conflicts := append(errorCodeConflicts(builds), redeclared...)
	sort.Strings(conflicts)
	return conflicts
}

// errorCodeConstants type-checks the constant declarations of one build
// configuration and returns its ErrorCode constants, by name, with their
// values.
func errorCodeConstants(t *testing.T, fset *token.FileSet, files []*ast.File, sizes types.Sizes) map[string]int64 {
	t.Helper()
	// The type checker evaluates every constant as the compiler does: an
	// inherited value, iota, or another constant's name. Only the constant
	// declarations are checked, without imports, so a constant that needs
	// an import has no value; an ErrorCode constant without one fails below.
	conf := types.Config{Error: func(error) {}, Sizes: sizes}
	pkg, _ := conf.Check("errorcodes", fset, files, nil)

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
