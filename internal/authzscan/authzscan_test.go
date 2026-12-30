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

package authzscan

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// grpcSeams mirrors the gRPC transport's gate shape:
// authorize(ctx, resource, action, resourceID). The second seam exercises the
// FixedResource pinning capability against a wrapper that hard-codes its
// resource.
var grpcSeams = []Seam{
	{Method: "authorize", Args: 4, ResourceArg: 1, ActionArg: 2},
	{Method: "authorizePinned", Args: 3, ResourceArg: -1, ActionArg: 1, FixedResource: "ResourceAdmin"},
}

// writePkg materializes a single-file Go package in a temp dir and returns it.
func writePkg(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600))
	}
	return dir
}

func TestScan_ResolvesConstantsToWireValues(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"svc.go": `package svc

func (s *Service) GetKey() error {
	return s.authorize(ctx, auth.ResourceBackends, auth.ActionGet, "id")
}

func (s *Service) UpdateThing() error {
	return s.authorizePinned(ctx, auth.ActionUpdate, "thing")
}

// authorize is the seam itself; its arguments are parameters, so it must not
// be reported as a gate.
func (s *Service) authorize(ctx context.Context, resource, action, id string) error {
	return nil
}

func (s *Service) authorizePinned(ctx context.Context, action, id string) error {
	return s.authorize(ctx, auth.ResourceAdmin, action, id)
}
`,
		// A _test.go file must be ignored entirely.
		"svc_test.go": `package svc

func TestSomething() error {
	return s.authorize(ctx, "keys", "delete", "id")
}
`,
	})

	sites, err := Scan(dir, grpcSeams)
	require.NoError(t, err)
	require.Len(t, sites, 2)

	got := map[string]string{}
	for _, s := range sites {
		got[s.Key] = s.Pair()
		assert.NotEmpty(t, s.Pos, "every site must carry a source position")
	}
	assert.Equal(t, map[string]string{
		"GetKey":      auth.ResourceBackends + ":" + auth.ActionGet,
		"UpdateThing": auth.ResourceAdmin + ":" + auth.ActionUpdate,
	}, got)
}

func TestScan_DisambiguatesRepeatedGatesAndRecordsIndirection(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"routes.go": `package svc

func (s *Server) setupRoutes() {
	s.authorize(w, r, auth.ResourceBackends, operationForMethod(r.Method))
	s.authorize(w, r, auth.ResourceBackends, auth.ActionRotate)
	s.authorize(w, r, auth.ResourceBackends, dynamicAction)
}
`,
	})

	sites, err := Scan(dir, []Seam{{Method: "authorize", Args: 4, ResourceArg: 2, ActionArg: 3}})
	require.NoError(t, err)
	require.Len(t, sites, 3)

	assert.Equal(t, "setupRoutes#0", sites[0].Key)
	assert.Equal(t, auth.ResourceBackends+":<operationForMethod>", sites[0].Pair())
	assert.Equal(t, "setupRoutes#1", sites[1].Key)
	assert.Equal(t, auth.ResourceBackends+":"+auth.ActionRotate, sites[1].Pair())
	assert.Equal(t, "setupRoutes#2", sites[2].Key)
	assert.Equal(t, auth.ResourceBackends+":<dynamicAction>", sites[2].Pair())
}

func TestScan_RecordsEveryIndirectionShape(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"routes.go": `package svc

func (s *Server) gates() {
	// Selector on a package that is not pkg/auth.
	s.authorize(w, r, other.ResourceBackends, auth.ActionGet)
	// Call through a package selector.
	s.authorize(w, r, auth.ResourceBackends, other.ActionFor(r))
	// Call through a non-identifier function expression.
	s.authorize(w, r, auth.ResourceBackends, table[0](r))
	// An expression that is none of the above.
	s.authorize(w, r, auth.ResourceBackends, actions[0])
}
`,
	})

	sites, err := Scan(dir, []Seam{{Method: "authorize", Args: 4, ResourceArg: 2, ActionArg: 3}})
	require.NoError(t, err, "an indirection must be recorded, not rejected")
	require.Len(t, sites, 4)

	assert.Equal(t, "<ResourceBackends>:"+auth.ActionGet, sites[0].Pair(),
		"a selector outside pkg/auth must be marked as an indirection, not resolved")
	assert.Equal(t, auth.ResourceBackends+":<ActionFor>", sites[1].Pair())
	assert.Equal(t, auth.ResourceBackends+":<call>", sites[2].Pair())
	assert.Equal(t, auth.ResourceBackends+":<expr>", sites[3].Pair())
}

func TestScan_RejectsRawLiteral(t *testing.T) {
	for name, src := range map[string]string{
		"resource literal": `package svc

func (s *Service) GetKey() error {
	return s.authorize(ctx, "keys", auth.ActionGet, "id")
}
`,
		"action literal": `package svc

func (s *Service) GetKey() error {
	return s.authorize(ctx, auth.ResourceBackends, "get", "id")
}
`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := writePkg(t, map[string]string{"svc.go": src})

			sites, err := Scan(dir, grpcSeams)
			require.Error(t, err, "a raw literal at a gate must be rejected, not scanned")
			assert.Nil(t, sites)

			var rawErr *RawLiteralError
			require.True(t, errors.As(err, &rawErr), "want *RawLiteralError, got %T", err)
			assert.Contains(t, rawErr.Error(), "use the pkg/auth constant")
			assert.Contains(t, rawErr.Pos, "svc.go:")
		})
	}
}

func TestScan_RejectsUnknownConstant(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"svc.go": `package svc

func (s *Service) GetKey() error {
	return s.authorize(ctx, auth.ResourceInvented, auth.ActionGet, "id")
}
`,
	})

	sites, err := Scan(dir, grpcSeams)
	require.Error(t, err)
	assert.Nil(t, sites)

	var unknown *UnknownConstantError
	require.True(t, errors.As(err, &unknown), "want *UnknownConstantError, got %T", err)
	assert.Equal(t, "ResourceInvented", unknown.Name)
}

func TestScan_RejectsUnknownFixedResource(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"svc.go": `package svc

func (s *Service) UpdateThing() error {
	return s.authorizePinned(ctx, auth.ActionUpdate, "thing")
}
`,
	})

	sites, err := Scan(dir, []Seam{
		{Method: "authorizePinned", Args: 3, ResourceArg: -1, ActionArg: 1, FixedResource: "ResourceNotReal"},
	})
	require.Error(t, err, "a seam pinned to a constant this package does not know must fail")
	assert.Nil(t, sites)

	var unknown *UnknownConstantError
	require.True(t, errors.As(err, &unknown), "want *UnknownConstantError, got %T", err)
	assert.Equal(t, "ResourceNotReal", unknown.Name)
}

func TestScan_RejectsUnparseableSource(t *testing.T) {
	dir := writePkg(t, map[string]string{"broken.go": "package svc\n\nfunc (s *Service) Oops( {\n"})

	sites, err := Scan(dir, grpcSeams)
	require.Error(t, err)
	assert.Nil(t, sites)

	var parseErr *ParseError
	require.True(t, errors.As(err, &parseErr), "want *ParseError, got %T", err)
	assert.Contains(t, parseErr.File, "broken.go")
	assert.NotNil(t, parseErr.Unwrap())
}

func TestScan_RejectsMissingDirectory(t *testing.T) {
	sites, err := Scan(filepath.Join(t.TempDir(), "does-not-exist"), grpcSeams)
	require.Error(t, err)
	assert.Nil(t, sites)

	var parseErr *ParseError
	require.True(t, errors.As(err, &parseErr), "want *ParseError, got %T", err)
	assert.True(t, errors.Is(err, os.ErrNotExist), "the underlying os error must stay unwrappable")
}

func TestScan_IgnoresNonSeamCallsAndDeclarations(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"svc.go": `package svc

import "fmt"

type Service struct{}

var notAFunction = fmt.Sprintf("keys", "get")

func (s *Service) GetKey() error {
	// Wrong arity for the seam, so not a gate.
	s.authorize(ctx, auth.ResourceBackends)
	// A different method entirely.
	s.authenticate(ctx, auth.ResourceBackends, auth.ActionGet, "id")
	// Not a selector call.
	authorize(ctx, auth.ResourceBackends, auth.ActionGet, "id")
	return nil
}
`,
		"nobody.go": `package svc

func Declared() error
`,
	})

	sites, err := Scan(dir, grpcSeams)
	require.NoError(t, err)
	assert.Empty(t, sites)
}

func TestConstants_CoverTheCanonicalVocabulary(t *testing.T) {
	constants := Constants()

	// Spot-check that values come from pkg/auth rather than being retyped.
	assert.Equal(t, auth.ResourceBackends, constants["ResourceBackends"])
	assert.Equal(t, auth.ActionUnsealShare, constants["ActionUnsealShare"])
	assert.Equal(t, auth.ResourceTrustRoots, constants["ResourceTrustRoots"])

	// No name may map to an empty string: an empty resource or action would
	// authorize against a permission qrdb can never match.
	for name, value := range constants {
		assert.NotEmpty(t, value, "constant %q resolves to the empty string", name)
	}

	// Constants() must return an independent map so a caller cannot poison the
	// vocabulary for a later scan.
	constants["ResourceBackends"] = "poisoned"
	assert.Equal(t, auth.ResourceBackends, Constants()["ResourceBackends"])
}

func TestSite_Pair(t *testing.T) {
	assert.Equal(t, "keys:get", Site{Resource: "keys", Action: "get"}.Pair())
	assert.Equal(t, ":", Site{}.Pair(), "a zero Site must not pretend to be a valid pair")
}

func TestErrorMessages(t *testing.T) {
	assert.Contains(t, (&ParseError{File: "a.go", Err: errors.New("boom")}).Error(), "parse a.go: boom")
	assert.Contains(t, (&RawLiteralError{Pos: "a.go:1", Literal: `"keys"`}).Error(), `raw authorization literal "keys"`)
	assert.Contains(t, (&UnknownConstantError{Pos: "a.go:1", Name: "Nope"}).Error(), `unknown pkg/auth constant "Nope"`)
	assert.Contains(t, (&UnknownPermissionError{Pos: "a.go:1", Name: "Nope"}).Error(), `unknown qrdbsdk permission "Nope"`)
	assert.Contains(t, (&VarNotFoundError{Dir: "pkg/x", Name: "table"}).Error(), `pkg/x: variable "table" not found`)
	assert.Contains(t, (&MapEntryError{Pos: "a.go:1", Msg: "boom"}).Error(), "a.go:1: boom")
	assert.Contains(t, (&LabelArgError{Pos: "a.go:1", Index: 2}).Error(), "label argument index 2")
}

// restLikeSeams mirrors pkg/api/rest's route-table shape: a bare local
// closure call (not a method selector) whose literal HTTP method and path
// arguments build the Key instead of the enclosing function's name.
var restLikeSeams = []Seam{
	{Method: "perm", Args: 4, ResourceArg: 2, ActionArg: 3, Bare: true, LabelArgs: []int{0, 1}, LabelPrefix: "/api/v1"},
}

func TestScan_BareCallMatchesLocalClosure(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"routes.go": `package rest

func Routes() {
	perm := func(method, pattern, resource, action string) {}
	perm("GET", "/backends", auth.ResourceBackends, auth.ActionList)
	perm("POST", "/keys", auth.ResourceBackends, auth.ActionCreate)
}
`,
	})

	sites, err := Scan(dir, restLikeSeams)
	require.NoError(t, err)
	require.Len(t, sites, 2)

	got := map[string]string{}
	for _, s := range sites {
		got[s.Key] = s.Pair()
	}
	assert.Equal(t, map[string]string{
		"GET /api/v1/backends": auth.ResourceBackends + ":" + auth.ActionList,
		"POST /api/v1/keys":    auth.ResourceBackends + ":" + auth.ActionCreate,
	}, got)
}

// permissionSeams mirrors the ACME admin WrapPermission helper: one whole
// qrdbsdk permission constant, then the handler that labels the site.
var permissionSeams = []Seam{
	{Method: "Wrap", Args: 3, ResourceArg: 0, ActionArg: 1, LabelArgs: []int{2}},
	{Method: "WrapPermission", Args: 2, ResourceArg: 0, Permission: true, LabelArgs: []int{1}},
}

func TestScan_PermissionSeamSplitsQRDBConstant(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"routes.go": `package admin

import qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

func RegisterRoutes() {
	r.Handle("", gate.WrapPermission(qrdbsdk.PermissionTenantsListCross, h.ListTenants))
	r.Handle("/{id}", gate.Wrap(auth.ResourceTrustRoots, auth.ActionRead, h.GetTrustRoot))
}
`,
	})

	sites, err := Scan(dir, permissionSeams)
	require.NoError(t, err)

	got := map[string]string{}
	for _, s := range sites {
		got[s.Key] = s.Pair()
	}
	assert.Equal(t, map[string]string{
		"ListTenants":  qrdbsdk.PermissionTenantsListCross.String(),
		"GetTrustRoot": auth.ResourceTrustRoots + ":" + auth.ActionRead,
	}, got)
}

// TestScan_PermissionSeamResolvesUnaliasedSDKImport proves an unaliased
// import of go-qrdb's SDK resolves through the package's declared name, sdk,
// not the import path's last element, go, which is no Go identifier.
func TestScan_PermissionSeamResolvesUnaliasedSDKImport(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"routes.go": `package admin

import "github.com/jeremyhahn/go-qrdb/sdk/go"

func RegisterRoutes() {
	r.Handle("", gate.WrapPermission(sdk.PermissionACMEEABCreate, h.CreateEAB))
}
`,
	})

	sites, err := Scan(dir, permissionSeams)
	require.NoError(t, err)
	require.Len(t, sites, 1)
	assert.Equal(t, "CreateEAB", sites[0].Key)
	assert.Equal(t, qrdbsdk.PermissionACMEEABCreate.String(), sites[0].Pair())
}

func TestScan_PermissionSeamRejectsUnvouchedArgument(t *testing.T) {
	for name, tc := range map[string]struct {
		arg     string
		wantRaw bool
	}{
		"raw literal":         {arg: `"tenants:list:cross"`, wantRaw: true},
		"unlisted constant":   {arg: "qrdbsdk.PermissionBackupCreate"},
		"other package":       {arg: "auth.ResourceTenants"},
		"non-selector":        {arg: "perm"},
		"computed permission": {arg: "qrdbsdk.Permission(name)"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writePkg(t, map[string]string{"routes.go": `package admin

import qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

func RegisterRoutes() {
	r.Handle("", gate.WrapPermission(` + tc.arg + `, h.ListTenants))
}
`})

			sites, err := Scan(dir, permissionSeams)
			require.Error(t, err, "a permission seam must only accept a listed qrdbsdk constant")
			assert.Nil(t, sites)

			if tc.wantRaw {
				var rawErr *RawLiteralError
				require.True(t, errors.As(err, &rawErr), "want *RawLiteralError, got %T", err)
				return
			}
			var permErr *UnknownPermissionError
			require.True(t, errors.As(err, &permErr), "want *UnknownPermissionError, got %T", err)
			assert.Contains(t, permErr.Pos, "routes.go:")
		})
	}
}

func TestPermissions_ResolveToRegisteredQRDBGrants(t *testing.T) {
	registered := map[qrdbsdk.Permission]bool{}
	for _, p := range qrdbsdk.AllPermissions() {
		registered[p] = true
	}
	for name, p := range Permissions() {
		assert.True(t, registered[p], "%s (%s) must be a registered qrdb permission", name, p)
	}
}

// TestScan_PermissionSeamResolvesXKMSOwnedPermission proves a permission seam
// accepts the whole permissions pkg/xkms declares (keys:update, which
// go-qrdb's registry lacks) as `xkms.<Name>`, and that those names are not
// registered go-qrdb grants (else the gate should name qrdbsdk's constant).
func TestScan_PermissionSeamResolvesXKMSOwnedPermission(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"routes.go": `package admin

import "github.com/jeremyhahn/go-xkms/pkg/xkms"

func RegisterRoutes() {
	r.Handle("/reseal", gate.WrapPermission(xkms.PermissionKeysUpdate, h.Reseal))
	r.Handle("/other", gate.WrapPermission(other.PermissionKeysUpdate, h.Other))
}
`,
	})
	_, err := Scan(dir, permissionSeams)
	var unknown *UnknownPermissionError
	require.ErrorAs(t, err, &unknown, "only the qrdbsdk and xkms selectors are vouched for")

	dir = writePkg(t, map[string]string{
		"routes.go": `package admin

import "github.com/jeremyhahn/go-xkms/pkg/xkms"

func RegisterRoutes() {
	r.Handle("/reseal", gate.WrapPermission(xkms.PermissionKeysUpdate, h.Reseal))
}
`,
	})
	sites, err := Scan(dir, permissionSeams)
	require.NoError(t, err)
	require.Len(t, sites, 1)
	assert.Equal(t, "keys:update", sites[0].Pair())

	registered := map[qrdbsdk.Permission]bool{}
	for _, p := range qrdbsdk.AllPermissions() {
		registered[p] = true
	}
	for name, p := range xkmsPermissions() {
		assert.False(t, registered[p], "%s (%s) is a go-qrdb grant: name qrdbsdk's constant", name, p)
	}
}

// TestScan_PermissionSeamResolvesSelectorThroughImports proves a permission
// seam resolves a selector's package through the file's imports (the import
// path, not the local name): a local variable named xkms or qrdbsdk, a name
// the file never imports, or a vouched-for name bound to another import path
// supplies no permission, and an aliased import of go-qrdb's SDK does.
func TestScan_PermissionSeamResolvesSelectorThroughImports(t *testing.T) {
	const (
		qrdbImport = `import qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"` + "\n\n"
		xkmsImport = `import "github.com/jeremyhahn/go-xkms/pkg/xkms"` + "\n\n"
	)
	for name, src := range map[string]string{
		"local xkms variable, no import": `func RegisterRoutes() {
	xkms := struct{ PermissionKeysUpdate string }{PermissionKeysUpdate: "keys:update"}
	r.Handle("/reseal", gate.WrapPermission(xkms.PermissionKeysUpdate, h.Reseal))
}
`,
		"local xkms variable shadows the import": xkmsImport + `func RegisterRoutes() {
	xkms := struct{ PermissionKeysUpdate string }{PermissionKeysUpdate: "keys:update"}
	r.Handle("/reseal", gate.WrapPermission(xkms.PermissionKeysUpdate, h.Reseal))
}
`,
		"local qrdbsdk variable shadows the import": qrdbImport + `func RegisterRoutes() {
	var qrdbsdk struct{ PermissionUsersCreate string }
	r.Handle("/users", gate.WrapPermission(qrdbsdk.PermissionUsersCreate, h.CreateUser))
}
`,
		"qrdbsdk parameter shadows the import": qrdbImport + `func RegisterRoutes(qrdbsdk perms) {
	r.Handle("/users", gate.WrapPermission(qrdbsdk.PermissionUsersCreate, h.CreateUser))
}
`,
		"qrdbsdk not imported": `func RegisterRoutes() {
	r.Handle("/users", gate.WrapPermission(qrdbsdk.PermissionUsersCreate, h.CreateUser))
}
`,
		"qrdbsdk bound to another path": `import qrdbsdk "example.com/fake/sdk"

func RegisterRoutes() {
	r.Handle("/users", gate.WrapPermission(qrdbsdk.PermissionUsersCreate, h.CreateUser))
}
`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := writePkg(t, map[string]string{"routes.go": "package admin\n\n" + src})
			sites, err := Scan(dir, permissionSeams)
			var unknown *UnknownPermissionError
			require.ErrorAs(t, err, &unknown, "only an imported go-qrdb SDK or pkg/xkms selector is vouched for")
			assert.Nil(t, sites)
		})
	}

	dir := writePkg(t, map[string]string{"routes.go": `package admin

import q "github.com/jeremyhahn/go-qrdb/sdk/go"

func RegisterRoutes() {
	r.Handle("/users", gate.WrapPermission(q.PermissionUsersCreate, h.CreateUser))
}
`})
	sites, err := Scan(dir, permissionSeams)
	require.NoError(t, err, "an aliased import of go-qrdb's SDK resolves by its path")
	require.Len(t, sites, 1)
	assert.Equal(t, string(qrdbsdk.PermissionUsersCreate), sites[0].Pair())
}

// TestScan_PermissionSeamShadowingIsLexical proves a local name shadows an
// import only where it is in scope: a callback parameter or a sibling
// block's variable named like the import leaves a selector outside that
// scope resolving through the import, a selector inside the scope is still
// refused, and a := whose right-hand side names the import still reads the
// import.
func TestScan_PermissionSeamShadowingIsLexical(t *testing.T) {
	const header = "package admin\n\nimport \"github.com/jeremyhahn/go-qrdb/sdk/go\"\n\n"
	for name, src := range map[string]string{
		"callback parameter": `func RegisterRoutes() {
	each(func(sdk string) { _ = sdk })
	r.Handle("/users", gate.WrapPermission(sdk.PermissionUsersCreate, h.CreateUser))
}
`,
		"sibling block variable": `func RegisterRoutes() {
	{
		sdk := 1
		_ = sdk
	}
	if sdk := lookup(); sdk != nil {
		_ = sdk
	}
	r.Handle("/users", gate.WrapPermission(sdk.PermissionUsersCreate, h.CreateUser))
}
`,
		"declared after the call": `func RegisterRoutes() {
	r.Handle("/users", gate.WrapPermission(sdk.PermissionUsersCreate, h.CreateUser))
	sdk := 1
	_ = sdk
}
`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := writePkg(t, map[string]string{"routes.go": header + src})
			sites, err := Scan(dir, permissionSeams)
			require.NoError(t, err, "a local sdk out of scope at the selector leaves the import usable")
			require.Len(t, sites, 1)
			assert.Equal(t, string(qrdbsdk.PermissionUsersCreate), sites[0].Pair())
		})
	}

	for name, src := range map[string]string{
		"inside the callback": `func RegisterRoutes() {
	each(func(sdk perms) {
		r.Handle("/users", gate.WrapPermission(sdk.PermissionUsersCreate, h.CreateUser))
	})
}
`,
		"inside the block": `func RegisterRoutes() {
	{
		var sdk perms
		r.Handle("/users", gate.WrapPermission(sdk.PermissionUsersCreate, h.CreateUser))
	}
}
`,
		"if init variable": `func RegisterRoutes() {
	if sdk := lookup(); sdk != nil {
		r.Handle("/users", gate.WrapPermission(sdk.PermissionUsersCreate, h.CreateUser))
	}
}
`,
		"range variable": `func RegisterRoutes() {
	for _, sdk := range all {
		r.Handle("/users", gate.WrapPermission(sdk.PermissionUsersCreate, h.CreateUser))
	}
}
`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := writePkg(t, map[string]string{"routes.go": header + src})
			sites, err := Scan(dir, permissionSeams)
			var unknown *UnknownPermissionError
			require.ErrorAs(t, err, &unknown, "a local sdk in scope at the selector shadows the import")
			assert.Nil(t, sites)
		})
	}
}

// TestScanMap_PermissionRegistrationNeedsTheSDKImport proves ScanMap resolves
// a permission registration's selector through the file's imports too.
func TestScanMap_PermissionRegistrationNeedsTheSDKImport(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"server.go": `package mcp

var rpcMethods = map[string]rpcMethod{
	"user.create": handlePermission(qrdbsdk.PermissionUsersCreate, (*Server).handleCreateUser),
}
`,
	})
	sites, err := ScanMap(dir, "rpcMethods", "handle", "handlePermission")
	var unknown *UnknownPermissionError
	require.ErrorAs(t, err, &unknown, "an unimported qrdbsdk name supplies no permission")
	assert.Nil(t, sites)
}

func TestScan_NonBareSeamIgnoresIdentifierCall(t *testing.T) {
	// grpcSeams' "authorize" seam does not set Bare, so a bare identifier
	// call of the same name and arity must not be treated as a gate — only
	// x.authorize(...) may. This is the regression the Bare field exists to
	// opt out of by default: without it, every package's existing seams
	// would start matching an unrelated free function of the same name.
	dir := writePkg(t, map[string]string{
		"svc.go": `package svc

func (s *Service) GetKey() error {
	return authorize(ctx, auth.ResourceBackends, auth.ActionGet, "id")
}
`,
	})

	sites, err := Scan(dir, grpcSeams)
	require.NoError(t, err, "a bare identifier call must not match a seam that does not opt into Bare")
	assert.Empty(t, sites)
}

func TestScan_LabelArgsRejectsUnresolvableArgument(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"routes.go": `package rest

func Routes() {
	perm := func(method, pattern, resource, action string) {}
	perm(methodVar, "/backends", auth.ResourceBackends, auth.ActionList)
}
`,
	})

	sites, err := Scan(dir, restLikeSeams)
	require.Error(t, err, "a label argument that is neither a literal nor a selector must be rejected")
	assert.Nil(t, sites)

	var labelErr *LabelArgError
	require.True(t, errors.As(err, &labelErr), "want *LabelArgError, got %T", err)
	assert.Equal(t, 0, labelErr.Index)
}

func TestScanMap_ResolvesRegistrationCallsAndSkipsPublicEntries(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"server.go": `package mcp

var rpcMethods = map[string]rpcMethod{
	"health":    handlePublic((*Server).handleHealth),
	"xkms.sign": handle(auth.ResourceBackends, auth.ActionSign, (*Server).handleSign),
	"xkms.get":  handle(auth.ResourceBackends, auth.ActionGet, (*Server).handleGet),
}
`,
	})

	sites, err := ScanMap(dir, "rpcMethods", "handle", "")
	require.NoError(t, err)
	require.Len(t, sites, 2, "the handlePublic entry registers no permission")

	got := map[string]string{}
	for _, s := range sites {
		got[s.Key] = s.Pair()
		assert.NotEmpty(t, s.Pos)
	}
	assert.Equal(t, map[string]string{
		"xkms.sign": auth.ResourceBackends + ":" + auth.ActionSign,
		"xkms.get":  auth.ResourceBackends + ":" + auth.ActionGet,
	}, got)
}

func TestScanMap_RejectsRawLiteralArgument(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"server.go": `package mcp

var rpcMethods = map[string]rpcMethod{
	"xkms.sign": handle(auth.ResourceBackends, "sign", (*Server).handleSign),
}
`,
	})

	sites, err := ScanMap(dir, "rpcMethods", "handle", "")
	require.Error(t, err, "a raw literal action in the table must be rejected, not scanned")
	assert.Nil(t, sites)

	var rawErr *RawLiteralError
	require.True(t, errors.As(err, &rawErr), "want *RawLiteralError, got %T", err)
}

func TestScanMap_ResolvesPermissionRegistrationCalls(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"server.go": `package mcp

import qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

var rpcMethods = map[string]rpcMethod{
	"health":      handlePublic((*Server).handleHealth),
	"xkms.sign":   handle(auth.ResourceBackends, auth.ActionSign, (*Server).handleSign),
	"user.create": handlePermission(qrdbsdk.PermissionUsersCreate, (*Server).handleCreateUser),
}
`,
	})

	sites, err := ScanMap(dir, "rpcMethods", "handle", "handlePermission")
	require.NoError(t, err)

	got := map[string]string{}
	for _, s := range sites {
		got[s.Key] = s.Pair()
	}
	assert.Equal(t, map[string]string{
		"xkms.sign":   auth.ResourceBackends + ":" + auth.ActionSign,
		"user.create": string(qrdbsdk.PermissionUsersCreate),
	}, got, "a permission registration resolves to the go-qrdb constant's pair")
}

func TestScanMap_RejectsUnknownOrLiteralPermission(t *testing.T) {
	for name, arg := range map[string]string{
		"raw literal":      `"users:create"`,
		"unknown constant": `qrdbsdk.PermissionNoSuchThing`,
		"local constant":   `auth.ResourceBackends`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := writePkg(t, map[string]string{
				"server.go": `package mcp

import qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

var rpcMethods = map[string]rpcMethod{
	"user.create": handlePermission(` + arg + `, (*Server).handleCreateUser),
}
`,
			})

			sites, err := ScanMap(dir, "rpcMethods", "handle", "handlePermission")
			require.Error(t, err, "a permission registration must name a known qrdbsdk constant")
			assert.Nil(t, sites)
		})
	}
}

func TestScanMap_RejectsEntriesThatAreNotRegistrationCalls(t *testing.T) {
	tests := map[string]string{
		"composite literal value": `"xkms.sign": {auth.ResourceBackends, auth.ActionSign},`,
		"call without an action":  `"xkms.sign": handle(auth.ResourceBackends),`,
	}
	for name, entry := range tests {
		t.Run(name, func(t *testing.T) {
			dir := writePkg(t, map[string]string{
				"server.go": "package mcp\n\nvar rpcMethods = map[string]rpcMethod{\n\t" + entry + "\n}\n",
			})

			sites, err := ScanMap(dir, "rpcMethods", "handle", "")
			require.Error(t, err)
			assert.Nil(t, sites)

			var entryErr *MapEntryError
			require.True(t, errors.As(err, &entryErr), "want *MapEntryError, got %T", err)
			assert.NotEmpty(t, entryErr.Pos)
		})
	}
}

func TestScanMap_ReturnsVarNotFoundErrorWhenVariableIsAbsent(t *testing.T) {
	dir := writePkg(t, map[string]string{
		"server.go": `package mcp

var somethingElse = 1
`,
	})

	sites, err := ScanMap(dir, "rpcMethods", "handle", "")
	require.Error(t, err)
	assert.Nil(t, sites)

	var notFound *VarNotFoundError
	require.True(t, errors.As(err, &notFound), "want *VarNotFoundError, got %T", err)
	assert.Equal(t, "rpcMethods", notFound.Name)
}

func TestMapSite_Pair(t *testing.T) {
	assert.Equal(t, "keys:get", MapSite{Resource: "keys", Action: "get"}.Pair())
	assert.Equal(t, ":", MapSite{}.Pair(), "a zero MapSite must not pretend to be a valid pair")
}

// The scanner's exported functions are its callers' API: Scan and ScanMap
// find the gates, Permissions and Constants are the vocabulary they resolve
// against. Lookup tables behind them, such as xkmsPermissions, stay
// unexported.
func TestExportedFunctions_AreTheScannerAPI(t *testing.T) {
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	fset := token.NewFileSet()
	var exported []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.IsExported() {
				exported = append(exported, fn.Name.Name)
			}
		}
	}
	sort.Strings(exported)
	assert.Equal(t, []string{"Constants", "Permissions", "Scan", "ScanMap"}, exported)
}
