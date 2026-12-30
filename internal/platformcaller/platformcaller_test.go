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

package platformcaller

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

func TestIdentityIsPlatformScoped(t *testing.T) {
	id := Identity("xkmsctl")
	assert.Equal(t, "xkmsctl", id.Subject)
	assert.Equal(t, qrdbsdk.SystemTenantID, id.TenantID)
	assert.True(t, auth.IsCrossTenant(id))
}

func TestNewEmbeddedRefusesEmptySubject(t *testing.T) {
	_, err := NewEmbedded(nil, "")
	require.ErrorIs(t, err, errEmptySubject)
}

func TestNewEmbeddedRefusesNilService(t *testing.T) {
	_, err := NewEmbedded(nil, "xkmsctl")
	require.ErrorIs(t, err, embedded.ErrNilService)
}

// callerService records the identity a call reaches the service with.
type callerService struct {
	embedded.XKMSServicer
	identity *auth.Identity
}

func (c *callerService) Hash(ctx context.Context, _ *transport.HashRequest) (*transport.HashResponse, error) {
	c.identity = auth.GetIdentity(ctx)
	return &transport.HashResponse{}, nil
}

// TestNewEmbeddedCallsAsThePlatform proves a call with no identity runs as the
// system-tenant subject, and that an identity on the call's context is kept.
func TestNewEmbeddedCallsAsThePlatform(t *testing.T) {
	svc := &callerService{}
	client, err := NewEmbedded(svc, "xkmsctl")
	require.NoError(t, err)

	_, err = client.Hash(context.Background(), &transport.HashRequest{})
	require.NoError(t, err)
	assert.Equal(t, Identity("xkmsctl"), svc.identity)

	bound := &auth.Identity{Subject: "u", TenantID: "tenant-a"}
	_, err = client.Hash(auth.WithIdentity(context.Background(), bound), &transport.HashRequest{})
	require.NoError(t, err)
	assert.Equal(t, bound, svc.identity)
}

// TestEmbeddedExportsNoCaller proves the embedded transport exports no
// function or method that takes an identity, so an outside module cannot give
// it a default caller.
func TestEmbeddedExportsNoCaller(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "pkg", "api", "transport", "embedded", "*.go"))
	require.NoError(t, err)

	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !fn.Name.IsExported() {
				continue
			}
			checked++
			ast.Inspect(fn.Type.Params, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					assert.NotEqual(t, "Identity", sel.Sel.Name, "%s takes a caller identity", fn.Name.Name)
				}
				return true
			})
		}
	}
	require.NotZero(t, checked)
}
