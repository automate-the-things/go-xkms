//go:build codec_json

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

package handlers

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/tenantca"
)

// The tenant status gate is wiring, not a public API: no SPEC row lists a
// tenant status callback type or error, so tenant_status.go exports nothing.
func TestTenantStatus_ExportsNothing(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "tenant_status.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	var exported []string
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			switch sp := spec.(type) {
			case *ast.TypeSpec:
				if sp.Name.IsExported() {
					exported = append(exported, sp.Name.Name)
				}
			case *ast.ValueSpec:
				for _, n := range sp.Names {
					if n.IsExported() {
						exported = append(exported, n.Name)
					}
				}
			}
		}
	}
	require.Empty(t, exported, "tenant_status.go must not grow the exported surface")
}

// Review finding 17: the status check is not a public Params field. xkmsd
// installs it through the in-module tenantca hook, which only an ACME REST
// service takes.
func TestTenantStatus_NotAParamsField(t *testing.T) {
	params := reflect.TypeOf(Params{})
	for i := 0; i < params.NumField(); i++ {
		require.NotEqual(t, "TenantStatus", params.Field(i).Name, "the tenant status check is wiring, not a Params field")
	}

	service := &RestService{logger: slog.New(slog.DiscardHandler)}
	require.True(t, tenantca.InstallStatus(service, func(context.Context, string) (bool, error) { return false, nil }))
	require.Error(t, service.checkTenantOperational(context.Background(), "tenant-1"), "the installed check gates the tenant")

	require.False(t, tenantca.InstallStatus(struct{}{}, func(context.Context, string) (bool, error) { return true, nil }))
	require.False(t, tenantca.InstallStatus(service, nil))
}
