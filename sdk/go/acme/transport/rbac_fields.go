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

package transport

import (
	"encoding/json"
	"fmt"
	"strings"
)

// adminRequestNames maps, per AdminService RPC, the JSON names the SDK admin
// client's request carries (shaped for xkmsd's REST routes) to the RPC
// message's field names. protojson reads neither "roleIDs" nor a bare "id",
// and xkmsd drops unknown fields, so without the mapping the roles and the ID
// of the user or role being updated are lost. The gRPC and MCP transports,
// which both carry AdminService messages, share it.
var adminRequestNames = map[string]map[string]string{
	"CreateTenantUser": {"roleIDs": "role_ids"},
	"UpdateTenantUser": {"id": "user_id", "roleIDs": "role_ids"},
	"UpdateTenantRole": {"id": "role_id"},
}

// rbacResponseNames maps the proto field names xkmsd answers the RBAC RPCs
// with to the JSON names the SDK's Role and User types read.
var rbacResponseNames = map[string]string{
	"tenant_id":  "tenantID",
	"role_ids":   "roleIDs",
	"created_at": "createdAt",
	"updated_at": "updatedAt",
	"has_more":   "hasMore",
}

// IsRBACRPC reports whether rpc is one of the AdminService tenant role or
// user RPCs, whose SDK types use REST's camelCase names.
func IsRBACRPC(rpc string) bool {
	return strings.HasSuffix(rpc, "TenantRole") || strings.HasSuffix(rpc, "TenantRoles") ||
		strings.HasSuffix(rpc, "TenantUser") || strings.HasSuffix(rpc, "TenantUsers")
}

// AdminRPCRequest returns req with its fields renamed to the AdminService
// RPC message's names; the request of an RPC without renames is returned
// unchanged.
func AdminRPCRequest(rpc string, req interface{}) (interface{}, error) {
	names, ok := adminRequestNames[rpc]
	if !ok {
		return req, nil
	}
	data, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("encode %s request: %w", rpc, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, fmt.Errorf("%s request is not a JSON object: %w", rpc, err)
	}
	for from, to := range names {
		if v, ok := fields[from]; ok {
			delete(fields, from)
			fields[to] = v
		}
	}
	return fields, nil
}

// RenameAdminResponse renames, in place, the proto field names of an RBAC
// RPC's decoded response to the names the SDK's Role and User types read.
// The response of any other RPC is left as is.
func RenameAdminResponse(rpc string, v interface{}) {
	if IsRBACRPC(rpc) {
		renameKeys(v, rbacResponseNames)
	}
}

// renameKeys renames, in place, every key of v's objects (at any depth)
// that names maps.
func renameKeys(v interface{}, names map[string]string) {
	switch val := v.(type) {
	case map[string]interface{}:
		for from, to := range names {
			if field, ok := val[from]; ok {
				delete(val, from)
				val[to] = field
			}
		}
		for _, field := range val {
			renameKeys(field, names)
		}
	case []interface{}:
		for _, item := range val {
			renameKeys(item, names)
		}
	}
}
