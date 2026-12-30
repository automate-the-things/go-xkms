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

package mcp

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"strings"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	// Registers the AdminService descriptors adminMethod resolves.
	_ "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	apitransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport/internal/adminfields"
)

// The ACME admin plane over MCP is the unified listener's MCP session: go-qrdb
// derives one tool per AdminService RPC from the gRPC service xkmsd
// registers, named after the RPC's full method with "/" and "." replaced by
// "_" (trustedca_admin_v1_AdminService_<Rpc>), whose arguments object and
// text result are the RPC's request and response in protojson, and which
// go-qrdb authorizes by the RPC's permission option. adminRequest calls
// those tools through pkg/mcptool's client and
// converts each side through the RPC's proto messages, as xkmsd's gRPC codec
// does (pkg/acme/api/server/codec.go): request fields the proto lacks are
// dropped and the response carries proto field names, the names the SDK admin
// types decode.

var (
	adminRequestDecoder  = protojson.UnmarshalOptions{DiscardUnknown: true}
	adminResponseDecoder = protojson.UnmarshalOptions{DiscardUnknown: true}
	adminResponseEncoder = protojson.MarshalOptions{UseProtoNames: true}
)

// adminWireCodes maps the go-qrdb MCP error classification a failing admin
// tool result carries to the SDK's error codes.
var adminWireCodes = map[qrdbsdk.MCPCode]errors.ErrorCode{
	qrdbsdk.MCPCodeCanceled:           errors.CodeCanceled,
	qrdbsdk.MCPCodeInvalidArgument:    errors.CodeInvalidInput,
	qrdbsdk.MCPCodeDeadlineExceeded:   errors.CodeTimeout,
	qrdbsdk.MCPCodeNotFound:           errors.CodeNotFound,
	qrdbsdk.MCPCodeAlreadyExists:      errors.CodeAlreadyExists,
	qrdbsdk.MCPCodePermissionDenied:   errors.CodeForbidden,
	qrdbsdk.MCPCodeResourceExhausted:  errors.CodeResourceExhausted,
	qrdbsdk.MCPCodeFailedPrecondition: errors.CodePreconditionFailed,
	qrdbsdk.MCPCodeAborted:            errors.CodeConflict,
	qrdbsdk.MCPCodeOutOfRange:         errors.CodeInvalidInput,
	qrdbsdk.MCPCodeUnimplemented:      errors.CodeUnimplemented,
	qrdbsdk.MCPCodeUnavailable:        errors.CodeUnavailable,
	qrdbsdk.MCPCodeUnauthenticated:    errors.CodeUnauthorized,
}

// adminMethod resolves an SDK admin service and method to its AdminService
// RPC descriptor.
func adminMethod(service, method string) (protoreflect.MethodDescriptor, error) {
	const op = "mcp.adminMethod"
	desc, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(transport.AdminServiceName))
	if err != nil {
		return nil, errors.Wrap(err, errors.CodeInternal, op, "admin service descriptor not registered")
	}
	sd, ok := desc.(protoreflect.ServiceDescriptor)
	if !ok {
		return nil, errors.NewInternal(op, transport.AdminServiceName+" is not a service")
	}
	md := sd.Methods().ByName(protoreflect.Name(transport.AdminRPC(service, method)))
	if md == nil {
		return nil, errors.NewInvalidInput(op, "no admin RPC for "+service+"."+method)
	}
	return md, nil
}

// adminToolNamer turns an RPC's full method into the name of the MCP tool
// go-qrdb derives for it.
var adminToolNamer = strings.NewReplacer("/", "_", ".", "_")

// adminToolName is the MCP tool go-qrdb derives for the RPC md: its full
// method "/trustedca.admin.v1.AdminService/<Rpc>" without the leading "/",
// with "/" and "." replaced by "_".
func adminToolName(md protoreflect.MethodDescriptor) string {
	return adminToolNamer.Replace(string(md.Parent().FullName()) + "/" + string(md.Name()))
}

// encodeAdminRequest converts an SDK admin request into the RPC's request
// message in protojson. A nil request is the empty message.
func encodeAdminRequest(md protoreflect.MethodDescriptor, req interface{}) (json.RawMessage, error) {
	const op = "mcp.encodeAdminRequest"
	msg := dynamicpb.NewMessage(md.Input())
	if req != nil {
		// The SDK's REST-shaped RBAC names map to the RPC's fields as
		// they do over gRPC (adminfields.Request).
		req, err := adminfields.Request(string(md.Name()), req)
		if err != nil {
			return nil, errors.Wrap(err, errors.CodeInvalidInput, op, "failed to rename request fields")
		}
		raw, err := json.Marshal(req)
		if err != nil {
			return nil, errors.Wrap(err, errors.CodeInvalidInput, op, "failed to marshal request")
		}
		if err := adminRequestDecoder.Unmarshal(raw, msg); err != nil {
			return nil, errors.Wrap(err, errors.CodeInvalidInput, op,
				"request does not fit "+string(md.Input().FullName()))
		}
	}
	out, err := protojson.Marshal(msg)
	if err != nil {
		return nil, errors.Wrap(err, errors.CodeInternal, op, "failed to encode request")
	}
	return out, nil
}

// decodeAdminResponse converts a tool's protojson result into the map the
// SDK admin client decodes, keyed by proto field names; the RBAC RPCs'
// fields carry the names the SDK's Role and User types read, as over gRPC.
func decodeAdminResponse(md protoreflect.MethodDescriptor, result json.RawMessage) (map[string]interface{}, error) {
	const op = "mcp.decodeAdminResponse"
	msg := dynamicpb.NewMessage(md.Output())
	if err := adminResponseDecoder.Unmarshal(result, msg); err != nil {
		return nil, errors.Wrap(err, errors.CodeInternal, op,
			"result does not fit "+string(md.Output().FullName()))
	}
	out, err := adminResponseEncoder.Marshal(msg)
	if err != nil {
		return nil, errors.Wrap(err, errors.CodeInternal, op, "failed to encode response")
	}
	data := map[string]interface{}{}
	if err := json.Unmarshal(out, &data); err != nil {
		return nil, errors.Wrap(err, errors.CodeInternal, op, "failed to decode response")
	}
	adminfields.RenameResponse(string(md.Name()), data)
	return data, nil
}

// adminRequest calls the admin tool for service and method on the MCP
// session and returns its response as a map keyed by proto field names.
func (t *Transport) adminRequest(ctx context.Context, service, method string, req interface{}) (interface{}, error) {
	const op = "mcp.Transport.adminRequest"
	md, err := adminMethod(service, method)
	if err != nil {
		return nil, err
	}
	params, err := encodeAdminRequest(md, req)
	if err != nil {
		return nil, err
	}
	session, err := t.adminSession(ctx)
	if err != nil {
		return nil, err
	}
	var result json.RawMessage
	if err := session.CallTool(ctx, adminToolName(md), params, &result); err != nil {
		return nil, adminCallError(ctx, op, err)
	}
	return decodeAdminResponse(md, result)
}

// adminSession returns the transport's MCP session, opening it (initialize,
// then notifications/initialized) on first use.
func (t *Transport) adminSession(ctx context.Context) (*mcptool.Client, error) {
	const op = "mcp.Transport.adminSession"
	t.sessionMu.Lock()
	defer t.sessionMu.Unlock()
	if t.closed.Load() {
		return nil, errors.NewUnavailable(op, "transport is closed")
	}
	if t.session != nil {
		return t.session, nil
	}

	cfg := apitransport.DefaultConfig()
	opts := []apitransport.Option{apitransport.WithAddress(t.baseURL)}
	if strings.HasPrefix(t.baseURL, "https://") {
		opts = append(opts, apitransport.WithTLSConfig(t.tlsConfig))
	}
	if t.authToken != "" {
		opts = append(opts, apitransport.WithJWTToken(t.authToken))
	}
	if err := apitransport.ApplyOptions(cfg, opts...); err != nil {
		return nil, errors.Wrap(err, errors.CodeConfiguration, op, "invalid MCP session configuration")
	}

	session := mcptool.NewClient(cfg)
	if err := session.Connect(ctx); err != nil {
		return nil, adminCallError(ctx, op, err)
	}
	t.session = session
	return session, nil
}

// closeSession closes the admin MCP session, if one was opened.
func (t *Transport) closeSession() error {
	t.sessionMu.Lock()
	defer t.sessionMu.Unlock()
	if t.session == nil {
		return nil
	}
	err := t.session.Close()
	t.session = nil
	if err != nil {
		return errors.Wrap(err, errors.CodeConnection, "mcp.Transport.Close", "failed to close MCP session")
	}
	return nil
}

// adminCallError maps a failed admin tool call to an SDK error: a classified
// tool error keeps its class, anything else is a connection failure.
func adminCallError(ctx context.Context, op string, err error) error {
	var rpcErr *mcptool.RPCError
	if stderrors.As(err, &rpcErr) {
		code, ok := adminWireCodes[rpcErr.WireCode]
		if !ok {
			code = errors.CodeInternal
		}
		return errors.New(code, op, rpcErr.Message)
	}
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return errors.Wrap(err, errors.CodeTimeout, op, "request timed out")
	case context.Canceled:
		return errors.Wrap(err, errors.CodeCanceled, op, "request canceled")
	}
	return errors.Wrap(err, errors.CodeConnection, op, "MCP admin call failed")
}
