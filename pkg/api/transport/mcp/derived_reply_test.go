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

package mcp

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// keystoreMethod returns the descriptor of KeystoreService RPC rpc.
func keystoreMethod(t *testing.T, rpc string) protoreflect.MethodDescriptor {
	t.Helper()
	d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(pb.KeystoreService_ServiceDesc.ServiceName))
	require.NoError(t, err)
	md := d.(protoreflect.ServiceDescriptor).Methods().ByName(protoreflect.Name(rpc))
	require.NotNil(t, md, "KeystoreService has no RPC %s", rpc)
	return md
}

// newMessage returns a new, empty message of descriptor md.
func newMessage(t *testing.T, md protoreflect.MessageDescriptor) proto.Message {
	t.Helper()
	mt, err := protoregistry.GlobalTypes.FindMessageByName(md.FullName())
	require.NoError(t, err)
	return mt.New().Interface()
}

// filledReply returns the reply of KeystoreService RPC rpc with every field,
// nested messages included, holding a distinct non-zero value, the same
// message on every call.
func filledReply(t *testing.T, rpc string) proto.Message {
	t.Helper()
	m := newMessage(t, keystoreMethod(t, rpc).Output())
	n := 0
	fillProto(m.ProtoReflect(), &n, 0)
	return m
}

// filledReplyJSON is filledReply in the protojson go-qrdb's derived tool
// answers with.
func filledReplyJSON(t *testing.T, rpc string) []byte {
	t.Helper()
	data, err := protojson.Marshal(filledReply(t, rpc))
	require.NoError(t, err)
	return data
}

func fillProto(m protoreflect.Message, n *int, depth int) {
	if depth > 3 || m.Descriptor().FullName() == "google.protobuf.Any" {
		return
	}
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		if oo := fd.ContainingOneof(); oo != nil && oo.Fields().Get(0) != fd {
			continue
		}
		switch {
		case fd.IsMap():
			mp := m.Mutable(fd).Map()
			mp.Set(scalarValue(fd.MapKey(), n).MapKey(), elemValue(mp.NewValue(), fd.MapValue(), n, depth))
		case fd.IsList():
			l := m.Mutable(fd).List()
			l.Append(elemValue(l.NewElement(), fd, n, depth))
		case fd.Message() != nil:
			fillProto(m.Mutable(fd).Message(), n, depth+1)
		default:
			m.Set(fd, scalarValue(fd, n))
		}
	}
}

func elemValue(v protoreflect.Value, fd protoreflect.FieldDescriptor, n *int, depth int) protoreflect.Value {
	if fd.Message() != nil {
		fillProto(v.Message(), n, depth+1)
		return v
	}
	return scalarValue(fd, n)
}

func scalarValue(fd protoreflect.FieldDescriptor, n *int) protoreflect.Value {
	*n++
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(true)
	case protoreflect.EnumKind:
		vals := fd.Enum().Values()
		return protoreflect.ValueOfEnum(vals.Get(vals.Len() - 1).Number())
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return protoreflect.ValueOfInt32(int32(*n))
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return protoreflect.ValueOfInt64(int64(*n))
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return protoreflect.ValueOfUint32(uint32(*n))
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return protoreflect.ValueOfUint64(uint64(*n))
	case protoreflect.FloatKind:
		return protoreflect.ValueOfFloat32(float32(*n) + 0.5)
	case protoreflect.DoubleKind:
		return protoreflect.ValueOfFloat64(float64(*n) + 0.5)
	case protoreflect.BytesKind:
		return protoreflect.ValueOfBytes([]byte{byte(*n)})
	default:
		return protoreflect.ValueOfString(fmt.Sprintf("v%d", *n))
	}
}

// replyConn is a grpc.ClientConnInterface that answers every unary RPC with
// filledReply of that RPC and keeps the RPC and request of the last call: the
// reference a gRPC transport verb is held to.
type replyConn struct {
	t   *testing.T
	mu  sync.Mutex
	rpc string
	req proto.Message
}

var _ grpc.ClientConnInterface = (*replyConn)(nil)

func (c *replyConn) Invoke(_ context.Context, method string, args, reply interface{}, _ ...grpc.CallOption) error {
	rpc := method[strings.LastIndex(method, "/")+1:]
	c.mu.Lock()
	c.rpc, c.req = rpc, proto.Clone(args.(proto.Message))
	c.mu.Unlock()
	proto.Merge(reply.(proto.Message), filledReply(c.t, rpc))
	return nil
}

func (c *replyConn) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, fmt.Errorf("replyConn: streams are not served")
}

func (c *replyConn) last() (string, proto.Message) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rpc, c.req
}


// protoResult is a mock tool's answer carrying reply m in the protojson a
// derived KeystoreService tool answers with.
func protoResult(m proto.Message) jsonrpcResponse {
	data, err := protojson.Marshal(m)
	if err != nil {
		return jsonrpcResponse{ErrorText: err.Error()}
	}
	return jsonrpcResponse{Result: data}
}

// protoParams decodes the protojson request a derived KeystoreService tool
// receives into m.
func protoParams(req jsonrpcRequest, m proto.Message) error {
	return protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(req.Params, m)
}
