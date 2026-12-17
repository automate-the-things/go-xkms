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

//go:build integration && publicsurface

package publicsurface

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/internal/publicsurface"
	xkmsgrpc "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

// protoGolden is the protobuf surface golden of the xkms.v1 package,
// relative to this package.
var protoGolden = filepath.Join("..", "..", "..", "internal", "publicsurface", "testdata", "proto-xkms.v1.golden")

// rawCodec sends a request's bytes as they are and discards a response, so
// a probe can call any method by name with a payload no handler decodes.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.(*[]byte)
	if !ok {
		return nil, fmt.Errorf("rawCodec: marshal %T, want *[]byte", v)
	}
	return *b, nil
}

func (rawCodec) Unmarshal(_ []byte, _ any) error { return nil }

func (rawCodec) Name() string { return "proto" }

// undecodable is a protobuf message whose first field's length is a
// truncated varint: every generated handler refuses it while decoding,
// before any interceptor or service code runs, so probing a method with it
// changes no server state.
var undecodable = []byte{0x0a, 0xff}

// goldenMethod is one rpc line of the golden.
type goldenMethod struct {
	fullMethod string
	streaming  bool
	line       string
}

// goldenMethods returns the rpc lines of the golden as gRPC full method
// names (/package.Service/Method).
func goldenMethods(t *testing.T) []goldenMethod {
	t.Helper()
	lines, err := publicsurface.ReadGolden(protoGolden)
	require.NoError(t, err)
	var methods []goldenMethod
	for _, line := range lines {
		rest, ok := strings.CutPrefix(line, "rpc ")
		if !ok {
			continue
		}
		name, sig, ok := strings.Cut(rest, "(")
		require.True(t, ok, "golden rpc line %q", line)
		dot := strings.LastIndex(name, ".")
		require.Positive(t, dot, "golden rpc line %q", line)
		methods = append(methods, goldenMethod{
			fullMethod: "/" + name[:dot] + "/" + name[dot+1:],
			streaming:  strings.Contains(sig, "stream "),
			line:       line,
		})
	}
	require.NotEmpty(t, methods, "the protobuf golden lists no rpc")
	return methods
}

// probeMethod calls fullMethod with the undecodable payload and returns the
// gRPC status code of the answer.
func probeMethod(t *testing.T, conn *grpc.ClientConn, m goldenMethod) codes.Code {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	payload := append([]byte(nil), undecodable...)
	var reply []byte
	if !m.streaming {
		return status.Code(conn.Invoke(ctx, m.fullMethod, &payload, &reply, grpc.ForceCodec(rawCodec{})))
	}
	desc := &grpc.StreamDesc{StreamName: m.fullMethod, ClientStreams: true, ServerStreams: true}
	stream, err := conn.NewStream(ctx, desc, m.fullMethod, grpc.ForceCodec(rawCodec{}))
	if err != nil {
		return status.Code(err)
	}
	if err := stream.SendMsg(&payload); err != nil && !errors.Is(err, io.EOF) {
		return status.Code(err)
	}
	if err := stream.CloseSend(); err != nil {
		return status.Code(err)
	}
	for {
		if err := stream.RecvMsg(&reply); err != nil {
			if errors.Is(err, io.EOF) {
				return codes.OK
			}
			return status.Code(err)
		}
	}
}

// TestProtoGolden_ServedByXkmsd checks every rpc of the xkms.v1 protobuf
// golden is served by a running xkmsd: the server answers it with any code
// but Unimplemented, the code gRPC gives a method no service registers. A
// method the golden does not list is answered Unimplemented, so the probe
// can tell the two apart.
func TestProtoGolden_ServedByXkmsd(t *testing.T) {
	methods := goldenMethods(t)

	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	require.NoError(t, err)
	work := t.TempDir()
	bin := filepath.Join(work, "xkmsd")
	require.NoError(t, xkmsdtest.Build(root, "codec_cbor codec_json codec_msgpack", bin, "./cmd/xkmsd"))
	server, err := xkmsdtest.Start(bin, filepath.Join(work, "server"), xkmsdtest.WithAllTransports())
	require.NoError(t, err, "start xkmsd")
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("xkmsd log tail:\n" + server.LogTail(60))
		}
		if err := server.Close(); err != nil {
			t.Errorf("stop xkmsd: %v", err)
		}
	})

	u, err := url.Parse(server.URLs["grpc"])
	require.NoError(t, err, "gRPC URL")
	roots, err := server.RootCAs()
	require.NoError(t, err)
	cert, err := tls.LoadX509KeyPair(server.AdminCert, server.AdminKey)
	require.NoError(t, err, "admin client certificate")
	conn, err := grpc.NewClient(u.Host, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		ServerName:   u.Hostname(),
	})))
	require.NoError(t, err, "dial xkmsd gRPC")
	t.Cleanup(func() { _ = conn.Close() })

	unknown := goldenMethod{fullMethod: "/" + xkmsv1.KeystoreService_ServiceDesc.ServiceName + "/NoSuchPublicSurface"}
	require.Equal(t, codes.Unimplemented, probeMethod(t, conn, unknown),
		"a method the golden does not list must be answered Unimplemented, or the probe below proves nothing")

	// The xkms.v1 contract still declares the RPCs the server disables (owner
	// ruling 2026, #3140): no listener registers them, so each is answered
	// Unimplemented, exactly as the unknown method above.
	disabled := make(map[string]bool)
	for _, full := range xkmsgrpc.DisabledMethods() {
		disabled[full] = true
	}
	var missing, served []string
	for _, m := range methods {
		code := probeMethod(t, conn, m)
		if disabled[m.fullMethod] {
			if code != codes.Unimplemented {
				served = append(served, m.line+" ("+code.String()+")")
			}
			continue
		}
		if code == codes.Unimplemented {
			missing = append(missing, m.line)
		}
	}
	require.Empty(t, missing, "rpcs listed in %s that xkmsd does not serve", protoGolden)
	require.Empty(t, served, "disabled rpcs xkmsd resolves instead of answering Unimplemented")
}
