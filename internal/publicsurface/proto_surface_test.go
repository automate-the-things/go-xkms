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

package publicsurface

import (
	"errors"
	"flag"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

// The protobuf goldens are the protobuf breaking-change check of
// docs/SPEC.md row public-surface-stability: every service method, message
// field and enum value of the public protobuf files is a line of
// testdata/proto-<package>.golden. Regenerate them with
//
//	go test ./internal/publicsurface -run TestProtoSurface_MatchGolden -update-proto-surface
//
// and review the diff: before the version 1 release-candidate freeze any
// change may land; from the freeze only added lines may.
var updateProtoSurface = flag.Bool("update-proto-surface", false, "rewrite testdata/proto-*.golden from the generated descriptors")

const protoGoldenHeader = `# Protobuf surface of %s (%s), version %s.
# One line per service method, message field and enum value. Guarded by
# internal/publicsurface/proto_surface_test.go (docs/SPEC.md row
# public-surface-stability). Regenerate with -update-proto-surface; from the
# version 1 release-candidate freeze a removed or changed line is an
# incompatible change and is refused.
`

type protoSurfaceCase struct {
	golden  string
	version string
	fd      protoreflect.FileDescriptor
}

func protoSurfaceCases() []protoSurfaceCase {
	return []protoSurfaceCase{
		{golden: "testdata/proto-xkms.v1.golden", version: "v1", fd: xkmsv1.File_pkg_api_grpc_proto_xkmsv1_xkms_proto},
		{golden: "testdata/proto-trustedca.admin.v1.golden", version: "v1", fd: adminv1.File_api_proto_admin_proto},
	}
}

func TestProtoSurface_MatchGolden(t *testing.T) {
	for _, tc := range protoSurfaceCases() {
		t.Run(string(tc.fd.Package()), func(t *testing.T) {
			got := ProtoSurface(tc.fd)
			require.NotEmpty(t, got)
			if *updateProtoSurface {
				header := fmt.Sprintf(protoGoldenHeader, tc.fd.Package(), tc.fd.Path(), tc.version)
				require.NoError(t, WriteGolden(tc.golden, header, got))
			}
			golden, err := ReadGolden(tc.golden)
			require.NoError(t, err)
			require.NoError(t, Check(tc.golden, golden, got),
				"an incompatible change of the public protobuf surface (docs/SPEC.md row public-surface-stability); "+
					"before the release-candidate freeze regenerate the golden with -update-proto-surface")
		})
	}
}

// mutate returns a copy of fd changed by edit, rebuilt as a descriptor.
func mutate(t *testing.T, fd protoreflect.FileDescriptor, edit func(*descriptorpb.FileDescriptorProto)) protoreflect.FileDescriptor {
	t.Helper()
	fdp := protodesc.ToFileDescriptorProto(fd)
	edit(fdp)
	out, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	require.NoError(t, err)
	return out
}

// TestProtoSurface_GuardRefuses proves the check fails on each kind of
// incompatible change, and accepts nothing it cannot render.
func TestProtoSurface_GuardRefuses(t *testing.T) {
	fd := xkmsv1.File_pkg_api_grpc_proto_xkmsv1_xkms_proto
	golden := ProtoSurface(fd)

	firstFielded := func(fdp *descriptorpb.FileDescriptorProto) *descriptorpb.DescriptorProto {
		for _, m := range fdp.MessageType {
			if len(m.Field) > 0 {
				return m
			}
		}
		t.Fatal("no message with fields")
		return nil
	}

	cases := map[string]func(*descriptorpb.FileDescriptorProto){
		"removed field": func(fdp *descriptorpb.FileDescriptorProto) {
			m := firstFielded(fdp)
			m.Field = m.Field[1:]
		},
		"renumbered field": func(fdp *descriptorpb.FileDescriptorProto) {
			m := firstFielded(fdp)
			m.Field[0].Number = proto.Int32(9999)
		},
		"retyped field": func(fdp *descriptorpb.FileDescriptorProto) {
			m := firstFielded(fdp)
			f := m.Field[0]
			if f.GetType() == descriptorpb.FieldDescriptorProto_TYPE_BYTES {
				f.Type = descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()
			} else {
				f.Type = descriptorpb.FieldDescriptorProto_TYPE_BYTES.Enum()
			}
			f.TypeName = nil
		},
		"renamed method": func(fdp *descriptorpb.FileDescriptorProto) {
			fdp.Service[0].Method[0].Name = proto.String("RenamedForGuardTest")
		},
		"removed enum value": func(fdp *descriptorpb.FileDescriptorProto) {
			require.NotEmpty(t, fdp.EnumType, "xkms.proto has a top-level enum")
			e := fdp.EnumType[0]
			e.Value = e.Value[:len(e.Value)-1]
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			got := ProtoSurface(mutate(t, fd, edit))
			removed, _ := Diff(golden, got)
			require.NotEmpty(t, removed, "an incompatible change must remove a golden line")
			require.True(t, errors.Is(Check("xkms.v1", golden, got), ErrSurfaceChanged))
		})
	}

	t.Run("added field is listed, not incompatible", func(t *testing.T) {
		got := ProtoSurface(mutate(t, fd, func(fdp *descriptorpb.FileDescriptorProto) {
			m := firstFielded(fdp)
			m.Field = append(m.Field, &descriptorpb.FieldDescriptorProto{
				Name:     proto.String("guard_test_added"),
				JsonName: proto.String("guardTestAdded"),
				Number:   proto.Int32(9998),
				Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
				Type:     descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
			})
		}))
		removed, added := Diff(golden, got)
		require.Empty(t, removed)
		require.Len(t, added, 1)
		require.Contains(t, added[0], " 9998 guard_test_added ")
		require.True(t, errors.Is(Check("xkms.v1", golden, got), ErrSurfaceChanged), "an unlisted addition still fails until the golden lists it")
	})

	t.Run("explicit presence differs from singular", func(t *testing.T) {
		got := ProtoSurface(mutate(t, fd, func(fdp *descriptorpb.FileDescriptorProto) {
			m := firstFielded(fdp)
			f := m.Field[0]
			if f.GetProto3Optional() || f.GetLabel() == descriptorpb.FieldDescriptorProto_LABEL_REPEATED || f.OneofIndex != nil {
				t.Skip("first field is not a plain singular field")
			}
			m.OneofDecl = append(m.OneofDecl, &descriptorpb.OneofDescriptorProto{Name: proto.String("_" + f.GetName())})
			f.OneofIndex = proto.Int32(int32(len(m.OneofDecl) - 1))
			f.Proto3Optional = proto.Bool(true)
		}))
		removed, _ := Diff(golden, got)
		require.Len(t, removed, 1)
		require.Contains(t, removed[0], " singular ")
	})

	t.Run("empty surface refused", func(t *testing.T) {
		require.Empty(t, ProtoSurface(nil))
		require.True(t, errors.Is(Check("xkms.v1", golden, nil), ErrSurfaceChanged))
		require.True(t, errors.Is(Check("xkms.v1", nil, golden), ErrSurfaceChanged))
	})

	t.Run("unchanged surface passes", func(t *testing.T) {
		require.NoError(t, Check("xkms.v1", golden, ProtoSurface(fd)))
	})
}
