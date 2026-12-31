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

// Package keystoredesc builds the KeystoreService descriptor every xkmsd
// listener registers: the generated descriptor less the RPCs the xkms.v1
// contract still declares but the server disables.
package keystoredesc

import (
	"google.golang.org/grpc"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

// disabledMethods names the KeystoreService RPCs no listener registers.
// IssueAKCertificate is disabled by owner ruling 2026 (#3013): the standalone
// AK certificate command issues without TPM-residency proof. Leaving the
// method in the registered descriptor would let a listener resolve it and
// enforce its certs:issue permission before the unimplemented stub answers,
// so a caller would see PermissionDenied (or Unavailable during startup)
// where an absent method answers Unimplemented (#3140).
var disabledMethods = map[string]struct{}{
	"IssueAKCertificate": {},
}

// ServiceDesc returns a copy of the generated KeystoreService descriptor
// without the disabled methods. Every listener registers this descriptor, never
// pb.KeystoreService_ServiceDesc, so a disabled RPC is answered Unimplemented
// on the wire exactly as an unknown one is.
func ServiceDesc() *grpc.ServiceDesc {
	src := &pb.KeystoreService_ServiceDesc
	desc := *src
	desc.Methods = make([]grpc.MethodDesc, 0, len(src.Methods))
	for _, md := range src.Methods {
		if _, off := disabledMethods[md.MethodName]; off {
			continue
		}
		desc.Methods = append(desc.Methods, md)
	}
	desc.Streams = append([]grpc.StreamDesc(nil), src.Streams...)
	return &desc
}

// filteredRegistrar registers the KeystoreService on the wrapped registrar
// under ServiceDesc, whatever descriptor it is given.
type filteredRegistrar struct {
	grpc.ServiceRegistrar
}

func (r filteredRegistrar) RegisterService(_ *grpc.ServiceDesc, impl any) {
	r.ServiceRegistrar.RegisterService(ServiceDesc(), impl)
}

// Register registers srv on reg under ServiceDesc. It goes through the
// generated RegisterKeystoreServiceServer, so srv meets the generated
// registration check: a server embedding the Unimplemented type by a nil
// pointer panics here, not at its first unimplemented call. The check calls an
// unexported method of the generated package, so it cannot be repeated here.
func Register(reg grpc.ServiceRegistrar, srv pb.KeystoreServiceServer) {
	pb.RegisterKeystoreServiceServer(filteredRegistrar{reg}, srv)
}
