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

package xkmsv1

import (
	xkmspb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"google.golang.org/grpc"
)

// This package imports only gRPC and the generated protobuf package, so a
// program that imports it directly and registers the KeystoreService through
// it pulls in nothing else: no metrics collectors are registered in the
// host's default Prometheus registry (#3453). The sdk/go helpers
// (ProtoRegister, ProtoRegisterKeystoreServiceServer) call it, but importing
// sdk/go also imports pkg/metrics, whose collectors register in the default
// registry: a host that manages its own default registry imports this package.

// disabledKeystoreMethods names the KeystoreService RPCs the xkms.v1 contract
// still declares but no server registers (#3140).
var disabledKeystoreMethods = map[string]struct{}{
	"IssueAKCertificate": {},
}

// keystoreServiceDesc returns a copy of src without the disabled methods.
func keystoreServiceDesc(src *grpc.ServiceDesc) *grpc.ServiceDesc {
	desc := *src
	desc.Methods = make([]grpc.MethodDesc, 0, len(src.Methods))
	for _, md := range src.Methods {
		if _, off := disabledKeystoreMethods[md.MethodName]; off {
			continue
		}
		desc.Methods = append(desc.Methods, md)
	}
	desc.Streams = append([]grpc.StreamDesc(nil), src.Streams...)
	return &desc
}

// disabledMethodsRegistrar registers every service it is given on the wrapped
// registrar without the disabled KeystoreService methods.
type disabledMethodsRegistrar struct {
	grpc.ServiceRegistrar
}

func (r disabledMethodsRegistrar) RegisterService(desc *grpc.ServiceDesc, impl any) {
	r.ServiceRegistrar.RegisterService(keystoreServiceDesc(desc), impl)
}

// RegisterKeystoreServiceServer registers a KeystoreServiceServer under the
// KeystoreService descriptor every xkmsd listener registers: the disabled
// IssueAKCertificate RPC is left out, so it is answered Unimplemented as an
// unknown RPC is. It goes through the generated
// RegisterKeystoreServiceServer, so srv meets the generated registration
// checks (a nil-embedded Unimplemented type is refused). It stays an
// assignable function-valued variable, as the generated helper it replaces
// for SDK consumers was.
var RegisterKeystoreServiceServer = registerKeystoreServiceServer

func registerKeystoreServiceServer(s grpc.ServiceRegistrar, srv xkmspb.KeystoreServiceServer) {
	xkmspb.RegisterKeystoreServiceServer(disabledMethodsRegistrar{s}, srv)
}
