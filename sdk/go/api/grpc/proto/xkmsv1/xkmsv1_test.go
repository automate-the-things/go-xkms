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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"google.golang.org/grpc"
)

type stubKeystoreServiceServer struct {
	xkmsv1.UnimplementedKeystoreServiceServer
}

// TestRegisterKeystoreServiceServer_LeavesOutDisabledIssueAKCertificate pins
// that the registration helper xkey uses registers the KeystoreService
// without the disabled IssueAKCertificate RPC, as every xkmsd listener does,
// while the other RPCs stay registered (#3140).
func TestRegisterKeystoreServiceServer_LeavesOutDisabledIssueAKCertificate(t *testing.T) {
	server := grpc.NewServer()
	RegisterKeystoreServiceServer(server, &stubKeystoreServiceServer{})

	info, ok := server.GetServiceInfo()["xkms.v1.KeystoreService"]
	if !ok {
		t.Fatal("KeystoreService not registered")
	}
	methods := make(map[string]bool, len(info.Methods))
	for _, m := range info.Methods {
		methods[m.Name] = true
	}
	if methods["IssueAKCertificate"] {
		t.Fatal("IssueAKCertificate is registered; the disabled RPC must be left out")
	}
	if !methods["IssueEKCertificate"] || !methods["GenerateKey"] {
		t.Fatalf("registered methods %v lack IssueEKCertificate or GenerateKey", methods)
	}
}

type nilEmbeddedKeystoreServiceServer struct {
	*xkmsv1.UnimplementedKeystoreServiceServer
}

// TestRegisterKeystoreServiceServer_RefusesNilEmbeddedUnimplemented pins that
// the helper keeps the generated registration check: a server embedding the
// Unimplemented type by a nil pointer is refused when it is registered.
func TestRegisterKeystoreServiceServer_RefusesNilEmbeddedUnimplemented(t *testing.T) {
	server := grpc.NewServer()
	panicked := func() (p bool) {
		defer func() { p = recover() != nil }()
		RegisterKeystoreServiceServer(server, &nilEmbeddedKeystoreServiceServer{})
		return false
	}()
	if !panicked {
		t.Fatal("a server embedding a nil *Unimplemented type was registered")
	}
	if _, ok := server.GetServiceInfo()["xkms.v1.KeystoreService"]; ok {
		t.Fatal("KeystoreService registered for a refused server")
	}
}

// TestRegisterKeystoreServiceServer_StaysAssignable pins that the helper is an
// exported function-valued variable SDK consumers can wrap: assigning a
// wrapper to it compiles, and the wrapper is what a later call runs.
func TestRegisterKeystoreServiceServer_StaysAssignable(t *testing.T) {
	orig := RegisterKeystoreServiceServer
	t.Cleanup(func() { RegisterKeystoreServiceServer = orig })

	var wrapped bool
	RegisterKeystoreServiceServer = func(s grpc.ServiceRegistrar, srv xkmsv1.KeystoreServiceServer) {
		wrapped = true
		orig(s, srv)
	}
	ptr := &RegisterKeystoreServiceServer
	server := grpc.NewServer()
	(*ptr)(server, &stubKeystoreServiceServer{})
	if !wrapped {
		t.Fatal("the assigned wrapper did not run")
	}
	if _, ok := server.GetServiceInfo()["xkms.v1.KeystoreService"]; !ok {
		t.Fatal("KeystoreService not registered through the wrapper")
	}
}

// TestKeystoreServiceDesc_DoesNotShareTheGeneratedMethodTable pins that the
// filtered descriptor gets its own method table: writing to it leaves the
// generated KeystoreService table as it was.
func TestKeystoreServiceDesc_DoesNotShareTheGeneratedMethodTable(t *testing.T) {
	generated := xkmsv1.KeystoreService_ServiceDesc.Methods
	snapshot := make([]string, len(generated))
	for i, md := range generated {
		snapshot[i] = md.MethodName
	}

	desc := keystoreServiceDesc(&xkmsv1.KeystoreService_ServiceDesc)
	if len(desc.Methods) != len(generated)-1 {
		t.Fatalf("filtered methods = %d, want %d", len(desc.Methods), len(generated)-1)
	}
	for i := range desc.Methods {
		desc.Methods[i].MethodName = "Overwritten"
	}
	desc.Methods = append(desc.Methods, grpc.MethodDesc{MethodName: "Appended"})

	for i, md := range xkmsv1.KeystoreService_ServiceDesc.Methods {
		if md.MethodName != snapshot[i] {
			t.Fatalf("generated method %d = %q after writing the filtered descriptor, want %q", i, md.MethodName, snapshot[i])
		}
	}
}
