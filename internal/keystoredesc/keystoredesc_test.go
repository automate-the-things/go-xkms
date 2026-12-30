// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package keystoredesc

import (
	"testing"

	"google.golang.org/grpc"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

func TestServiceDesc_OmitsOnlyIssueAKCertificate(t *testing.T) {
	desc := ServiceDesc()
	if got, want := len(desc.Methods), len(pb.KeystoreService_ServiceDesc.Methods)-1; got != want {
		t.Fatalf("methods = %d, want %d", got, want)
	}
	disabled := pb.KeystoreService_IssueAKCertificate_FullMethodName
	for _, md := range desc.Methods {
		if "/"+desc.ServiceName+"/"+md.MethodName == disabled {
			t.Fatalf("ServiceDesc registers %s", disabled)
		}
	}
	if desc.ServiceName != pb.KeystoreService_ServiceDesc.ServiceName {
		t.Fatalf("ServiceName = %q, want %q", desc.ServiceName, pb.KeystoreService_ServiceDesc.ServiceName)
	}
}

// ServiceDesc returns its own method table: writing to the returned
// descriptor's methods leaves the generated KeystoreService table as it was,
// so filtering never overwrites the generated descriptor in place.
func TestServiceDesc_DoesNotShareTheGeneratedMethodTable(t *testing.T) {
	generated := pb.KeystoreService_ServiceDesc.Methods
	snapshot := make([]string, len(generated))
	for i, md := range generated {
		snapshot[i] = md.MethodName
	}

	desc := ServiceDesc()
	if len(desc.Methods) == 0 {
		t.Fatal("ServiceDesc registers no methods")
	}
	for i := range desc.Methods {
		desc.Methods[i].MethodName = "Overwritten"
	}
	desc.Methods = append(desc.Methods, grpc.MethodDesc{MethodName: "Appended"})

	if len(generated) != len(snapshot) {
		t.Fatalf("generated method table has %d methods, want %d", len(generated), len(snapshot))
	}
	for i, md := range pb.KeystoreService_ServiceDesc.Methods {
		if md.MethodName != snapshot[i] {
			t.Fatalf("generated method %d = %q after writing the returned descriptor, want %q", i, md.MethodName, snapshot[i])
		}
	}
	if again := ServiceDesc(); again.Methods[0].MethodName == "Overwritten" {
		t.Fatal("a second ServiceDesc returns the overwritten method table")
	}
}

type nilEmbeddedKeystoreServiceServer struct {
	*pb.UnimplementedKeystoreServiceServer
}

// TestRegister_RefusesNilEmbeddedUnimplemented pins that Register runs the
// generated registration check: a server embedding the Unimplemented type by a
// nil pointer is refused when it is registered, not at its first call.
func TestRegister_RefusesNilEmbeddedUnimplemented(t *testing.T) {
	server := grpc.NewServer()
	panicked := func() (p bool) {
		defer func() { p = recover() != nil }()
		Register(server, &nilEmbeddedKeystoreServiceServer{})
		return false
	}()
	if !panicked {
		t.Fatal("a server embedding a nil *Unimplemented type was registered")
	}
	if _, ok := server.GetServiceInfo()[pb.KeystoreService_ServiceDesc.ServiceName]; ok {
		t.Fatal("KeystoreService registered for a refused server")
	}
}

type stubKeystoreServiceServer struct {
	pb.UnimplementedKeystoreServiceServer
}

// TestRegister_RegistersTheFilteredDescriptor pins that a server that passes
// the check is registered under ServiceDesc, without IssueAKCertificate.
func TestRegister_RegistersTheFilteredDescriptor(t *testing.T) {
	server := grpc.NewServer()
	Register(server, &stubKeystoreServiceServer{})

	info, ok := server.GetServiceInfo()[pb.KeystoreService_ServiceDesc.ServiceName]
	if !ok {
		t.Fatal("KeystoreService not registered")
	}
	want := ServiceDesc()
	if got := len(info.Methods); got != len(want.Methods)+len(want.Streams) {
		t.Fatalf("registered methods = %d, want %d", got, len(want.Methods)+len(want.Streams))
	}
	for _, m := range info.Methods {
		if m.Name == "IssueAKCertificate" {
			t.Fatal("IssueAKCertificate is registered; the disabled RPC must be left out")
		}
	}
}
