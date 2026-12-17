// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package keystoredesc

import (
	"testing"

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
	if len(pb.KeystoreService_ServiceDesc.Methods) == len(desc.Methods) {
		t.Fatal("ServiceDesc shares the generated method slice")
	}
}
