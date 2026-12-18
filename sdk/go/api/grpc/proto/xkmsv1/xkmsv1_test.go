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
