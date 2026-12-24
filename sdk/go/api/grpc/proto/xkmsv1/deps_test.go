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
	"os/exec"
	"strings"
	"testing"
)

// TestRegistrationHelperDependsOnlyOnGRPCAndGeneratedProto pins that the
// registration helper imports nothing beyond gRPC, protobuf and the generated
// xkms.v1 package: importing it must not register Prometheus collectors in
// the host's default registry, as pkg/metrics would through sdk/go (#3453).
func TestRegistrationHelperDependsOnlyOnGRPCAndGeneratedProto(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	out, err := exec.Command(gobin, "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, out)
	}
	const self = "github.com/jeremyhahn/go-xkms/sdk/go/api/grpc/proto/xkmsv1"
	const generated = "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/"
	for _, dep := range strings.Fields(string(out)) {
		switch {
		case dep == self, strings.HasPrefix(dep, generated):
		case strings.HasPrefix(dep, "github.com/prometheus/"):
			t.Errorf("registration helper depends on %s", dep)
		case strings.HasPrefix(dep, "github.com/jeremyhahn/go-xkms/"):
			t.Errorf("registration helper depends on go-xkms package %s", dep)
		}
	}
}
