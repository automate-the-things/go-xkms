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

package xkms

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// awsKeyReader is a credential store that holds one AWS key.
type awsKeyReader struct{}

func (awsKeyReader) RetrieveCredentialBuffer(context.Context, string) (*secure.Buffer, error) {
	return secure.NewBufferFromBytes([]byte(`{"access_key_id":"AKID","secret_access_key":"s3cr3t"}`))
}

func TestStoreCredentialSource_ThroughTheSDK(t *testing.T) {
	source, err := NewStoreCredentialSource(awsKeyReader{}, "aws", "prod", "cloud/prod")
	if err != nil {
		t.Fatalf("NewStoreCredentialSource: %v", err)
	}
	cred, err := source.Credential(t.Context(), "")
	if err != nil {
		t.Fatalf("Credential: %v", err)
	}
	defer cred.Zero()
	if cred.Account != "prod" || cred.KeyID != "AKID" || string(cred.Secret) != "s3cr3t" {
		t.Errorf("credential = %+v, want the stored key", cred)
	}
}

// TestStoreCredentialSourceExport_NoProviderSDKType walks the constructor's
// signature: it reaches only the standard library and first-party modules.
func TestStoreCredentialSourceExport_NoProviderSDKType(t *testing.T) {
	pkgs := make(map[string]bool)
	exportedPackages(reflect.TypeOf(NewStoreCredentialSource), make(map[reflect.Type]bool), pkgs)
	for pkg := range pkgs {
		host, _, _ := strings.Cut(pkg, "/")
		if strings.Contains(host, ".") && !strings.HasPrefix(pkg, "github.com/jeremyhahn/") {
			t.Errorf("NewStoreCredentialSource exports a type of %s", pkg)
		}
	}
	if !pkgs["github.com/jeremyhahn/go-xkms/pkg/cloudidentity"] {
		t.Errorf("the walk did not reach the source type: %v", pkgs)
	}
}
