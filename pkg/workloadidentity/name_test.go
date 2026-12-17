package workloadidentity

import (
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

func TestServiceID_NativeUnitAndPodShareIdentity(t *testing.T) {
	// A native unit names its service; a Pod names its service account in
	// its namespace. Same name and namespace, same SPIFFE ID.
	native, err := ServiceID("acme", "web", "")
	if err != nil {
		t.Fatalf("native: %v", err)
	}
	pod, err := ServiceID("acme", "web", "default")
	if err != nil {
		t.Fatalf("pod: %v", err)
	}
	if native != pod {
		t.Fatalf("native %+v != pod %+v", native, pod)
	}
	if native.Kind != spiffe.KindService || native.Name != "web.default" {
		t.Fatalf("id = %+v", native)
	}
	u, err := native.URI()
	if err != nil || u.String() != "spiffe://acme/svc/web.default" {
		t.Fatalf("URI = %v, %v", u, err)
	}
	other, _ := ServiceID("acme", "web", "prod")
	if other == native {
		t.Fatal("another namespace must be another identity")
	}
}

func TestServiceID_RefusesNonLabels(t *testing.T) {
	for _, c := range [][2]string{
		{"", "default"}, {"Web", ""}, {"web.x", ""}, {"-web", ""}, {"web-", ""},
		{"web", "Prod"}, {"web", "a/b"}, {strings.Repeat("a", 64), ""},
	} {
		if _, err := ServiceID("acme", c[0], c[1]); !errors.Is(err, ErrServiceNameInvalid) {
			t.Fatalf("ServiceID(%q, %q) err = %v, want ErrServiceNameInvalid", c[0], c[1], err)
		}
	}
	if _, err := ServiceID("acme", strings.Repeat("a", 63), "x-1"); err != nil {
		t.Fatalf("63-byte label refused: %v", err)
	}
}

func TestParseService(t *testing.T) {
	name, ns, err := ParseService("web.default")
	if err != nil || name != "web" || ns != "default" {
		t.Fatalf("ParseService = %q, %q, %v", name, ns, err)
	}
	for _, bad := range []string{"web", "web.", ".default", "a.b.c", "Web.default"} {
		if _, _, err := ParseService(bad); !errors.Is(err, ErrServiceNameInvalid) {
			t.Fatalf("ParseService(%q) err = %v, want ErrServiceNameInvalid", bad, err)
		}
	}
}
