package workloadidentity

import (
	"errors"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

// DefaultNamespace is the namespace of a service whose descriptor names
// none.
const DefaultNamespace = "default"

// ErrServiceNameInvalid: a service name or namespace is not a DNS label.
var ErrServiceNameInvalid = errors.New("workloadidentity: service name and namespace must be DNS labels")

// ServiceID is the identity of a service (engineering.md section 1):
// spiffe://<tenant>/svc/<name>.<namespace>. A native unit passes its
// service's name, a Pod its service account name; an empty namespace is
// DefaultNamespace. A native unit and a Pod get the same identity exactly
// when name and namespace are equal.
func ServiceID(tenant, name, namespace string) (spiffe.ID, error) {
	if namespace == "" {
		namespace = DefaultNamespace
	}
	if !dnsLabel(name) {
		return spiffe.ID{}, &errs.Detail{Err: ErrServiceNameInvalid, Detail: "name " + quote(name)}
	}
	if !dnsLabel(namespace) {
		return spiffe.ID{}, &errs.Detail{Err: ErrServiceNameInvalid, Detail: "namespace " + quote(namespace)}
	}
	return spiffe.ID{TenantID: tenant, Kind: spiffe.KindService, Name: name + "." + namespace}, nil
}

// ParseService splits the "<name>.<namespace>" segment of a service
// identity and checks both labels.
func ParseService(segment string) (name, namespace string, err error) {
	name, namespace, ok := strings.Cut(segment, ".")
	if !ok || !dnsLabel(name) || !dnsLabel(namespace) {
		return "", "", &errs.Detail{Err: ErrServiceNameInvalid, Detail: "segment " + quote(segment)}
	}
	return name, namespace, nil
}

// dnsLabel reports whether s is an RFC 1123 label: lowercase letters,
// digits and '-', 1 to 63 bytes, starting and ending with a letter or digit.
func dnsLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !alnum && (c != '-' || i == 0 || i == len(s)-1) {
			return false
		}
	}
	return true
}

func quote(s string) string { return "\"" + s + "\"" }
