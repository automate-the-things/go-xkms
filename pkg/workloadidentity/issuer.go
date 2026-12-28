package workloadidentity

import (
	"crypto/x509"
	"errors"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
)

var (
	// ErrSVIDTenantCARequired is returned when the tenant of a service
	// identity has no signing CA of its own: an SVID is never signed by the
	// global CA, so that each tenant's trust bundle is its own CA.
	ErrSVIDTenantCARequired = errors.New("workloadidentity: x509-svid requires a tenant with its own signing CA")

	// ErrSVIDCSRName is returned when a CSR asks for a name the certificate
	// of its service would not carry.
	ErrSVIDCSRName = errors.New("workloadidentity: the CSR asks for a name other than its service's")
)

// LifetimeSeconds is Lifetime for a request that counts in seconds.
func LifetimeSeconds(seconds int64) (time.Duration, error) {
	// Compared before the conversion: a large count would overflow a
	// time.Duration and could come out inside the bounds.
	if seconds < 0 || seconds > int64(MaxLifetime/time.Second) {
		return 0, &errs.Detail{Err: ErrSVIDLifetimeInvalid, Detail: strconv.FormatInt(seconds, 10) + " seconds"}
	}
	return Lifetime(time.Duration(seconds) * time.Second)
}

// CheckCSR refuses a CSR that asks for a name the certificate of the service
// id would not carry. The CA stamps the URI name and the tenant's
// organizational unit itself, so the CSR may repeat them, and the service's
// name as its common name, but may ask for no other.
func CheckCSR(csr *x509.CertificateRequest, id spiffe.ID) error {
	if len(csr.DNSNames) > 0 || len(csr.IPAddresses) > 0 || len(csr.EmailAddresses) > 0 {
		return &errs.Detail{Err: ErrSVIDCSRName, Detail: "x509-svid CSR must not contain DNS, IP or email names"}
	}
	if len(csr.URIs) > 1 || (len(csr.URIs) == 1 && csr.URIs[0].String() != id.String()) {
		return &errs.Detail{Err: ErrSVIDCSRName, Detail: "x509-svid CSR may carry only the SPIFFE ID " + id.String()}
	}
	if cn := csr.Subject.CommonName; cn != "" && cn != id.Name {
		return &errs.Detail{Err: ErrSVIDCSRName, Detail: "x509-svid CSR CommonName must be empty or the service name " + id.Name}
	}
	if ou := csr.Subject.OrganizationalUnit; len(ou) > 1 || (len(ou) == 1 && ou[0] != id.TenantID) {
		return &errs.Detail{Err: ErrSVIDCSRName, Detail: "x509-svid CSR OrganizationalUnit must be empty or the tenant " + id.TenantID}
	}
	return nil
}
