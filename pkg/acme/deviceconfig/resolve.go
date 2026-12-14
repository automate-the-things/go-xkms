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

package deviceconfig

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
)

// TenantOf returns the tenant of an enrolling device: the single OU of its
// subject, so a configuration is scoped to its tenant (subject OU). A subject
// with no OU, or an empty one, returns ErrTenantRequired; a subject with more
// than one OU returns ErrTenantAmbiguous.
func TenantOf(subject pkix.Name) (string, error) {
	switch len(subject.OrganizationalUnit) {
	case 0:
		return "", ErrTenantRequired
	case 1:
		if subject.OrganizationalUnit[0] == "" {
			return "", ErrTenantRequired
		}
		return subject.OrganizationalUnit[0], nil
	default:
		return "", ErrTenantAmbiguous
	}
}

// ResolveEnrollment returns the configuration the enrolling device's tenant
// defined for it: the tenant is TenantOf(subject), and the record must match
// the public key of ekCert (stored as the key or its digest) and mac. The
// caller passes the activation's EK certificate (enroll01.Activation
// EKCertificate), so this package does not depend on the challenge package.
//
// A nil ekCert returns ErrEKRequired; a subject naming no single tenant
// returns ErrTenantRequired or ErrTenantAmbiguous. When the tenant defined no
// configuration for this EK and MAC the error is ErrNoConfiguration: the
// signal the ACME server uses to send the device to endorse-01 instead.
func (s *Store) ResolveEnrollment(ctx context.Context, subject pkix.Name, ekCert *x509.Certificate, mac net.HardwareAddr) (*DeviceConfiguration, error) {
	tenantID, err := TenantOf(subject)
	if err != nil {
		return nil, err
	}
	if ekCert == nil {
		return nil, ErrEKRequired
	}
	return s.Lookup(ctx, tenantID, ekCert.PublicKey, mac)
}
