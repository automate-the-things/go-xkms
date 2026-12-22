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

package handlers

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// SPEC row publisher-identity (#3556): a publisher certificate for a DNS
// name is issued only after a DNS-01 challenge for that name. The checks
// below are that gate: a publisher order names exactly one DNS name, its
// authorization offers only dns-01, and finalization refuses unless dns-01
// is the challenge that validated it. The order names the profile
// ca.ProfileNamePublisher, and the certificate is issued under that profile.

var (
	// errPublisherIdentifierRequired is returned when a publisher order does
	// not name exactly one DNS identifier.
	errPublisherIdentifierRequired = errors.New("handlers: a publisher order names exactly one dns identifier")

	// errPublisherWildcard is returned when a publisher order names a
	// wildcard: a publisher is one name, the name its DNS-01 proves.
	errPublisherWildcard = errors.New("handlers: a publisher order names no wildcard")

	// errPublisherIdentifierInvalid is returned when a publisher order's DNS
	// name is not in canonical form: lower case, no trailing dot.
	errPublisherIdentifierInvalid = errors.New("handlers: the publisher dns name is not canonical")

	// errPublisherResidencyUnproved is returned at finalization of a
	// publisher order: the request carries no evidence that the CSR key is
	// resident in the KMS or a hardware token, which the profile requires.
	errPublisherResidencyUnproved = errors.New("handlers: publisher issuance requires evidence that the key is KMS- or hardware-resident, which ACME finalize does not carry yet")

	// errPublisherDNS01Unavailable is returned when no dns-01 challenge can
	// be offered for a publisher order's name.
	errPublisherDNS01Unavailable = errors.New("handlers: no dns-01 challenge can be offered for the publisher name")

	// errPublisherNotDNS01Validated is returned at finalization when a
	// publisher order's name was not validated by a dns-01 challenge.
	errPublisherNotDNS01Validated = errors.New("handlers: the publisher name was not validated by dns-01")
)

// publisherIdentifier reads the one DNS name a publisher order names and
// checks that it is a single, canonical, non-wildcard name.
func publisherIdentifier(identifiers []entities.ACMEIdentifier) (string, error) {
	if len(identifiers) != 1 || identifiers[0].Type != common.AuthzTypeDNS {
		return "", errPublisherIdentifierRequired
	}
	name := identifiers[0].Value
	if strings.HasPrefix(name, "*.") {
		return "", &errs.Detail{Err: errPublisherWildcard, Detail: name}
	}
	if name == "" || name != strings.ToLower(name) || strings.HasSuffix(name, ".") {
		return "", &errs.Detail{Err: errPublisherIdentifierInvalid, Detail: name}
	}
	return name, nil
}

// publisherChallenges keeps only the dns-01 challenges of the challenges
// an authorization would offer, and refuses when none is left: a publisher
// name is proven by DNS-01 or not at all.
func publisherChallenges(offered []entities.ACMEChallenge) ([]entities.ACMEChallenge, error) {
	kept := make([]entities.ACMEChallenge, 0, 1)
	for _, challenge := range offered {
		if challenge.Type == common.ChallengeTypeDNS01 {
			kept = append(kept, challenge)
		}
	}
	if len(kept) == 0 {
		return nil, errPublisherDNS01Unavailable
	}
	return kept, nil
}

// requirePublisherDNS01 checks, at finalization, the authorizations of a
// publisher order for name: there is at least one, each is valid for
// exactly that name and not a wildcard, a dns-01 challenge validated it,
// and no challenge of any other type did. Anything else, an empty set
// included, is refused.
func requirePublisherDNS01(name string, authorizations []*entities.ACMEAuthorization) error {
	if len(authorizations) == 0 {
		return &errs.Detail{Err: errPublisherNotDNS01Validated, Detail: name + ": the order has no authorization"}
	}
	for _, authz := range authorizations {
		if authz == nil {
			return &errs.Detail{Err: errPublisherNotDNS01Validated, Detail: name + ": an authorization is missing"}
		}
		if authz.Status != common.StatusValid {
			return &errs.Detail{Err: errPublisherNotDNS01Validated, Detail: name + ": an authorization is " + authz.Status}
		}
		if authz.Identifier.Type != common.AuthzTypeDNS || authz.Identifier.Value != name || authz.Wildcard {
			return &errs.Detail{Err: errPublisherNotDNS01Validated, Detail: name + ": an authorization is for another name"}
		}
		byDNS01 := false
		for _, challenge := range authz.Challenges {
			if challenge.Status != common.StatusValid {
				continue
			}
			if challenge.Type != common.ChallengeTypeDNS01 {
				return &errs.Detail{Err: errPublisherNotDNS01Validated, Detail: name + ": validated by " + challenge.Type}
			}
			byDNS01 = true
		}
		if !byDNS01 {
			return &errs.Detail{Err: errPublisherNotDNS01Validated, Detail: name + ": no dns-01 challenge is valid"}
		}
	}
	return nil
}

// publisherOrderProblem maps a publisher order refusal to its ACME problem.
func publisherOrderProblem(err error) *entities.Error {
	switch {
	case errors.Is(err, errPublisherIdentifierRequired), errors.Is(err, errPublisherIdentifierInvalid):
		return common.MalformedError(err.Error(), nil)
	case errors.Is(err, errPublisherWildcard):
		return common.RejectedIdentifier(err.Error())
	case errors.Is(err, errPublisherDNS01Unavailable):
		return common.RejectedIdentifier(err.Error())
	default:
		return common.Unauthorized(err.Error())
	}
}

// publisherCSRProblem checks csr against the publisher profile's request
// rules and returns a badCSR problem when it fails them, or nil.
// signingPurpose is the tenant CA purpose an order is issued under: an EK
// certificate under the tpm-endorsement intermediate, a publisher
// certificate under the code-signing one, anything else under the general
// one. Tenant.GetSigningCA falls back to the tenant's default intermediate
// when it has none for the purpose.
func signingPurpose(isEndorse01, isPublisher bool) string {
	switch {
	case isEndorse01:
		return entities.CAPurposeTPMEndorsement
	case isPublisher:
		return entities.CAPurposeCodeSigning
	default:
		return entities.CAPurposeGeneral
	}
}

func publisherCSRProblem(csr *x509.CertificateRequest) *entities.Error {
	validator, ok := ca.NewPublisherProfile().(ca.CSRValidator)
	if !ok {
		return common.ServerInternal("the publisher profile does not validate requests")
	}
	if err := validator.ValidateCSR(csr); err != nil {
		return common.BadCSR("publisher certificate request: " + err.Error())
	}
	return nil
}

// publisherFinalizeName re-reads a publisher order's name and refuses unless
// every authorization of the order was validated by dns-01 for that name.
func (s *RestService) publisherFinalizeName(ctx context.Context, accountID uint64, order *entities.ACMEOrder) (string, *entities.Error) {
	name, err := publisherIdentifier(order.Identifiers)
	if err != nil {
		return "", publisherOrderProblem(err)
	}
	authzDAO, err := s.storageFactory.AuthorizationDAO(accountID)
	if err != nil {
		s.logger.Error("Failed to create authorization DAO", "error", err, "accountID", accountID)
		return "", common.ServerInternal("Failed to create authorization DAO")
	}
	authzs, problem := s.orderAuthorizations(ctx, authzDAO, order)
	if problem != nil {
		return "", problem
	}
	if err := requirePublisherDNS01(name, authzs); err != nil {
		return "", publisherOrderProblem(err)
	}
	return name, nil
}

// verifyIssuedPublisher checks that a publisher certificate chains to the
// CA that signed it, as verifyIssued does, for the codeSigning usage it is
// issued for: every certificate of the chain must permit codeSigning. A
// certificate of the global CA must also be reported unrevoked by its store.
func (s *RestService) verifyIssuedPublisher(cert, tenantIssuer *x509.Certificate) error {
	opts := x509.VerifyOptions{KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	if tenantIssuer != nil {
		opts.Roots = x509.NewCertPool()
		opts.Roots.AddCert(tenantIssuer)
	} else {
		roots, err := s.ca.TrustedRootCertPool(cert)
		if err != nil {
			return fmt.Errorf("publisher certificate %s: trusted roots: %w", cert.Subject.CommonName, err)
		}
		intermediates, err := s.ca.TrustedIntermediateCertPool(cert)
		if err != nil {
			return fmt.Errorf("publisher certificate %s: trusted intermediates: %w", cert.Subject.CommonName, err)
		}
		opts.Roots, opts.Intermediates = roots, intermediates
	}
	if _, err := cert.Verify(opts); err != nil {
		return fmt.Errorf("publisher certificate %s: %w", cert.Subject.CommonName, err)
	}
	if tenantIssuer != nil {
		return nil
	}
	// The global CA's own Verify checks revocation; the chain check above
	// bypasses it to keep the codeSigning usage, so the lookup is made
	// here, and a store that cannot answer refuses delivery.
	revoked, err := s.ca.IsRevoked(cert.SerialNumber)
	if err != nil {
		return fmt.Errorf("publisher certificate %s: revocation lookup: %w", cert.Subject.CommonName, err)
	}
	if revoked {
		return fmt.Errorf("publisher certificate %s: serial %s is revoked", cert.Subject.CommonName, cert.SerialNumber.Text(16))
	}
	return nil
}
