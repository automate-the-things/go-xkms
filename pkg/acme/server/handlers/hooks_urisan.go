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
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net/url"

	"github.com/jeremyhahn/go-qrdb/sdk/go/clusterenroll"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// ErrURISANNotIA5 is returned when a pre-sign hook URI contains non-ASCII
// characters and therefore cannot be encoded as an IA5String GeneralName.
type ErrURISANNotIA5 struct {
	URI string
}

// Error implements the error interface.
func (e ErrURISANNotIA5) Error() string {
	return "acme: uri san is not an IA5 (ASCII) string: " + e.URI
}

// errURISANNotAbsolute is wrapped when a pre-sign hook URI has no scheme.
var errURISANNotAbsolute = errors.New("acme: uri san is not an absolute uri")

// errURISANNil is returned when a pre-sign hook grants a nil URI.
var errURISANNil = errors.New("acme: uri san is nil")

// errURISANBesideExtension is returned when the pre-sign hooks both grant a URI
// and return a finished subjectAltName extension.
var errURISANBesideExtension = errors.New(
	"acme: uri san granted beside a finished subjectAltName extension")

// subjectAltNameOID is the subjectAltName extension (RFC 5280 section 4.2.1.6).
var subjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}

// NewClusterNodeURISANHook returns an OrderPreSignHook that stamps a cluster
// node's SPIFFE identity, spiffe://<trustDomain>/node/<raftAddr>, as a
// uniformResourceIdentifier SubjectAltName in the IDevID issued through the
// TCG-CSR-IDEVID (enroll-01) path. Peers trust that URI to name a cluster
// member, so it is granted only on three conditions:
//
//   - the order carries one identifier and one authorization, a
//     permanent-identifier: the CSR may answer any enroll-01 activation of
//     its order, so with a second device the address could be one device's
//     and the certified key the other's. A joining node orders one,
//   - that identifier is exactly one of the members' Raft addresses
//     (host:port, as configured; a different port is a different
//     identifier), and
//   - enroll-01, and no other challenge, validated the order: the dial that
//     proved a genuine TPM activated a credential reached the address the
//     identifier names.
//
// members maps replica ID to Raft address; the hook copies it, so later
// changes to the map do not affect it.
//
// The URI is granted as a name, through OrderPreSignHookContext.URIs, and the
// hook returns no extension: the CA encodes it in the IDevID's one
// subjectAltName extension with the otherNames TCG DevID v1 r12 section 8.1
// requires. Otherwise the hook leaves the certificate unchanged. It returns an
// error — aborting issuance — only when the URI is not an absolute URI or
// cannot be encoded as an IA5String.
func NewClusterNodeURISANHook(trustDomain string, members map[uint64]string) OrderPreSignHook {
	memberAddrs := make(map[string]struct{}, len(members))
	for _, addr := range members {
		if addr != "" {
			memberAddrs[addr] = struct{}{}
		}
	}
	return func(ctx *OrderPreSignHookContext) ([]pkix.Extension, error) {
		if ctx == nil || !ctx.IsTCGCSR || ctx.Order == nil || !validatedByEnroll01Only(ctx.ValidatedChallenges) {
			return nil, nil
		}
		if !hasOneAuthorization(ctx.Order) {
			return nil, nil
		}
		permanentID := orderPermanentIdentifier(ctx.Order)
		if _, member := memberAddrs[permanentID]; !member {
			return nil, nil
		}
		uri, err := parseURISAN(clusterenroll.NodeURI(trustDomain, permanentID))
		if err != nil {
			return nil, err
		}
		ctx.URIs = append(ctx.URIs, uri)
		return nil, nil
	}
}

// validatedByEnroll01Only reports whether enroll-01 is the one attestation
// challenge that validated the order.
func validatedByEnroll01Only(validatedChallenges []string) bool {
	return len(validatedChallenges) == 1 && validatedChallenges[0] == common.ChallengeTypeEnroll01
}

// hasOneAuthorization reports whether order carries one identifier and no more
// than one authorization, so that what validated the order validated that
// identifier.
func hasOneAuthorization(order *entities.ACMEOrder) bool {
	return len(order.Identifiers) == 1 && len(order.Authorizations) <= 1
}

// orderPermanentIdentifier returns the order's first permanent-identifier
// value, or "" when the order carries none.
func orderPermanentIdentifier(order *entities.ACMEOrder) string {
	for _, identifier := range order.Identifiers {
		if identifier.Type == common.AuthzTypePermanentIdentifier {
			return identifier.Value
		}
	}
	return ""
}

// parseURISAN parses a uniformResourceIdentifier subject alternative name,
// which RFC 5280 section 4.2.1.6 restricts to an IA5String and an absolute URI.
// The CA skips a name it cannot use, so what is no URI is refused here.
func parseURISAN(uri string) (*url.URL, error) {
	for i := 0; i < len(uri); i++ {
		if uri[i] > 127 {
			return nil, ErrURISANNotIA5{URI: uri}
		}
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		return nil, err
	}
	if !parsed.IsAbs() {
		return nil, &url.Error{Op: "parse", URL: uri, Err: errURISANNotAbsolute}
	}
	return parsed, nil
}

// withURISANs returns sans with the names the pre-sign hooks granted added,
// allocating it when it is nil and there is a name to add. It returns an error,
// and leaves sans as it was, when the CA would issue the certificate without a
// granted name: when a URI is nil or parseURISAN refuses it, or when hookExts,
// the extensions the hooks returned, hold a subjectAltName, which takes the
// place of every name in sans.
func withURISANs(
	sans *ca.SubjectAlternativeNames, uris []*url.URL, hookExts []pkix.Extension,
) (*ca.SubjectAlternativeNames, error) {
	if len(uris) == 0 {
		return sans, nil
	}
	for _, ext := range hookExts {
		if ext.Id.Equal(subjectAltNameOID) {
			return nil, errURISANBesideExtension
		}
	}
	names := make([]string, 0, len(uris))
	for _, uri := range uris {
		if uri == nil {
			return nil, errURISANNil
		}
		name := uri.String()
		if _, err := parseURISAN(name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	if sans == nil {
		sans = &ca.SubjectAlternativeNames{}
	}
	sans.URIs = append(sans.URIs, names...)
	return sans, nil
}
