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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	endorse01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/endorse-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// maxOrderIdentifiers is the most identifiers one new-order request may
// carry. Each identifier creates an authorization and its challenges in
// storage, and ChallengeHandler rescans an account's authorizations, so an
// unbounded list turns a single request into unbounded work. 100 matches the
// widely deployed public-CA limit on names per certificate.
const maxOrderIdentifiers = 100

type NewOrderRequest struct {
	Identifiers []entities.ACMEIdentifier `yaml:"identifiers" json:"identifiers"`
	NotBefore   string                    `yaml:"not-before" json:"notBefore,omitempty"`
	NotAfter    string                    `yaml:"not-after" json:"notAfter,omitempty"`

	// Profile names a certificate profile from the directory's
	// meta.profiles (draft-aaron-acme-profiles); empty is no profile.
	Profile string `yaml:"profile" json:"profile,omitempty"`

	// Replaces is the RFC 9773 Section 5 certificate identifier of a
	// certificate of this account the order replaces; empty is none.
	Replaces string `yaml:"replaces" json:"replaces,omitempty"`
}

func (s *RestService) NewOrderHandler(w http.ResponseWriter, r *http.Request) {

	s.logger.Debug("NewOrderHandler", "method", r.Method, "url", r.URL)
	ctx := r.Context()

	account, payload, err := s.parseKID(ctx, r)
	if err != nil {
		s.logger.Error("NewOrderHandler: parseKID failed", "error", err.Error())
		s.writeProblemWithNonce(w, s.signedRequestProblem(err))
		return
	}

	// The raw members shadow the strings of NewOrderRequest: they tell an absent
	// member, which is nil, from one that is empty or null.
	var req struct {
		NewOrderRequest
		NotBefore json.RawMessage `json:"notBefore"`
		NotAfter  json.RawMessage `json:"notAfter"`
	}

	// Parse the payload
	if err := json.Unmarshal(payload, &req); err != nil {
		errResp := common.MalformedError("Invalid JSON payload", nil)
		writeError(w, errResp)
		return
	}

	// RFC 8555 Section 6.7 "malformed": the request as a whole is refused,
	// not any single identifier in it (which is what rejectedIdentifier
	// means), and nothing is persisted.
	if len(req.Identifiers) == 0 {
		writeError(w, common.MalformedError("Order has no identifiers", nil))
		return
	}
	// The issuer's profile decides a certificate's validity. Section 7.4 has
	// the server issue with the requested dates or refuse the order, so the
	// presence of a member decides, whatever its value.
	if req.NotBefore != nil || req.NotAfter != nil {
		writeError(w, common.MalformedError("notBefore and notAfter are not supported: the certificate profile sets the validity", nil))
		return
	}
	if len(req.Identifiers) > maxOrderIdentifiers {
		writeError(w, common.MalformedError(fmt.Sprintf(
			"Order has %d identifiers; at most %d are allowed", len(req.Identifiers), maxOrderIdentifiers), nil))
		return
	}

	if req.Profile != "" {
		if _, ok := orderProfiles[req.Profile]; !ok {
			writeError(w, common.InvalidProfile(fmt.Sprintf("Profile %q is not offered by this server", req.Profile)))
			return
		}
	}
	// A suspended or disabled tenant's account orders nothing.
	if err := s.checkTenantOperational(ctx, account.TenantID); err != nil {
		writeError(w, tenantSigningCAProblem(err))
		return
	}

	isSVID := req.Profile == ca.ProfileNameX509SVID
	if isSVID {
		if err := s.authorizeSVIDOrder(ctx, account, req.Identifiers); err != nil {
			writeError(w, svidOrderProblem(err))
			return
		}
	}

	authorizationDAO, err := s.storageFactory.AuthorizationDAO(account.ID)
	if err != nil {
		writeError(w, common.ServerInternal("Failed to create authorization DAO"))
		return
	}

	orderDAO, err := s.storageFactory.OrderDAO(account.ID)
	if err != nil {
		writeError(w, common.ServerInternal("Failed to create order DAO"))
		return
	}

	// RFC 9773 Section 5: a "replaces" names a certificate of this account
	// that shares an identifier with the order and no other processing or
	// valid order replaces. Nothing is persisted before it holds.
	var replaces string
	if req.Replaces != "" {
		canonical, problem := s.checkReplaces(ctx, orderDAO, req.Replaces, req.Identifiers)
		if problem != nil {
			writeError(w, problem)
			return
		}
		replaces = canonical
	}

	orderID, err := GenerateID()
	if err != nil {
		writeError(w, common.ServerInternal("Failed to generate order ID"))
		return
	}

	orderURL := fmt.Sprintf("%s/acme/order/%d", s.baseRESTURI, orderID)
	finalizeURL := fmt.Sprintf("%s/acme/order/%d/finalize", s.baseRESTURI, orderID)

	// Validate identifiers
	authzURLs := []string{}
	for _, id := range req.Identifiers {

		// An x509-svid identifier was authorized by the account's tenant
		// binding above; it has no challenges to create.
		if isSVID {
			authzURL, err := s.saveSVIDAuthorization(ctx, authorizationDAO, account.ID, orderID, id)
			if err != nil {
				s.logger.Error("Failed to save authorization", "error", err, "accountID", account.ID)
				writeError(w, common.ServerInternal("Failed to save authorization"))
				return
			}
			authzURLs = append(authzURLs, authzURL)
			continue
		}

		// Validate the identifier type
		switch id.Type {
		case common.AuthzTypeDNS, common.AuthzTypeIP, common.AuthzTypePermanentIdentifier:
			// Valid identifier type
		default:
			writeError(w, common.UnsupportedIdentifier("Unsupported authorization identifier"))
			return
		}

		if !s.challengePolicy.IsIdentifierTypeEnabled(id.Type) {
			writeError(w, common.UnsupportedIdentifier(
				fmt.Sprintf("Identifier type %q is disabled by policy", id.Type)))
			return
		}

		// RFC 1035 (DNS) / RFC 8738 (IP) / minimal (permanent-identifier)
		// syntax validation. A malformed identifier is a client error,
		// regardless of what the server's issuance policy allows.
		if err := validateIdentifierFormat(id); err != nil {
			writeError(w, common.MalformedError(err.Error(), nil))
			return
		}

		// Domain/FQDN/wildcard/CIDR blocklist, public-suffix, and
		// reserved-IP policy enforcement. The identifier is well-formed but
		// the server refuses to issue for it (RFC 8555 rejectedIdentifier).
		if err := s.checkIdentifierPolicy(id); err != nil {
			writeError(w, common.RejectedIdentifier(err.Error()))
			return
		}

		domain := id.Value
		isWildcard := false
		if id.Type == common.AuthzTypeDNS && strings.HasPrefix(domain, "*.") {
			isWildcard = true
			domain = strings.TrimPrefix(domain, "*.")
		}

		// Skip the issued check - the CA will handle duplicate certificate checks
		// if needed during signing

		// Create authorization
		authzID, err := GenerateID()
		if err != nil {
			writeError(w, common.ServerInternal("Failed to generate authorization ID"))
			return
		}
		authzURL := fmt.Sprintf("%s/acme/authz/%d", s.baseRESTURI, authzID)

		// Create challenge (pass isWildcard to restrict HTTP-01 for wildcard domains per RFC 8555)
		challenges, err := s.createChallenges(account.ID, authzID, id, isWildcard)
		var ipErr *ErrIPIdentifierNotValidatable
		if errors.As(err, &ipErr) {
			writeError(w, ipErr.Problem())
			return
		}
		if err != nil {
			writeError(w, common.ServerInternal("Failed to create authorization challenge"))
			return
		}

		// Save authorization
		authorization := &entities.ACMEAuthorization{
			ID:        authzID,
			OrderID:   orderID,
			AccountID: account.ID,
			Status:    common.StatusPending,
			Expires:   time.Now().Add(7 * 24 * time.Hour).Format(time.RFC3339),
			Identifier: entities.ACMEIdentifier{
				Type:  id.Type,
				Value: domain,
			},
			Challenges: challenges,
			Wildcard:   isWildcard,
			URL:        authzURL,
		}
		if err := authorizationDAO.Save(ctx, authorization); err != nil {
			s.logger.Error("Failed to save authorization", "error", err, "authzID", authzID, "accountID", account.ID)
			writeError(w, common.ServerInternal(fmt.Sprintf("Failed to save authorization: %v", err)))
			return
		}
		for range challenges {
			metrics.IncPendingChallenges()
		}

		authzURLs = append(authzURLs, authzURL)
	}

	// Every authorization of an x509-svid order is already valid, so the
	// order is ready for finalization from the start (RFC 8555 Section 7.1.6).
	status := common.StatusPending
	if isSVID {
		status = common.StatusReady
	}

	order := &entities.ACMEOrder{
		ID:             orderID,
		AccountID:      account.ID,
		Status:         status,
		Profile:        req.Profile,
		Replaces:       replaces,
		Expires:        time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		Identifiers:    req.Identifiers,
		Authorizations: authzURLs,
		Finalize:       finalizeURL,
		URL:            orderURL,
	}

	if err := orderDAO.Save(ctx, order); err != nil {
		writeError(w, common.ServerInternal("Failed to save order"))
		return
	}
	metrics.IncActiveOrders()
	if account.TenantID != "" {
		metrics.IncTenantActiveOrders(account.TenantID)
	}

	orderIdentifiers := make([]string, 0, len(order.Identifiers))
	for _, identifier := range order.Identifiers {
		orderIdentifiers = append(orderIdentifiers, identifier.Value)
	}
	if auditErr := s.recordAudit(audit.EventOrderCreated, audit.LogOrderCreated(auditContext(r), s.auditLog,
		auditAccountID(account.ID), strconv.FormatUint(order.ID, 10), orderIdentifiers)); auditErr != nil {
		writeError(w, common.ServerInternal("Failed to record audit event"))
		return
	}

	// Respond with the order object
	w.Header().Set("Location", orderURL)
	s.orderResponse(w, order, http.StatusCreated)
}

// Create challenges for the given account and authorization
// isWildcard indicates if the identifier is a wildcard domain (e.g., *.example.com)
// Per RFC 8555, wildcard domains MUST only use DNS-01 challenge (HTTP-01 not allowed)
func (s *RestService) createChallenges(accountID, authzID uint64, id entities.ACMEIdentifier, isWildcard bool) ([]entities.ACMEChallenge, error) {

	switch id.Type {
	case common.AuthzTypeDNS, common.AuthzTypeIP, common.AuthzTypePermanentIdentifier:
		// Supported identifier type
	default:
		s.logger.Error("Unsupported identifier type", "type", id.Type)
		return []entities.ACMEChallenge{}, caerrors.UnsupportedIdentifierError("unsupported identifier type: %s", id.Type)
	}

	// The challenge policy's wildcard restriction (RFC 8555 Section 7.1.4:
	// wildcards MUST only use dns-01) is keyed off a "*."-prefixed value.
	value := id.Value
	if isWildcard && !strings.HasPrefix(value, "*.") {
		value = "*." + value
	}

	// Candidates the policy allows for this identifier, intersected with the
	// challenge verifiers actually registered for this server (a challenge
	// type the policy allows but no verifier is registered for cannot be
	// offered).
	candidates := s.challengePolicy.AllowedChallenges(id.Type, value)

	// Attestation never authorizes an "ip" identifier (go-xkms#828), so none
	// is offered for one however the policy lists it.
	var challengeTypes []string
	for _, challengeType := range candidates {
		if !s.verifierRegistered(challengeType) {
			continue
		}
		if id.Type == common.AuthzTypeIP && isEnrollXChallenge(challengeType) {
			continue
		}
		challengeTypes = append(challengeTypes, challengeType)
	}

	// An "ip" identifier with nothing left to offer can never validate. That
	// is the server declining the identifier, not a server fault, whether the
	// policy listed only attestation challenges or listed others that have no
	// verifier registered here.
	if id.Type == common.AuthzTypeIP && len(challengeTypes) == 0 {
		return []entities.ACMEChallenge{}, &ErrIPIdentifierNotValidatable{Value: id.Value}
	}

	s.logger.Info("Challenge types selected",
		"identifier_type", id.Type,
		"identifier_value", id.Value,
		"is_wildcard", isWildcard,
		"count", len(challengeTypes),
		"types", challengeTypes)

	if len(challengeTypes) == 0 {
		s.logger.Error("No challenges configured for identifier type", "type", id.Type)
		return []entities.ACMEChallenge{}, caerrors.InternalServerError("no challenges configured for identifier type: %s", id.Type)
	}

	// Create a final list of challenge objects to return to the client
	challenges := make([]entities.ACMEChallenge, len(challengeTypes))
	for i, challengeType := range challengeTypes {

		token, err := GenerateToken()
		if err != nil {
			return []entities.ACMEChallenge{}, err
		}

		challengeID, err := GenerateID()
		if err != nil {
			return []entities.ACMEChallenge{}, err
		}

		challengeURL := fmt.Sprintf("%s/acme/challenge/%d", s.baseRESTURI, challengeID)

		challenges[i] = entities.ACMEChallenge{
			ID:              challengeID,
			Type:            challengeType,
			URL:             challengeURL,
			Status:          common.StatusPending,
			Token:           string(token),
			AccountID:       accountID,
			AuthorizationID: authzID,
		}

		// endorse-01 carries a one-time nonce that hardware evidence must
		// bind (go-xkms#2819).
		if IsEndorseChallengeType(challengeType) {
			nonce, err := endorse01.NewNonce()
			if err != nil {
				return []entities.ACMEChallenge{}, err
			}
			challenges[i].Nonce = nonce
		}
	}

	return challenges, nil
}

// verifierRegistered reports whether a verifier that ChallengeHandler would
// accept is registered for challengeType: an attesting verifier for an
// attestation challenge (a plain verifier function would be refused, so the
// challenge is not offered), a verifier function for any other type.
func (s *RestService) verifierRegistered(challengeType string) bool {
	if isEnrollXChallenge(challengeType) {
		return s.attestingVerifiers[challengeType] != nil
	}
	_, registered := s.challengeMap[challengeType]
	return registered
}
