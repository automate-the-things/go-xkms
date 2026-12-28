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
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-jose/go-jose/v4"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// Revocation statuses (for /revoke-cert)
const (
	RevocationReasonUnspecified          = 0 // Unspecified reason for revocation
	RevocationReasonKeyCompromise        = 1 // The key associated with the certificate has been compromised
	RevocationReasonCACertCompromise     = 2 // The issuing CA certificate has been compromised
	RevocationReasonAffiliationChanged   = 3 // The entity's affiliation with the domain has changed
	RevocationReasonSuperseded           = 4 // The certificate has been superseded by another certificate
	RevocationReasonCessationOfOperation = 5 // The entity has ceased its operations (e.g., the domain is no longer used)
	RevocationReasonCertificateHold      = 6 // The certificate is placed on hold (temporary revocation)
)

type RevokeCertRequest struct {
	Certificate string `json:"certificate"`
	Reason      int    `json:"reason,omitempty"`
}

func (s *RestService) RevokeCertHandler(w http.ResponseWriter, r *http.Request) {

	s.logger.Debug("RevokeCertHandler", "method", r.Method, "url", r.URL)
	ctx := r.Context()

	requester, payload, problem := s.authenticateRevocation(r)
	if problem != nil {
		s.writeProblemWithNonce(w, problem)
		return
	}

	var revokeRequest RevokeCertRequest
	if err := json.Unmarshal(payload, &revokeRequest); err != nil {
		writeError(w, common.MalformedError("Invalid request payload", nil))
		return
	}

	certDER, err := base64.RawURLEncoding.DecodeString(revokeRequest.Certificate)
	if err != nil {
		writeError(w, common.MalformedError("Invalid certificate encoding", nil))
		return
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		writeError(w, common.MalformedError("Invalid certificate format", nil))
		return
	}

	reason := revokeRequest.Reason
	// RFC 5280 §5.3.1 leaves 7 and anything outside 0-10 unassigned; RFC
	// 8555 §7.6 answers such a reason with badRevocationReason.
	if !ca.IsValidRevocationReason(reason) {
		writeError(w, common.BadRevocationReason("Invalid revocation reason: unassigned reason code"))
		return
	}

	certificateDAO, err := s.storageFactory.CertificateDAO()
	if err != nil {
		writeError(w, common.ServerInternal("Failed to create certificate DAO"))
		return
	}
	requestedSerial := cert.SerialNumber.Text(16)
	entity, err := certificateDAO.Get(ctx, entities.StringToEntityID(requestedSerial))
	if err != nil {
		writeError(w, s.storeReadProblem(err, "certificate"))
		return
	}

	// The DAO row is keyed by a 64-bit hash of the serial (entities.StringToEntityID),
	// not the serial itself, so an astronomically unlikely hash collision
	// between two different certificates would otherwise let this revoke the
	// WRONG certificate instead of reporting not-found.
	if entity.Serial != requestedSerial {
		s.logger.Error("Certificate storage row collision on revoke",
			slog.String("requested_serial", requestedSerial),
			slog.String("stored_serial", entity.Serial))
		writeError(w, common.MalformedError("Certificate not found", nil))
		return
	}

	// The submitted certificate only carries a serial number that was used
	// to look up the stored record above; its other fields (subject, SANs,
	// signature) are entirely attacker-controlled. A self-signed certificate
	// forged with a victim's serial number would otherwise sail through
	// authorization using names the attacker chose. Requiring byte-equality
	// with the certificate this server actually issued closes that gap, and
	// every authorization decision below uses the STORED certificate's
	// identities, never the submitted one's.
	storedCert, err := parseStoredCertificatePEM(entity.PEM)
	if err != nil {
		s.logger.Error("Failed to parse stored certificate record",
			requester.logAttr(),
			slog.String("serial", cert.SerialNumber.String()),
			slog.String("error", err.Error()))
		writeError(w, common.ServerInternal("Failed to parse stored certificate"))
		return
	}
	if !bytes.Equal(cert.Raw, storedCert.Raw) {
		s.logger.Warn("Revocation request certificate does not match stored record",
			requester.logAttr(),
			slog.String("serial", cert.SerialNumber.String()))

		if auditErr := s.recordAudit(audit.EventAuthorizationFailed, s.auditLog.LogWithContext(auditContext(r),
			audit.EventAuthorizationFailed,
			requester.actor(),
			"certificate:"+cert.SerialNumber.String(),
			"revoke",
			audit.ResultFailure,
			map[string]interface{}{
				"serial_number":     cert.SerialNumber.String(),
				"unauthorized_kind": "submitted certificate does not match stored record",
			})); auditErr != nil {
			writeError(w, common.ServerInternal("Failed to record audit event"))
			return
		}
		writeError(w, common.Unauthorized("Certificate does not match the certificate on record"))
		return
	}

	if problem := s.authorizeRevocation(r, requester, storedCert); problem != nil {
		writeError(w, problem)
		return
	}

	s.logger.Info("Authorization verified for certificate revocation",
		requester.logAttr(),
		slog.String("serial", cert.SerialNumber.String()))

	// RFC 8555 Section 7.6: a certificate that is already revoked is answered
	// with alreadyRevoked. Only a requester that may revoke it learns so.
	// An audit event that the revocation left outstanding is written first.
	if entity.Status == common.StatusRevoked {
		if err := s.completeRevocationAudit(ctx, certificateDAO, entity); err != nil {
			writeError(w, common.ServerInternal("Failed to record audit event"))
			return
		}
		writeError(w, common.AlreadyRevoked("Certificate is already revoked"))
		return
	}

	// Revoke the certificate with the canonical CA revocation entry point
	// (mirroring pkg/acme/admin/service.go's RevokeCertificate) before
	// touching the ACME record, so the CA's revocation list and any CRL it
	// publishes actually reflect the revocation instead of only the ACME
	// bookkeeping. The CA may know a revocation this record does not (an
	// operator revoked it, or an earlier request failed after the CA's
	// part): the record is then brought up to date, with its audit record,
	// before the refusal.
	revokeErr := s.ca.RevokeCert(ctx, storedCert, ca.RevokeOptions{Reason: reason})
	alreadyRevoked := errors.Is(revokeErr, ca.ErrAlreadyRevoked)
	if revokeErr != nil && !alreadyRevoked {
		s.logger.Error("Failed to revoke certificate with CA",
			slog.String("serial", cert.SerialNumber.String()),
			slog.String("error", revokeErr.Error()))
		writeError(w, common.ServerInternal("Failed to revoke certificate"))
		return
	}

	// The audit event is stored with the status. The request that stores the
	// revocation can still fail to write the event; the next one then does.
	entity.Status = common.StatusRevoked
	if s.auditLog.Enabled() {
		entity.RevocationAudit = newRevocationEvent(r, requester, cert.SerialNumber.String(), reason)
	}

	if err := certificateDAO.Save(ctx, entity); err != nil {
		s.logger.Error("Failed to store the certificate's revocation",
			slog.String("serial", cert.SerialNumber.String()),
			slog.String("error", err.Error()))
		writeError(w, common.ServerInternal("Failed to update certificate status"))
		return
	}

	s.logger.Debug("Revoked certificate", slog.String("serial", cert.SerialNumber.String()))
	metrics.NewMetricsCollector(requester.tenantID()).RecordCertificateRevoked()
	if err := s.completeRevocationAudit(ctx, certificateDAO, entity); err != nil {
		writeError(w, common.ServerInternal("Failed to record audit event"))
		return
	}

	if alreadyRevoked {
		writeError(w, common.AlreadyRevoked("Certificate is already revoked"))
		return
	}

	nonce, err := s.generateNonce()
	if err != nil {
		writeError(w, common.ServerInternal("Unable to generate nonce"))
		return
	}
	w.Header().Set("Replay-Nonce", nonce)
	w.WriteHeader(http.StatusOK)
}

// revocationRequester is the party that signed a revocation request. RFC 8555
// Section 7.6 allows two: an account, named by "kid", or the holder of the
// certificate's own key, sent as "jwk". Exactly one field is set.
type revocationRequester struct {
	account *entities.ACMEAccount
	jwk     *jose.JSONWebKey
}

// actor names the requester in an audit record. A request signed by a key
// belongs to no account, so the record carries the key's fingerprint.
func (q revocationRequester) actor() string {
	if q.account != nil {
		return auditAccountRef(q.account.ID)
	}
	return "jwk:" + auditKeyFingerprint(q.jwk.Key)
}

// logAttr names the requester in a log line.
func (q revocationRequester) logAttr() slog.Attr {
	if q.account != nil {
		return slog.Uint64("account_id", q.account.ID)
	}
	return slog.String("jwk_fingerprint", auditKeyFingerprint(q.jwk.Key))
}

// tenantID is the tenant the revocation is counted for. It is empty for a
// request signed by a key: neither the request nor the certificate record
// names a tenant, so only the global counter moves.
func (q revocationRequester) tenantID() string {
	if q.account != nil {
		return q.account.TenantID
	}
	return ""
}

// authenticateRevocation verifies the request's JWS and returns who signed it,
// with the payload. Only a "jwk" without a "kid" selects the certificate-key
// path. Everything else goes to parseKID, which refuses a header that carries
// both or neither before it takes the nonce.
func (s *RestService) authenticateRevocation(r *http.Request) (revocationRequester, []byte, *entities.Error) {
	if signedByEmbeddedKey(r) {
		jwk, payload, err := s.parseJWS(r)
		if err != nil {
			return revocationRequester{}, nil, s.signedRequestProblem(err)
		}
		return revocationRequester{jwk: jwk}, payload, nil
	}

	account, payload, err := s.parseKID(r.Context(), r)
	if err != nil {
		return revocationRequester{}, nil, s.signedRequestProblem(err)
	}
	if account.Status != common.StatusValid {
		return revocationRequester{}, nil, common.Unauthorized("Account is not active")
	}
	return revocationRequester{account: account}, payload, nil
}

// signedByEmbeddedKey reports whether the protected header carries a "jwk" and
// no "kid". It verifies nothing and leaves the nonce alone.
func signedByEmbeddedKey(r *http.Request) bool {
	body, err := server.RequestBody(r)
	if err != nil {
		return false
	}
	jws, err := parseFlattenedJWS(body)
	if err != nil {
		return false
	}
	header := jws.Signatures[0].Header
	return header.JSONWebKey != nil && header.KeyID == ""
}

// authorizeRevocation decides whether the requester may revoke storedCert, the
// certificate this server issued. It must never be given the submitted one.
// It returns nil when the revocation is allowed.
func (s *RestService) authorizeRevocation(r *http.Request, requester revocationRequester, storedCert *x509.Certificate) *entities.Error {
	if requester.account != nil {
		return s.authorizeAccountRevocation(r, requester.account, storedCert)
	}
	if isCertificateKey(requester.jwk, storedCert) {
		return nil
	}

	serial := storedCert.SerialNumber.String()
	s.logger.Warn("Revocation request signed by a key that is not the certificate's",
		requester.logAttr(),
		slog.String("serial", serial))
	if auditErr := s.recordAudit(audit.EventAuthorizationFailed, s.auditLog.LogWithContext(auditContext(r),
		audit.EventAuthorizationFailed,
		requester.actor(),
		"certificate:"+serial,
		"revoke",
		audit.ResultFailure,
		map[string]interface{}{
			"serial_number":     serial,
			"unauthorized_kind": "request key is not the certificate's key",
		})); auditErr != nil {
		return common.ServerInternal("Failed to record audit event")
	}
	return common.Unauthorized("Request key is not the key of the certificate")
}

// isCertificateKey reports whether jwk is the public key of cert. A private or
// symmetric jwk, and a certificate key that cannot be compared, never match.
func isCertificateKey(jwk *jose.JSONWebKey, cert *x509.Certificate) bool {
	if !jwk.IsPublic() || !jwk.Valid() {
		return false
	}
	certKey, ok := cert.PublicKey.(interface {
		Equal(crypto.PublicKey) bool
	})
	return ok && certKey.Equal(jwk.Key)
}

// authorizeAccountRevocation allows an account to revoke a certificate when it
// holds valid authorizations for all identifiers in it (RFC 8555 Section 7.6).
func (s *RestService) authorizeAccountRevocation(r *http.Request, account *entities.ACMEAccount, storedCert *x509.Certificate) *entities.Error {
	serial := storedCert.SerialNumber.String()

	dnsNames := storedCert.DNSNames
	if storedCert.Subject.CommonName != "" {
		// Check if CN is already in DNSNames
		found := false
		for _, name := range dnsNames {
			if name == storedCert.Subject.CommonName {
				found = true
				break
			}
		}
		if !found {
			dnsNames = append(dnsNames, storedCert.Subject.CommonName)
		}
	}

	if len(dnsNames) == 0 {
		s.logger.Warn("Certificate has no identifiers to authorize revocation against",
			slog.Uint64("account_id", account.ID),
			slog.String("serial", serial))
		return common.Unauthorized("Certificate has no identifiers to authorize revocation")
	}

	// Verify the account has valid authorizations for all domains
	authzDAO, err := s.storageFactory.AuthorizationDAO(account.ID)
	if err != nil {
		s.logger.Error("Failed to create authorization DAO", slog.String("error", err.Error()))
		return common.ServerInternal("Failed to create authorization DAO")
	}

	// Get all authorizations for this account
	var authorizations []*entities.ACMEAuthorization
	err = authzDAO.ForEachPage(r.Context(), qrdbsdk.PageQuery{PageSize: 1000}, func(page qrdbsdk.PageResult[*entities.ACMEAuthorization]) error {
		authorizations = append(authorizations, page.Entities...)
		return nil
	})
	if err != nil {
		s.logger.Error("Failed to retrieve authorizations",
			slog.Uint64("account_id", account.ID),
			slog.String("error", err.Error()))
		return common.ServerInternal("Failed to retrieve authorizations")
	}

	// Build a map of valid authorizations by domain
	validAuthz := make(map[string]bool)
	for _, authz := range authorizations {
		if authz.Status == common.StatusValid && authz.Identifier.Type == "dns" {
			validAuthz[authz.Identifier.Value] = true
		}
	}

	// Check if account has authorization for all certificate domains
	for _, domain := range dnsNames {
		if !validAuthz[domain] {
			s.logger.Warn("Unauthorized revocation attempt",
				slog.Uint64("account_id", account.ID),
				slog.String("domain", domain),
				slog.String("serial", serial))

			// An account trying to revoke a certificate it never proved control
			// over is a security event, so it is recorded even though nothing
			// changed.
			if auditErr := s.recordAudit(audit.EventAuthorizationFailed, s.auditLog.LogWithContext(auditContext(r),
				audit.EventAuthorizationFailed,
				auditAccountRef(account.ID),
				"certificate:"+serial,
				"revoke",
				audit.ResultFailure,
				map[string]interface{}{
					"serial_number":     serial,
					"domain":            domain,
					"unauthorized_kind": "no valid authorization for certificate domain",
				})); auditErr != nil {
				return common.ServerInternal("Failed to record audit event")
			}
			return common.Unauthorized("Account not authorized for certificate domain: " + domain)
		}
	}
	return nil
}

// newRevocationEvent is the audit event of a revocation. It has the attributes
// that audit.RequestContext gives the events of a request, and names a
// requester that is no account by its key.
func newRevocationEvent(r *http.Request, requester revocationRequester, serial string, reason int) *audit.AuditEvent {
	requestID := r.Header.Get("X-Request-ID")
	if requestID == "" {
		requestID = fmt.Sprintf("req-%d", time.Now().UnixNano())
	}
	event := audit.NewEventBuilder(audit.EventCertificateRevoked).
		WithActor(requester.actor()).
		WithResource("certificate:"+serial).
		WithAction("revoke").
		WithResult(audit.ResultSuccess).
		WithRequestID(requestID).
		WithSourceIP(audit.ClientIP(r)).
		WithUserAgent(r.UserAgent()).
		WithDetail("serial_number", serial).
		WithDetail("reason_code", reason)
	if requester.account == nil {
		event = event.WithDetail("signed_by", "certificate key")
	}
	return event.Build()
}

// completeRevocationAudit writes the audit event that the revocation of
// certificate left outstanding, if any, and clears it from the stored record.
// A disabled trail takes no event, so the event stays outstanding. The caller
// answers an error with a 500, and the event is written by the next request.
func (s *RestService) completeRevocationAudit(ctx context.Context,
	certificates qrdbsdk.GenericDAO[*entities.ACMECertificate], certificate *entities.ACMECertificate) error {
	event := certificate.RevocationAudit
	if event == nil || !s.auditLog.Enabled() {
		return nil
	}
	if err := s.recordAudit(audit.EventCertificateRevoked, s.auditLog.Log(ctx, event)); err != nil {
		return err
	}
	// The event is recorded and the certificate is revoked. A mark that cannot
	// be cleared changes neither, and at worst has the event written again.
	certificate.RevocationAudit = nil
	if err := certificates.Save(ctx, certificate); err != nil {
		s.logger.Error("Failed to clear the recorded revocation audit event",
			slog.String("serial", certificate.Serial),
			slog.String("error", err.Error()))
	}
	return nil
}

// parseStoredCertificatePEM decodes the PEM-encoded certificate stored on an
// ACMECertificate record back into an *x509.Certificate, so revocation
// authorization and CA revocation can be performed against the certificate
// this server actually issued rather than one supplied by the caller.
func parseStoredCertificatePEM(pemData string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, caerrors.SerializationFailureError("no PEM block found in stored certificate record")
	}
	return x509.ParseCertificate(block.Bytes)
}
