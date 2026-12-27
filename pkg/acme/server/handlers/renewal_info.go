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
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// renewalInfoRetryAfter is the Retry-After the renewalInfo resource answers
// with: six hours, the polling interval RFC 9773 Section 4.3 recommends.
const renewalInfoRetryAfter = 6 * time.Hour

// renewalInfoNotFound is the one problem answered for an unknown serial, a
// storage hash collision and a foreign AKI alike, so the answer does not tell
// a caller which half of the identifier was wrong.
const renewalInfoNotFound = "Certificate not found"

// renewalWindow is the RFC 9773 Section 4.2 suggestedWindow object.
type renewalWindow struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// renewalInfoResponse is the RFC 9773 Section 4.2 renewalInfo object.
type renewalInfoResponse struct {
	SuggestedWindow renewalWindow `json:"suggestedWindow"`
}

// RenewalInfoHandler answers GET <base>/acme/renewal-info/{id}, the RFC 9773
// ACME Renewal Information resource. The {id} is the certificate identifier
// "<base64url AKI>.<base64url serial>" (common.CertID, RFC 9773 Section 4.1).
//
// The request is unauthenticated: the answer carries only the certificate's
// suggested window, derived from its validity and status. An issued
// certificate's window opens at two thirds of its validity and closes at five
// sixths; a revoked certificate's window is already open (it starts at
// NotBefore and ends now), which tells the client to renew at once.
func (s *RestService) RenewalInfoHandler(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	s.logger.Debug("RenewalInfoHandler", "method", r.Method, "cert_id", id)

	certID, err := common.ParseCertID(id)
	if err != nil {
		writeError(w, common.MalformedError("Invalid certificate identifier", nil))
		return
	}

	certificateDAO, err := s.storageFactory.CertificateDAO()
	if err != nil {
		writeError(w, common.ServerInternal("Failed to create certificate DAO"))
		return
	}
	// Stored rows are keyed by the hex serial, as certificate.go and
	// revoke_cert.go look them up.
	serial := certID.Serial.Text(16)
	stored, err := certificateDAO.Get(r.Context(), entities.StringToEntityID(serial))
	if err != nil && !qrdbsdk.IsDAONotFound(err) {
		writeError(w, s.storeReadProblem(err, "certificate"))
		return
	}
	if err != nil || stored.Serial != serial {
		writeError(w, common.NotFound(renewalInfoNotFound))
		return
	}
	cert, err := parseStoredCertificatePEM(stored.PEM)
	if err != nil {
		s.logger.Error("failed to parse stored certificate for renewal info", "error", err.Error())
		writeError(w, common.ServerInternal("Failed to read stored certificate"))
		return
	}
	if !bytes.Equal(cert.AuthorityKeyId, certID.AKI) {
		writeError(w, common.NotFound(renewalInfoNotFound))
		return
	}

	start, end := suggestedRenewalWindow(cert.NotBefore, cert.NotAfter, stored.Status == common.StatusRevoked, time.Now())
	body, err := json.Marshal(renewalInfoResponse{SuggestedWindow: renewalWindow{
		Start: start.UTC().Format(time.RFC3339),
		End:   end.UTC().Format(time.RFC3339),
	}})
	if err != nil {
		writeError(w, common.ServerInternal("Failed to encode renewal info"))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", strconv.Itoa(int(renewalInfoRetryAfter/time.Second)))
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(body); err != nil {
		s.logger.Error("failed to write renewal info response", "error", err.Error())
	}
}

// suggestedRenewalWindow returns the window for a certificate valid from
// notBefore to notAfter. An issued certificate's window spans two thirds to
// five sixths of its validity. A revoked certificate's window runs from
// notBefore to now, so it is already open (RFC 9773 Section 4.2).
func suggestedRenewalWindow(notBefore, notAfter time.Time, revoked bool, now time.Time) (time.Time, time.Time) {
	if revoked {
		end := now
		if !end.After(notBefore) {
			end = notBefore.Add(time.Second)
		}
		return notBefore, end
	}
	validity := notAfter.Sub(notBefore)
	return notBefore.Add(validity * 2 / 3), notBefore.Add(validity * 5 / 6)
}
