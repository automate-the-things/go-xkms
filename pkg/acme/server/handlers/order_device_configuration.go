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

package handlers

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/deviceconfig"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// OrderDeviceConfigurationRequest is the signed payload a device sends to
// its order's device-configuration resource. enroll-01 carries no MAC, so
// the device names the hardware address it is configured by here.
type OrderDeviceConfigurationRequest struct {
	MAC string `json:"mac"`
}

// deviceConfigurationContentType is the media type of a downloaded
// configuration: the template is returned as the tenant stored it.
const deviceConfigurationContentType = "application/octet-stream"

// OrderDeviceConfigurationHandler returns the configuration an enroll-01
// device's tenant defined for it, over the same ACME session that enrolled
// it: the request is a POST to a resource of the device's order, signed by
// the order's account. The endorsement key is the one enroll-01 activated
// (the order's validated record), the MAC is the one the device names in the
// signed request, and the tenant is the account's tenant, the one the CA
// issues for.
func (s *RestService) OrderDeviceConfigurationHandler(w http.ResponseWriter, r *http.Request) {
	s.logger.Debug("OrderDeviceConfigurationHandler", "method", r.Method, "url", r.URL)
	ctx := r.Context()

	account, payload, err := s.parseKID(ctx, r)
	if err != nil {
		var kidProblem *entities.Error
		if errors.As(err, &kidProblem) {
			s.writeProblemWithNonce(w, kidProblem)
			return
		}
		s.writeProblemWithNonce(w, common.MalformedError("Failed to parse account key", nil))
		return
	}

	order, problem := s.accountOrder(ctx, account, mux.Vars(r)["id"])
	if problem != nil {
		s.writeProblemWithNonce(w, problem)
		return
	}

	var request OrderDeviceConfigurationRequest
	if err := json.Unmarshal(payload, &request); err != nil {
		s.writeProblemWithNonce(w, common.MalformedError("Invalid request payload", nil))
		return
	}
	mac, err := deviceconfig.ParseMAC(request.MAC)
	if err != nil {
		s.writeProblemWithNonce(w, common.MalformedError("Invalid MAC address: want an EUI-48 address", nil))
		return
	}

	// The template is released only once enroll-01 has issued the device's
	// certificates (a valid order). A ready order learns only whether a
	// configuration exists, so the device decides between finalizing
	// enroll-01 and endorse-01 before anything is issued.
	// The enrollment session ends at the order's expiry: an old order
	// neither learns whether a configuration exists nor downloads the
	// current template, whatever status it was left in.
	if orderExpired(order, time.Now()) {
		s.writeProblemWithNonce(w, common.OrderNotReady(
			"The order expired: its device configuration is no longer released"))
		return
	}
	if order.Status != common.StatusValid && order.Status != common.StatusReady {
		s.writeProblemWithNonce(w, common.OrderNotReady(
			"The order is "+order.Status+": its device configuration is released once enroll-01 finalizes"))
		return
	}

	cfg, match, err := s.orderDeviceConfiguration(ctx, account, order, mac)
	if err != nil {
		s.writeProblemWithNonce(w, s.deviceConfigurationProblem(order, err))
		return
	}
	// A ready order records the device it matched: finalize signs an
	// enroll-01 order only for that device, and only while its
	// configuration still exists (requireDeviceConfigurationMatch).
	if order.Status == common.StatusReady {
		if problem := s.recordDeviceConfigurationMatch(ctx, account, order, match); problem != nil {
			s.writeProblemWithNonce(w, problem)
			return
		}
	}

	nonce, err := s.generateNonce()
	if err != nil {
		writeError(w, common.ServerInternal("Unable to generate nonce"))
		return
	}
	w.Header().Set("Replay-Nonce", nonce)
	if order.Status == common.StatusReady {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", deviceConfigurationContentType)
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(cfg.Template); err != nil {
		s.logger.Debug("Failed to write device configuration", "order_id", order.ID, "error", err)
	}
}

// writeProblemWithNonce writes problem with a fresh Replay-Nonce (RFC 8555
// §6.5), so a client retries a badNonce or any other refusal without asking
// newNonce first. A nonce that cannot be minted leaves the header out.
func (s *RestService) writeProblemWithNonce(w http.ResponseWriter, problem *entities.Error) {
	if nonce, err := s.generateNonce(); err == nil {
		w.Header().Set("Replay-Nonce", nonce)
	} else {
		s.logger.Error("Unable to generate nonce for a problem response", "error", err)
	}
	writeError(w, problem)
}

// accountOrder loads the order strOrderID names from account's orders. An
// order of another account is not in account's store and is not found.
func (s *RestService) accountOrder(ctx context.Context, account *entities.ACMEAccount, strOrderID string) (*entities.ACMEOrder, *entities.Error) {
	orderID, err := strconv.ParseUint(strOrderID, 10, 64)
	if err != nil {
		return nil, common.MalformedError("Invalid order ID", nil)
	}
	orderDAO, err := s.storageFactory.OrderDAO(account.ID)
	if err != nil {
		return nil, common.ServerInternal("Failed to create order DAO")
	}
	order, err := orderDAO.Get(ctx, orderID)
	if err != nil {
		if qrdbsdk.IsDAONotFound(err) {
			return nil, common.MalformedError("Order not found", nil)
		}
		s.logger.Error("Storage error retrieving order", "error", err)
		return nil, common.ServerInternal("Storage error")
	}
	if order.AccountID != account.ID {
		return nil, common.Unauthorized("Unauthorized")
	}
	return order, nil
}

// orderDeviceConfiguration returns the configuration account's tenant
// defined for the device of order with hardware address mac. Only an order
// enroll-01 alone validated has one (ErrDeviceConfigurationNotPermitted,
// before any lookup); when the tenant defined none the error is
// ErrNoDeviceConfiguration, which wraps deviceconfig.ErrNoConfiguration and
// sends the device to endorse-01. A problem reading the order's
// authorizations is returned as its *entities.Error.
func (s *RestService) orderDeviceConfiguration(
	ctx context.Context,
	account *entities.ACMEAccount,
	order *entities.ACMEOrder,
	mac net.HardwareAddr,
) (*deviceconfig.DeviceConfiguration, *entities.DeviceConfigurationMatch, error) {

	authzDAO, err := s.storageFactory.AuthorizationDAO(account.ID)
	if err != nil {
		return nil, nil, common.ServerInternal("Failed to create authorization DAO")
	}
	validated, problem := s.validatedAttestations(ctx, authzDAO, order)
	if problem != nil {
		return nil, nil, problem
	}
	if types := validated.types(); len(types) != 1 || types[0] != common.ChallengeTypeEnroll01 {
		return nil, nil, &ErrDeviceConfigurationNotPermitted{OrderID: order.ID, Validated: types}
	}

	cfg, match, err := s.resolveDeviceConfiguration(ctx, account, order, validated.records(common.ChallengeTypeEnroll01), mac)
	if errors.Is(err, deviceconfig.ErrNoConfiguration) {
		return nil, nil, &ErrNoDeviceConfiguration{OrderID: order.ID}
	}
	return cfg, match, err
}


// deviceConfigurationProblem maps an orderDeviceConfiguration error to the
// problem document the client receives.
func (s *RestService) deviceConfigurationProblem(order *entities.ACMEOrder, err error) *entities.Error {
	var problem interface{ Problem() *entities.Error }
	var acmeErr *entities.Error
	switch {
	case errors.As(err, &problem):
		s.logger.Info("Order has no device configuration to serve", "order_id", order.ID, "reason", err)
		return problem.Problem()
	case errors.As(err, &acmeErr):
		return acmeErr
	default:
		s.logger.Error("Device configuration lookup failed", "order_id", order.ID, "error", err)
		return common.ServerInternal("Device configuration lookup failed")
	}
}

// recordDeviceConfigurationMatch stores on the ready order the device its
// configuration matched.
func (s *RestService) recordDeviceConfigurationMatch(
	ctx context.Context,
	account *entities.ACMEAccount,
	order *entities.ACMEOrder,
	match *entities.DeviceConfigurationMatch,
) *entities.Error {

	orderDAO, err := s.storageFactory.OrderDAO(account.ID)
	if err != nil {
		return common.ServerInternal("Failed to create order DAO")
	}
	order.DeviceConfiguration = match
	if err := orderDAO.Save(ctx, order); err != nil {
		s.logger.Error("Failed to record the device configuration match", "order_id", order.ID, "error", err)
		return common.ServerInternal("Failed to record the device configuration match")
	}
	return nil
}

// requireDeviceConfigurationMatch is enroll-01 finalize's check, before
// anything is signed, when the server holds device configurations: the
// order must carry the device its ready-order check matched, that device's
// configuration must still exist, and the order's activated EK must be the
// one recorded. Without a store it checks nothing.
func (s *RestService) requireDeviceConfigurationMatch(
	ctx context.Context,
	account *entities.ACMEAccount,
	order *entities.ACMEOrder,
) *entities.Error {

	if s.deviceConfigurations == nil {
		return nil
	}
	recorded := order.DeviceConfiguration
	if recorded == nil {
		return common.Unauthorized("No device configuration was matched for this order: " +
			"ask the order's device-configuration resource before finalizing")
	}
	mac, err := deviceconfig.ParseMAC(recorded.MAC)
	if err != nil {
		s.logger.Error("Recorded device configuration MAC does not parse", "order_id", order.ID, "error", err)
		return common.ServerInternal("The order's device configuration match is unreadable")
	}
	_, match, err := s.orderDeviceConfiguration(ctx, account, order, mac)
	if err != nil {
		return s.deviceConfigurationProblem(order, err)
	}
	if !bytes.Equal(match.EKDigest, recorded.EKDigest) {
		return common.Unauthorized("The order's activated EK is not the device its configuration matched")
	}
	return nil
}

// resolveDeviceConfiguration returns the configuration account's tenant
// defined for the endorsement key an enroll-01 record activated and mac. A
// service with no configuration store has no configuration for any device.
// Evidence that cannot be read (no activation record, an EK certificate
// that does not parse) is an *ErrDeviceConfigurationEvidence, never a miss:
// a damaged authorization must not send a configured device to endorse-01.
func (s *RestService) resolveDeviceConfiguration(
	ctx context.Context,
	account *entities.ACMEAccount,
	order *entities.ACMEOrder,
	records []*entities.DeviceAttestation,
	mac net.HardwareAddr,
) (*deviceconfig.DeviceConfiguration, *entities.DeviceConfigurationMatch, error) {

	if s.deviceConfigurations == nil {
		return nil, nil, deviceconfig.ErrNoConfiguration
	}
	if len(records) == 0 {
		return nil, nil, &ErrDeviceConfigurationEvidence{OrderID: order.ID, Reason: "enroll-01 persisted no activation record"}
	}
	// Finalization binds the TCG-CSR to the order's enroll-01 activation,
	// so the device it issued for is the one EK every record names. Evidence
	// naming several EKs cannot say which device that was: no template is
	// released for it, so a device that also completed a challenge on the
	// order never receives the finalized device's template, or the reverse.
	ekDER := records[0].LeafDER
	for _, rec := range records[1:] {
		if !bytes.Equal(rec.LeafDER, ekDER) {
			return nil, nil, &ErrDeviceConfigurationEvidence{OrderID: order.ID, Reason: "the enroll-01 records name more than one EK"}
		}
	}
	ek, err := x509.ParseCertificate(ekDER)
	if err != nil {
		return nil, nil, &ErrDeviceConfigurationEvidence{OrderID: order.ID, Reason: "the activated EK certificate does not parse", Err: err}
	}
	digest, err := deviceconfig.DigestEK(ek.PublicKey)
	if err != nil {
		return nil, nil, &ErrDeviceConfigurationEvidence{OrderID: order.ID, Reason: "the activated EK public key cannot be digested", Err: err}
	}
	subject := pkix.Name{OrganizationalUnit: []string{issuanceTenant(account)}}
	cfg, err := s.deviceConfigurations.ResolveEnrollment(ctx, subject, ek, mac)
	if err != nil {
		return nil, nil, err
	}
	return cfg, &entities.DeviceConfigurationMatch{MAC: mac.String(), EKDigest: digest}, nil
}

// orderExpired reports whether the order's RFC 3339 expiry is at or before
// now. An expiry that does not parse counts as expired: the order's
// lifetime cannot be shown to cover now.
func orderExpired(order *entities.ACMEOrder, now time.Time) bool {
	if order.Expires == "" {
		return false
	}
	expires, err := time.Parse(time.RFC3339, order.Expires)
	if err != nil {
		return true
	}
	return !now.Before(expires)
}
