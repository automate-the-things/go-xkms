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
	"strings"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// replacesNotFound is the one problem answered for a "replaces" naming an
// unknown certificate, a storage hash collision, a foreign AKI and another
// account's certificate alike, so the answer does not tell a caller whether
// a certificate it does not hold exists.
const replacesNotFound = "The certificate named by replaces is not one this account was issued"

// replacesOrders is what checkReplaces and replacedBy read from one pass over
// an account's orders.
type replacesOrders struct {
	// predecessor is the account's valid order that was issued certURL; nil
	// when the account holds none.
	predecessor *entities.ACMEOrder
	// replaced is true when an order other than the excluded one replaces
	// the certificate and is processing or valid.
	replaced bool
}

// scanReplacesOrders reads every order of orderDAO's account once: the
// valid order that was issued certURL (empty: not looked for) and whether an
// order other than exclude replaces certID while processing or valid.
func scanReplacesOrders(
	ctx context.Context,
	orderDAO qrdbsdk.GenericDAO[*entities.ACMEOrder],
	certURL, certID string,
	exclude uint64,
) (replacesOrders, error) {
	var found replacesOrders
	err := orderDAO.ForEachPage(ctx, qrdbsdk.PageQuery{PageSize: 1000}, func(page qrdbsdk.PageResult[*entities.ACMEOrder]) error {
		for _, o := range page.Entities {
			if certURL != "" && found.predecessor == nil && o.Status == common.StatusValid && o.Certificate == certURL {
				found.predecessor = o
			}
			if o.ID != exclude && o.Replaces == certID &&
				(o.Status == common.StatusValid || o.Status == common.StatusProcessing) {
				found.replaced = true
			}
		}
		return nil
	})
	return found, err
}

// checkReplaces holds a newOrder's RFC 9773 Section 5 "replaces" to what the
// server answers for: value parses as a certificate identifier (else
// malformed), names a certificate this server issued to the account of
// orderDAO (else the one replacesNotFound answer, whatever was wrong), shares
// at least one identifier with identifiers (else malformed) and no
// processing or valid order already replaces it (else alreadyReplaced). It
// returns the identifier in its canonical encoding, which the order stores.
func (s *RestService) checkReplaces(
	ctx context.Context,
	orderDAO qrdbsdk.GenericDAO[*entities.ACMEOrder],
	value string,
	identifiers []entities.ACMEIdentifier,
) (string, *entities.Error) {
	certID, err := common.ParseCertID(value)
	if err != nil {
		return "", common.MalformedError("Invalid replaces certificate identifier", nil)
	}
	canonical := certID.String()

	certificateDAO, err := s.storageFactory.CertificateDAO()
	if err != nil {
		s.logger.Error("checkReplaces: create certificate DAO", "error", err.Error())
		return "", common.ServerInternal("Failed to create certificate DAO")
	}
	serial := certID.Serial.Text(16)
	stored, err := certificateDAO.Get(ctx, entities.StringToEntityID(serial))
	if err != nil {
		if !qrdbsdk.IsDAONotFound(err) {
			s.logger.Error("checkReplaces: read certificate", "serial", serial, "error", err.Error())
			return "", common.ServerInternal("Failed to read the replaced certificate")
		}
		return "", common.MalformedError(replacesNotFound, nil)
	}
	if stored.Serial != serial {
		return "", common.MalformedError(replacesNotFound, nil)
	}
	cert, err := parseStoredCertificatePEM(stored.PEM)
	if err != nil {
		s.logger.Error("checkReplaces: parse stored certificate", "serial", serial, "error", err.Error())
		return "", common.ServerInternal("Failed to read the replaced certificate")
	}
	if !bytes.Equal(cert.AuthorityKeyId, certID.AKI) {
		return "", common.MalformedError(replacesNotFound, nil)
	}

	found, err := scanReplacesOrders(ctx, orderDAO, stored.CertURL, canonical, 0)
	if err != nil {
		s.logger.Error("checkReplaces: read the account's orders", "serial", serial, "error", err.Error())
		return "", common.ServerInternal("Failed to read the account's orders")
	}
	if found.predecessor == nil {
		return "", common.MalformedError(replacesNotFound, nil)
	}
	if !sharesIdentifier(found.predecessor.Identifiers, identifiers) {
		return "", common.MalformedError("The order shares no identifier with the certificate it replaces", nil)
	}
	if found.replaced {
		return "", common.AlreadyReplaced("The certificate named by replaces is already replaced by another order")
	}
	return canonical, nil
}

// sharesIdentifier reports whether a and b hold one identifier in common: the
// same type and value, a DNS name compared without case (RFC 4343).
func sharesIdentifier(a, b []entities.ACMEIdentifier) bool {
	for _, x := range a {
		for _, y := range b {
			if x.Type != y.Type {
				continue
			}
			if x.Value == y.Value || (x.Type == common.AuthzTypeDNS && strings.EqualFold(x.Value, y.Value)) {
				return true
			}
		}
	}
	return false
}

// moveToProcessing saves order as "processing". An order that replaces a
// certificate is refused with alreadyReplaced when another order replacing
// the same certificate is already processing or valid; replacesMu makes that
// check and the save one step within this node, so of two finalizes
// replacing one certificate only the first moves on. The order stays "ready"
// on a refusal.
func (s *RestService) moveToProcessing(ctx context.Context, orderDAO qrdbsdk.GenericDAO[*entities.ACMEOrder], order *entities.ACMEOrder) *entities.Error {
	if order.Replaces != "" {
		s.replacesMu.Lock()
		defer s.replacesMu.Unlock()
		found, err := scanReplacesOrders(ctx, orderDAO, "", order.Replaces, order.ID)
		if err != nil {
			s.logger.Error("moveToProcessing: read the account's orders", "order_id", order.ID, "error", err.Error())
			return common.ServerInternal("Failed to read the account's orders")
		}
		if found.replaced {
			return common.AlreadyReplaced("The certificate this order replaces is already replaced by another order")
		}
	}
	order.Status = common.StatusProcessing
	if err := s.saveOrderState(ctx, orderDAO, order); err != nil {
		s.logger.Error("moveToProcessing: save order", "order_id", order.ID, "error", err.Error())
		return common.ServerInternal("Failed to update order status")
	}
	return nil
}
