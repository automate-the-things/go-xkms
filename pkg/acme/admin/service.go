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

package admin

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// AdminService provides business logic for admin operations
type AdminService struct {
	ca             ca.TCGCA
	storageFactory storage.Factory
	logger         *slog.Logger
	version        string
	startTime      time.Time
}

// NewAdminService creates a new admin service instance
func NewAdminService(
	certificateAuthority ca.TCGCA,
	storageFactory storage.Factory,
	logger *slog.Logger,
	version string,
) *AdminService {
	return &AdminService{
		ca:             certificateAuthority,
		storageFactory: storageFactory,
		logger:         logger,
		version:        version,
		startTime:      time.Now(),
	}
}

// pageBounds returns the slice bounds [start, end) of page (1-based) of
// perPage items out of total. A page past the last one is the empty
// [total, total). It never computes (page-1)*perPage when that could
// exceed total, so a client's unbounded page number cannot overflow into
// negative or out-of-range bounds.
func pageBounds(page, perPage, total int) (start, end int) {
	if total <= 0 || perPage < 1 {
		return 0, 0
	}
	if page < 1 {
		page = 1
	}
	if page-1 > total/perPage {
		return total, total
	}
	start = (page - 1) * perPage
	if start > total {
		start = total
	}
	end = start + min(perPage, total-start)
	return start, end
}

// ListCertificates retrieves a paginated list of the certificates visible to
// the caller (see visibleCertificates).
func (s *AdminService) ListCertificates(ctx context.Context, req ListCertificatesRequest) ([]*CertificateInfo, *Pagination, error) {
	if err := requireIdentity(ctx, "list certificates"); err != nil {
		return nil, nil, err
	}
	if s.storageFactory == nil {
		return nil, nil, ErrStorageNotConfigured
	}

	// Set default pagination
	if req.Page < 1 {
		req.Page = 1
	}
	if req.PerPage < 1 {
		req.PerPage = 20
	}
	if req.PerPage > 100 {
		req.PerPage = 100
	}

	allCerts, err := s.visibleCertificates(ctx)
	if err != nil {
		return nil, nil, err
	}

	// Filter certificates
	now := time.Now()
	filteredCerts := make([]*entities.ACMECertificate, 0)
	for _, cert := range allCerts {
		// Filter by status
		if req.Status != "" && cert.Status != req.Status {
			continue
		}

		// Filter by subject (if PEM is available)
		if req.Subject != "" {
			x509Cert, err := parsePEMCertificate(cert.PEM)
			if err == nil && x509Cert.Subject.CommonName != req.Subject {
				continue
			}
		}

		// Filter by expiration days. The window is judged on the leaf; a
		// record whose leaf does not parse never matches: it would take a
		// page slot and a count and then render as nothing (#3207).
		if req.ExpiresDays > 0 {
			leaf, err := parsePEMCertificate(cert.PEM)
			if err != nil || !expiresWithin(leaf.NotAfter, now, req.ExpiresDays) {
				continue
			}
		}

		filteredCerts = append(filteredCerts, cert)
	}

	// Calculate pagination
	total := len(filteredCerts)
	start, end := pageBounds(req.Page, req.PerPage, total)

	if start >= total {
		return []*CertificateInfo{}, &Pagination{
			Page:    req.Page,
			PerPage: req.PerPage,
			Total:   total,
		}, nil
	}

	if end > total {
		end = total
	}

	// Convert to CertificateInfo
	result := make([]*CertificateInfo, 0, end-start)
	for _, cert := range filteredCerts[start:end] {
		certInfo, err := s.convertToCertificateInfo(cert)
		if err != nil {
			s.logger.Warn("failed to convert certificate", slog.String("serial", cert.Serial), slog.String("error", err.Error()))
			continue
		}
		result = append(result, certInfo)
	}

	pagination := &Pagination{
		Page:    req.Page,
		PerPage: req.PerPage,
		Total:   total,
	}

	return result, pagination, nil
}

// GetCertificate retrieves a certificate by serial number. A certificate the
// caller may not see is ErrCertificateNotFound, exactly like one that does
// not exist.
func (s *AdminService) GetCertificate(ctx context.Context, serial string) (*CertificateInfo, error) {
	if err := requireIdentity(ctx, "get certificate"); err != nil {
		return nil, err
	}
	if s.storageFactory == nil {
		return nil, ErrStorageNotConfigured
	}

	cert, _, err := s.visibleCertificate(ctx, serial)
	if err != nil {
		return nil, err
	}
	return s.convertToCertificateInfo(cert)
}

// RevokeCertificate revokes a certificate by serial number. A tenant-scoped
// caller may revoke only its own tenant's certificates; any other serial is
// ErrCertificateNotFound, exactly like one that does not exist.
func (s *AdminService) RevokeCertificate(ctx context.Context, serial string, reason string) error {
	if err := requireIdentity(ctx, "revoke certificate"); err != nil {
		return err
	}
	if s.storageFactory == nil {
		return ErrStorageNotConfigured
	}
	if s.ca == nil {
		return ErrCANotConfigured
	}

	certDAO, err := s.storageFactory.CertificateDAO()
	if err != nil {
		return caerrors.StorageFailureError("failed to get certificate DAO: %s", err)
	}

	targetCert, x509Cert, err := s.visibleCertificate(ctx, serial)
	if err != nil {
		return err
	}

	// Revoke the certificate using CA
	if err := s.ca.RevokeCert(ctx, x509Cert, ca.RevokeOptions{}); err != nil {
		return caerrors.InternalServerError("failed to revoke certificate: %s", err)
	}

	// Update certificate status
	targetCert.Status = "revoked"
	if err := certDAO.Save(ctx, targetCert); err != nil {
		return caerrors.StorageFailureError("failed to update certificate status: %s", err)
	}

	s.logger.Info("certificate revoked",
		slog.String("serial", serial),
		slog.String("reason", reason))

	return nil
}

// ListExpiringCertificates retrieves certificates expiring within specified days
func (s *AdminService) ListExpiringCertificates(ctx context.Context, days int, page, perPage int) ([]*CertificateInfo, *Pagination, error) {
	if err := requireIdentity(ctx, "list expiring certificates"); err != nil {
		return nil, nil, err
	}
	req := ListCertificatesRequest{
		Page:        page,
		PerPage:     perPage,
		ExpiresDays: days,
	}
	return s.ListCertificates(ctx, req)
}

// ListAccounts retrieves a paginated list of the ACME accounts visible to
// the caller (see visibleAccounts).
func (s *AdminService) ListAccounts(ctx context.Context, req ListAccountsRequest) ([]*AccountInfo, *Pagination, error) {
	if err := requireIdentity(ctx, "list accounts"); err != nil {
		return nil, nil, err
	}
	if s.storageFactory == nil {
		return nil, nil, ErrStorageNotConfigured
	}

	// Set default pagination
	if req.Page < 1 {
		req.Page = 1
	}
	if req.PerPage < 1 {
		req.PerPage = 20
	}
	if req.PerPage > 100 {
		req.PerPage = 100
	}

	allAccounts, err := s.visibleAccounts(ctx)
	if err != nil {
		return nil, nil, err
	}

	// Filter accounts
	filteredAccounts := make([]*entities.ACMEAccount, 0)
	for _, account := range allAccounts {
		if req.Status != "" && account.Status != req.Status {
			continue
		}
		filteredAccounts = append(filteredAccounts, account)
	}

	// Calculate pagination
	total := len(filteredAccounts)
	start, end := pageBounds(req.Page, req.PerPage, total)

	if start >= total {
		return []*AccountInfo{}, &Pagination{
			Page:    req.Page,
			PerPage: req.PerPage,
			Total:   total,
		}, nil
	}

	if end > total {
		end = total
	}

	// Convert to AccountInfo
	result := make([]*AccountInfo, 0, end-start)
	for _, account := range filteredAccounts[start:end] {
		accountInfo, err := s.convertToAccountInfo(ctx, account)
		if err != nil {
			s.logger.Warn("failed to convert account", slog.Uint64("id", account.ID), slog.String("error", err.Error()))
			continue
		}
		result = append(result, accountInfo)
	}

	pagination := &Pagination{
		Page:    req.Page,
		PerPage: req.PerPage,
		Total:   total,
	}

	return result, pagination, nil
}

// GetAccount retrieves an account by ID. An account the caller may not see is
// ErrAccountNotFound, exactly like one that does not exist.
func (s *AdminService) GetAccount(ctx context.Context, accountID uint64) (*AccountInfo, error) {
	if err := requireIdentity(ctx, "get account"); err != nil {
		return nil, err
	}
	if s.storageFactory == nil {
		return nil, ErrStorageNotConfigured
	}

	account, err := s.visibleAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}

	return s.convertToAccountInfo(ctx, account)
}

// DisableAccount disables an ACME account. A tenant-scoped caller may disable
// only its own tenant's accounts; any other ID is ErrAccountNotFound.
func (s *AdminService) DisableAccount(ctx context.Context, accountID uint64) error {
	if err := requireIdentity(ctx, "disable account"); err != nil {
		return err
	}
	if s.storageFactory == nil {
		return ErrStorageNotConfigured
	}

	accountDAO, err := s.storageFactory.AccountDAO()
	if err != nil {
		return caerrors.StorageFailureError("failed to get account DAO: %s", err)
	}

	account, err := s.visibleAccount(ctx, accountID)
	if err != nil {
		return err
	}

	account.Status = "deactivated"
	if err := accountDAO.Save(ctx, account); err != nil {
		return caerrors.StorageFailureError("failed to update account: %s", err)
	}

	s.logger.Info("account disabled", slog.Uint64("id", accountID))
	return nil
}

// ListOrders retrieves a paginated list of the orders visible to the caller:
// the orders of the accounts it may see (see visibleAccounts). Filtering by an
// account the caller may not see yields an empty page, exactly as filtering
// by an account that does not exist does.
func (s *AdminService) ListOrders(ctx context.Context, req ListOrdersRequest) ([]*OrderInfo, *Pagination, error) {
	if err := requireIdentity(ctx, "list orders"); err != nil {
		return nil, nil, err
	}
	if s.storageFactory == nil {
		return nil, nil, ErrStorageNotConfigured
	}

	// Set default pagination
	if req.Page < 1 {
		req.Page = 1
	}
	if req.PerPage < 1 {
		req.PerPage = 20
	}
	if req.PerPage > 100 {
		req.PerPage = 100
	}

	var allOrders []*entities.ACMEOrder

	if req.AccountID > 0 {
		visible, err := s.accountVisibleByID(ctx, req.AccountID)
		if err != nil {
			return nil, nil, err
		}
		if visible {
			allOrders, err = s.accountOrders(ctx, req.AccountID)
			if err != nil {
				return nil, nil, err
			}
		}
	} else {
		accounts, err := s.visibleAccounts(ctx)
		if err != nil {
			return nil, nil, err
		}

		allOrders = make([]*entities.ACMEOrder, 0)
		for _, account := range accounts {
			orders, err := s.accountOrders(ctx, account.ID)
			if err != nil {
				continue
			}
			allOrders = append(allOrders, orders...)
		}
	}

	// Filter orders
	filteredOrders := make([]*entities.ACMEOrder, 0)
	for _, order := range allOrders {
		if req.Status != "" && order.Status != req.Status {
			continue
		}
		filteredOrders = append(filteredOrders, order)
	}

	// Calculate pagination
	total := len(filteredOrders)
	start, end := pageBounds(req.Page, req.PerPage, total)

	if start >= total {
		return []*OrderInfo{}, &Pagination{
			Page:    req.Page,
			PerPage: req.PerPage,
			Total:   total,
		}, nil
	}

	if end > total {
		end = total
	}

	// Convert to OrderInfo
	result := make([]*OrderInfo, 0, end-start)
	for _, order := range filteredOrders[start:end] {
		result = append(result, convertToOrderInfo(order))
	}

	pagination := &Pagination{
		Page:    req.Page,
		PerPage: req.PerPage,
		Total:   total,
	}

	return result, pagination, nil
}

// GetOrder retrieves an order by ID. An order of an account the caller may
// not see is ErrOrderNotFound, exactly like an order that does not exist.
func (s *AdminService) GetOrder(ctx context.Context, orderID uint64, accountID uint64) (*OrderInfo, error) {
	if err := requireIdentity(ctx, "get order"); err != nil {
		return nil, err
	}
	if s.storageFactory == nil {
		return nil, ErrStorageNotConfigured
	}

	visible, err := s.accountVisibleByID(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if !visible {
		return nil, ErrOrderNotFound
	}

	orderDAO, err := s.storageFactory.OrderDAO(accountID)
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to get order DAO: %s", err)
	}

	order, err := orderDAO.Get(ctx, orderID)
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrOrderNotFound
		}
		return nil, caerrors.StorageFailureError("failed to get order: %s", err)
	}

	return convertToOrderInfo(order), nil
}

// GetStatus retrieves CA status information
func (s *AdminService) GetStatus(ctx context.Context) (*CAStatus, error) {
	if err := requireIdentity(ctx, "get status"); err != nil {
		return nil, err
	}
	if s.ca == nil {
		return nil, ErrCANotConfigured
	}

	rootCert, err := s.ca.TrustedRoot()
	if err != nil {
		return nil, caerrors.InternalServerError("failed to get root CA: %s", err)
	}

	intermediateCert, err := s.ca.TrustedIntermediate()
	if err != nil && !errors.Is(err, ca.ErrIntermediateNotFound) {
		return nil, caerrors.InternalServerError("failed to get intermediate CA: %s", err)
	}

	status := &CAStatus{
		Identity:      s.ca.Identity(),
		Initialized:   s.ca.IsInitialized(),
		Version:       s.version,
		StartedAt:     s.startTime,
		KeyAlgorithm:  s.ca.DefaultKeyAlgorithm().String(),
		SignatureAlgo: s.ca.DefaultSignatureAlgorithm().String(),
		RootCA:        rootCert.Subject.CommonName,
	}

	if intermediateCert != nil {
		status.IntermediateCA = intermediateCert.Subject.CommonName
	}

	// Build multi-key information from the issuing identity's Keys configuration.
	// The issuing identity is the one actively signing certificates (intermediate if
	// configured, otherwise root).
	identity := s.ca.IssuingIdentity()
	if len(identity.Keys) > 0 {
		keys := make([]KeyInfo, 0, len(identity.Keys))
		for i, kc := range identity.Keys {
			keys = append(keys, KeyInfoFromKeyConfig(kc, i == 0))
		}
		status.Keys = keys
	}

	return status, nil
}

// GetStats retrieves CA statistics over the certificates, accounts and orders
// visible to the caller: a tenant-scoped caller's statistics count only its
// own tenant.
func (s *AdminService) GetStats(ctx context.Context) (*CAStats, error) {
	if err := requireIdentity(ctx, "get stats"); err != nil {
		return nil, err
	}
	if s.storageFactory == nil {
		return nil, ErrStorageNotConfigured
	}

	stats := &CAStats{}

	certs, err := s.visibleCertificates(ctx)
	if err != nil {
		return nil, err
	}

	stats.TotalCertificates = len(certs)
	now := time.Now()

	for _, cert := range certs {
		switch cert.Status {
		case "valid":
			if now.Before(cert.ExpiresAt) {
				stats.ValidCertificates++
			} else {
				stats.ExpiredCertificates++
			}
		case "revoked":
			stats.RevokedCertificates++
		}
	}

	accounts, err := s.visibleAccounts(ctx)
	if err != nil {
		return nil, err
	}

	stats.TotalAccounts = len(accounts)
	for _, account := range accounts {
		if account.Status == "valid" {
			stats.ActiveAccounts++
		}
	}

	// Get order statistics from the visible accounts
	for _, account := range accounts {
		orders, err := s.accountOrders(ctx, account.ID)
		if err != nil {
			return nil, err
		}

		stats.TotalOrders += len(orders)
		for _, order := range orders {
			switch order.Status {
			case "pending", "processing":
				stats.PendingOrders++
			case "valid":
				stats.CompletedOrders++
			}
		}
	}

	return stats, nil
}

// visibleAccounts returns every ACME account the caller may see: all of them
// for a cross-tenant caller, and only the accounts bound to its tenant (the
// account's TenantID, set from the EAB at registration) for a tenant-scoped
// one. An account with no tenant is platform-owned.
func (s *AdminService) visibleAccounts(ctx context.Context) ([]*entities.ACMEAccount, error) {
	accountDAO, err := s.storageFactory.AccountDAO()
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to get account DAO: %s", err)
	}

	caller, confined, err := callerTenant(ctx)
	if err != nil {
		return nil, err
	}
	var accounts []*entities.ACMEAccount
	err = accountDAO.ForEachPage(ctx, qrdbsdk.PageQuery{PageSize: 1000}, func(page qrdbsdk.PageResult[*entities.ACMEAccount]) error {
		for _, account := range page.Entities {
			if !confined || account.TenantID == caller {
				accounts = append(accounts, account)
			}
		}
		return nil
	})
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to list accounts: %s", err)
	}
	return accounts, nil
}

// visibleAccount returns the account accountID when the caller may see it.
// An account that does not exist and one the caller may not see are the same
// ErrAccountNotFound.
func (s *AdminService) visibleAccount(ctx context.Context, accountID uint64) (*entities.ACMEAccount, error) {
	// The caller is checked before the account is read: a caller with no
	// identity learns nothing about which accounts exist.
	caller, confined, err := callerTenant(ctx)
	if err != nil {
		return nil, err
	}
	accountDAO, err := s.storageFactory.AccountDAO()
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to get account DAO: %s", err)
	}

	account, err := accountDAO.Get(ctx, accountID)
	if err != nil {
		if isNotFoundError(err) {
			return nil, ErrAccountNotFound
		}
		return nil, caerrors.StorageFailureError("failed to get account: %s", err)
	}
	if confined && account.TenantID != caller {
		return nil, ErrAccountNotFound
	}
	return account, nil
}

// accountVisibleByID reports whether the caller may see the orders of
// accountID. A cross-tenant caller may see every account's orders, so no
// account lookup is made for it; for a tenant-scoped caller an account that
// does not exist is simply not visible.
func (s *AdminService) accountVisibleByID(ctx context.Context, accountID uint64) (bool, error) {
	_, confined, err := callerTenant(ctx)
	if err != nil {
		return false, err
	}
	if !confined {
		return true, nil
	}
	if _, err := s.visibleAccount(ctx, accountID); err != nil {
		if errors.Is(err, ErrAccountNotFound) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// accountOrders returns every order of accountID.
func (s *AdminService) accountOrders(ctx context.Context, accountID uint64) ([]*entities.ACMEOrder, error) {
	orderDAO, err := s.storageFactory.OrderDAO(accountID)
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to get order DAO: %s", err)
	}

	var orders []*entities.ACMEOrder
	err = orderDAO.ForEachPage(ctx, qrdbsdk.PageQuery{PageSize: 1000}, func(page qrdbsdk.PageResult[*entities.ACMEOrder]) error {
		orders = append(orders, page.Entities...)
		return nil
	})
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to list orders for account %d: %s", accountID, err)
	}
	return orders, nil
}

// visibleCertificates returns every issued certificate the caller may see:
// all of them for a cross-tenant caller. A certificate row records no owner;
// the order that produced it does (order.Certificate holds the certificate's
// URL, order.AccountID its account), so a tenant-scoped caller sees exactly
// the certificates its own tenant's accounts' orders were issued.
func (s *AdminService) visibleCertificates(ctx context.Context) ([]*entities.ACMECertificate, error) {
	certDAO, err := s.storageFactory.CertificateDAO()
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to get certificate DAO: %s", err)
	}

	var owned map[string]struct{}
	_, confined, err := callerTenant(ctx)
	if err != nil {
		return nil, err
	}
	if confined {
		owned, err = s.ownedCertificateURLs(ctx)
		if err != nil {
			return nil, err
		}
	}

	var certs []*entities.ACMECertificate
	err = certDAO.ForEachPage(ctx, qrdbsdk.PageQuery{PageSize: 1000}, func(page qrdbsdk.PageResult[*entities.ACMECertificate]) error {
		for _, cert := range page.Entities {
			if owned != nil {
				if _, ok := owned[cert.CertURL]; !ok {
					continue
				}
			}
			certs = append(certs, cert)
		}
		return nil
	})
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to list certificates: %s", err)
	}
	return certs, nil
}

// ownedCertificateURLs returns the URLs of the certificates issued to the
// orders of the accounts visible to the caller.
func (s *AdminService) ownedCertificateURLs(ctx context.Context) (map[string]struct{}, error) {
	accounts, err := s.visibleAccounts(ctx)
	if err != nil {
		return nil, err
	}

	owned := make(map[string]struct{})
	for _, account := range accounts {
		orders, err := s.accountOrders(ctx, account.ID)
		if err != nil {
			return nil, err
		}
		for _, order := range orders {
			if order.Certificate != "" {
				owned[order.Certificate] = struct{}{}
			}
		}
	}
	return owned, nil
}

// visibleCertificate returns the certificate with the given decimal serial
// number, and its parsed form, when the caller may see it. A certificate that
// does not exist and one the caller may not see are the same
// ErrCertificateNotFound.
func (s *AdminService) visibleCertificate(ctx context.Context, serial string) (*entities.ACMECertificate, *x509.Certificate, error) {
	certs, err := s.visibleCertificates(ctx)
	if err != nil {
		return nil, nil, err
	}

	for _, cert := range certs {
		parsed, err := parsePEMCertificate(cert.PEM)
		if err != nil {
			continue
		}
		if parsed.SerialNumber.String() == serial {
			return cert, parsed, nil
		}
	}
	return nil, nil, ErrCertificateNotFound
}

// Helper functions

func (s *AdminService) convertToCertificateInfo(cert *entities.ACMECertificate) (*CertificateInfo, error) {
	x509Cert, err := parsePEMCertificate(cert.PEM)
	if err != nil {
		return nil, err
	}

	return &CertificateInfo{
		SerialNumber: x509Cert.SerialNumber.String(),
		Subject:      x509Cert.Subject.String(),
		Issuer:       x509Cert.Issuer.String(),
		NotBefore:    x509Cert.NotBefore,
		NotAfter:     x509Cert.NotAfter,
		Status:       cert.Status,
		IssuedAt:     cert.IssuedAt,
		CertURL:      cert.CertURL,
	}, nil
}

func (s *AdminService) convertToAccountInfo(ctx context.Context, account *entities.ACMEAccount) (*AccountInfo, error) {
	// Count orders for this account
	orderCount := 0
	if orderDAO, err := s.storageFactory.OrderDAO(account.ID); err == nil {
		count, err := orderDAO.Count(ctx)
		if err == nil {
			orderCount = count
		}
	}

	return &AccountInfo{
		ID:                   FlexUint64(account.ID),
		Status:               account.Status,
		Contact:              account.Contact,
		CreatedAt:            account.CreatedAt,
		TermsOfServiceAgreed: account.TermsOfServiceAgreed,
		OrdersURL:            account.Orders,
		OrderCount:           orderCount,
	}, nil
}

func convertToOrderInfo(order *entities.ACMEOrder) *OrderInfo {
	identifiers := make([]string, len(order.Identifiers))
	for i, id := range order.Identifiers {
		identifiers[i] = id.Value
	}

	return &OrderInfo{
		ID:          order.ID,
		AccountID:   order.AccountID,
		Status:      order.Status,
		Identifiers: identifiers,
		NotBefore:   order.NotBefore,
		NotAfter:    order.NotAfter,
		Expires:     order.Expires,
		Certificate: order.Certificate,
		CreatedAt:   time.Now(), // Note: ACMEOrder doesn't have CreatedAt, using current time
	}
}

// expiresWithin reports whether a certificate whose signed leaf has
// notAfter is still valid at now and expires no later than days whole days
// after now. Callers pass the leaf's NotAfter, not the stored ExpiresAt: that
// is the issuance time plus 90 days for every certificate, whatever its real
// lifetime (a one-hour X.509-SVID among them).
func expiresWithin(notAfter, now time.Time, days int) bool {
	if !notAfter.After(now) {
		return false
	}
	// Whole seconds, then whole days: the interval does not have to fit a
	// time.Duration (292 years), at which time.Time.Sub saturates and
	// days*24h wraps.
	secs := notAfter.Unix() - now.Unix()
	nanos := notAfter.Nanosecond() - now.Nanosecond()
	if nanos < 0 {
		secs--
		nanos += int(time.Second)
	}
	const daySecs = 24 * 60 * 60
	whole, window := secs/daySecs, int64(days)
	if whole != window {
		return whole < window
	}
	return secs%daySecs == 0 && nanos == 0
}

func parsePEMCertificate(pemData string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, caerrors.MalformedError("failed to decode PEM block")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, caerrors.MalformedError("failed to parse certificate: %s", err)
	}

	return cert, nil
}
