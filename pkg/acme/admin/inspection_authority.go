// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package admin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// defaultInspectionCAValidityYears is the life of an inspection authority
// whose request names none.
const defaultInspectionCAValidityYears = 5

// The creator of an inspection authority makes its key within
// inspectionKeyTimeout of the reservation, or not at all. Everyone else
// waits inspectionKeyWindow before taking a creator that never came back for
// stopped; the difference covers clocks that disagree between replicas.
const (
	inspectionKeyTimeout = 5 * time.Minute
	inspectionKeyWindow  = 2 * inspectionKeyTimeout
)

// inspectionClosedFor is how long a deletion of the tenant that began keeps
// new inspection authorities out. A deletion that takes longer is still
// safe: a creator asks whether the tenant exists after its reservation.
const inspectionClosedFor = 2 * time.Minute

// errInspectionCAStillCreating is returned when a tenant's record must stay
// because the creator of the inspection authority it names may still make
// the key.
var errInspectionCAStillCreating = errors.New("admin: the tenant's inspection authority was still being created; its record is kept, delete the tenant again")

// IssuerSignaturePolicy refuses issuer, a CA certificate of tenant, when the
// crypto policies in force allow no issuer signature under its key. That
// refusal wraps cryptoagility.ErrNoAllowedAlgorithm; any other error says
// that the policies could not be asked. It reads the algorithm, curve and
// size of the issuer's key and its names, and no signature: it is also asked
// about a key that is not made yet.
type IssuerSignaturePolicy func(ctx context.Context, tenant string, issuer *x509.Certificate) error

// SetIssuerSignaturePolicy sets the crypto policy check a new inspection
// authority must pass before it is kept. Without one no inspection authority
// is created.
func (s *TenantAwareAdminService) SetIssuerSignaturePolicy(policy IssuerSignaturePolicy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issuerPolicy = policy
}

func (s *TenantAwareAdminService) issuerSignaturePolicy() IssuerSignaturePolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.issuerPolicy
}

// CreateInspectionCARequest asks for a tenant's inspection authority.
type CreateInspectionCARequest struct {
	CommonName string `json:"common_name"`
	// KeyAlgorithm names the key algorithm with its curve or size, such as
	// "ECDSA-P384". Empty means ECDSA on P-256 or, where the crypto
	// policies or the key backend rule that out, the strongest key they
	// allow. A named algorithm is never replaced by another.
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
	// ValidityYears is the life of the authority; 0 means 5 years.
	ValidityYears int `json:"validity_years,omitempty"`
}

// InspectionCAInfo describes a tenant's inspection authority.
type InspectionCAInfo struct {
	ID             string    `json:"id"`
	CommonName     string    `json:"common_name"`
	SerialNumber   string    `json:"serial_number,omitempty"`
	KeyAlgorithm   string    `json:"key_algorithm,omitempty"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	Status         string    `json:"status"`
	CertificatePEM string    `json:"certificate_pem,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// inspectionCAInfo describes a. Only an active authority's certificate is
// given out: no other may be trusted.
func inspectionCAInfo(a *entities.TenantInspectionCA) *InspectionCAInfo {
	info := &InspectionCAInfo{
		ID:           a.ID,
		CommonName:   a.CommonName,
		SerialNumber: a.SerialNumber,
		KeyAlgorithm: a.KeyAlgorithm,
		NotBefore:    a.NotBefore,
		NotAfter:     a.NotAfter,
		Status:       a.Status,
		CreatedAt:    a.CreatedAt,
	}
	if a.Status == entities.CAStatusActive {
		info.CertificatePEM = a.CertificatePEM
	}
	return info
}

// inspectionCAKeys returns the key service for inspection authorities. A key
// service that keeps no such keys is refused.
func (s *TenantAwareAdminService) inspectionCAKeys() (kms.InspectionCAKeys, error) {
	keys := s.tenantCAKeys()
	if keys == nil {
		return nil, ErrTenantCAKeysNotConfigured
	}
	inspection, ok := keys.(kms.InspectionCAKeys)
	if !ok {
		return nil, fmt.Errorf("%w: the key service holds no keys of inspection authorities", ErrTenantCAKeysNotConfigured)
	}
	return inspection, nil
}

// requireOwnRecord refuses a record that is not tenantID's. Records are keyed
// by a hash of the tenant ID, so another tenant's may stand under it; the
// error says nothing about that tenant.
func requireOwnRecord(tenant *entities.Tenant, tenantID string) error {
	if tenant.ID != tenantID {
		return fmt.Errorf("%w: the record kept under it is not the tenant's", ErrInvalidTenantID)
	}
	return nil
}

// CreateInspectionCA makes the tenant's inspection authority: a self-signed
// CA of its own, under no CA of the tenant's identity and cached beside none.
// Its key is generated in the tenant's key backend, which must hold it as
// non-exportable (kms.ErrKeyExportable otherwise). A tenant has at most one:
// a second is refused with ErrInspectionCAExists, on every replica, since the
// tenant record is reserved by compare-and-swap before a key is generated.
// When the request names no key algorithm and the crypto policies allow none
// the backend makes, it fails with cryptoagility.ErrNoAllowedAlgorithm.
func (s *TenantAwareAdminService) CreateInspectionCA(ctx context.Context, tenantID string, req CreateInspectionCARequest) (*InspectionCAInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "create tenant inspection authority", tenantID); err != nil {
		return nil, err
	}
	if req.CommonName == "" {
		return nil, wrapInputError("common_name", "common name is required")
	}
	if req.ValidityYears < 0 {
		return nil, wrapInputError("validity_years", "validity must not be negative")
	}
	if req.ValidityYears == 0 {
		req.ValidityYears = defaultInspectionCAValidityYears
	}
	keys, err := s.inspectionCAKeys()
	if err != nil {
		return nil, err
	}
	permit := s.issuerSignaturePolicy()
	if permit == nil {
		return nil, ErrIssuerPolicyNotConfigured
	}

	s.caCreateMu.Lock()
	defer s.caCreateMu.Unlock()

	if _, err := s.caInventoryRecord(ctx, tenantID); err != nil {
		return nil, err
	}
	var backend, algorithm string
	if req.KeyAlgorithm == "" {
		backend, algorithm, err = chooseInspectionKey(ctx, keys, permit, tenantID, req.CommonName)
	} else {
		backend, algorithm, err = keys.NonExportableBackend(ctx, req.KeyAlgorithm)
	}
	if err != nil {
		return nil, inspectionKeyError("choose the key of", err)
	}
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, caerrors.InternalServerError("admin: failed to generate the inspection authority's identifier: %s", err)
	}
	now := time.Now().UTC()
	until := now.Add(inspectionKeyWindow)
	reserved := &entities.TenantInspectionCA{
		ID:            kms.TenantInspectionCAIDPrefix + hex.EncodeToString(suffix[:]),
		CommonName:    req.CommonName,
		KeyAlgorithm:  algorithm,
		KeyBackend:    backend,
		CreatingUntil: &until,
		Status:        entities.CAStatusCreating,
		CreatedAt:     now,
	}
	if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		if tenant.InspectionCA != nil {
			return ErrInspectionCAExists
		}
		if tenant.Status == entities.TenantStatusDeleted {
			return ErrTenantDeleted
		}
		if closed := tenant.InspectionClosedUntil; closed != nil && now.Before(*closed) {
			return fmt.Errorf("%w: its deletion has begun", ErrTenantDeleted)
		}
		tenant.InspectionCA = reserved
		tenant.UpdatedAt = now
		return nil
	}); err != nil {
		return nil, inspectionRecordError("reserve", err)
	}

	active, err := s.makeInspectionCA(ctx, keys, permit, tenantID, *reserved, req)
	if err != nil {
		return nil, errors.Join(err, s.abandonInspectionCA(ctx, keys, tenantID, *reserved))
	}
	s.logger.Info("tenant inspection authority created",
		slog.String("tenant_id", tenantID),
		slog.String("ca_id", active.ID),
		slog.String("serial", active.SerialNumber))
	return inspectionCAInfo(active), nil
}

// inspectionKeyChoices are the keys an inspection authority may get when its
// request names none, each as the key service names it and as a public key of
// that algorithm, curve and size for the crypto policy check. No private key
// belongs to any of them. The sizes of RSA stand strongest first.
var inspectionKeyChoices = []struct {
	name   string
	public crypto.PublicKey
}{
	{"ECDSA-P-256", &ecdsa.PublicKey{Curve: elliptic.P256()}},
	{"ECDSA-P-384", &ecdsa.PublicKey{Curve: elliptic.P384()}},
	{"ECDSA-P-521", &ecdsa.PublicKey{Curve: elliptic.P521()}},
	{"Ed25519", make(ed25519.PublicKey, ed25519.PublicKeySize)},
	{"RSA-4096", rsaPublicKeyOfSize(4096)},
	{"RSA-3072", rsaPublicKeyOfSize(3072)},
	{"RSA-2048", rsaPublicKeyOfSize(2048)},
}

// rsaPublicKeyOfSize returns a value with a modulus of the given size, which
// is no usable key.
func rsaPublicKeyOfSize(bits uint) *rsa.PublicKey {
	return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), bits-1), E: 65537}
}

// chooseInspectionKey returns the backend and algorithm of the key of an
// inspection authority whose request names no algorithm. The key backend and
// permit, which applies the operator's and the tenant's crypto policy, leave
// the allowed keys; cryptoagility.Choose picks the algorithm among them and
// then the curve: ECDSA on P-256 when it is there, else the strongest
// (docs/crypto-agility/engineering.md section 4). With none left the error
// wraps cryptoagility.ErrNoAllowedAlgorithm. It makes no key.
func chooseInspectionKey(ctx context.Context, keys kms.InspectionCAKeys, permit IssuerSignaturePolicy, tenantID, commonName string) (backend, algorithm string, err error) {
	type held struct{ backend, algorithm string }
	type names struct{ algorithm, curve cryptoagility.Name }
	allowed := make(map[names]held)
	algorithms, curves := cryptoagility.NewSet(), cryptoagility.NewSet()
	for _, choice := range inspectionKeyChoices {
		at, full, err := keys.NonExportableBackend(ctx, choice.name)
		if errors.Is(err, kms.ErrInvalidInput) {
			continue // the backend makes no such key
		}
		if err != nil {
			return "", "", err
		}
		unsigned, err := unsignedInspectionCA(choice.public, tenantID, commonName)
		if err != nil {
			return "", "", err
		}
		err = permit(ctx, tenantID, unsigned)
		if errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) {
			continue
		}
		if err != nil {
			return "", "", err
		}
		key, err := cryptoagility.KeyFromPublic(choice.public)
		if err != nil {
			return "", "", err
		}
		named := names{key.Algorithm, key.Curve}
		if _, stronger := allowed[named]; stronger {
			continue // a larger RSA key: Choose has no name for its size
		}
		allowed[named] = held{at, full}
		algorithms[key.Algorithm] = struct{}{}
		if key.Curve != "" {
			curves[key.Curve] = struct{}{}
		}
	}
	// The policies have been applied to every key in the sets.
	var chosen names
	chosen.algorithm, err = cryptoagility.Choose(cryptoagility.UseUnitCertificateKey, algorithms, nil, nil, nil)
	if err == nil && chosen.algorithm == cryptoagility.Name(types.AlgorithmECDSA) {
		chosen.curve, err = cryptoagility.Choose(cryptoagility.UseUnitCertificateCurve, curves, nil, nil, nil)
	}
	if err != nil {
		return "", "", fmt.Errorf("the crypto policies of tenant %s allow no key the backend makes: %w", tenantID, err)
	}
	return allowed[chosen].backend, allowed[chosen].algorithm, nil
}

// makeInspectionCA generates the key and certificate of the reserved
// authority and makes it active in the tenant record. The caller cleans up
// after an error.
//
// The reservation is checked right before the key is made and right after.
// Whoever destroys the authority in between deletes a key that may not exist
// yet, so it leaves the entry in the record until CreatingUntil has passed:
// wherever the creator stops, the record names the key it may have made.
func (s *TenantAwareAdminService) makeInspectionCA(ctx context.Context, keys kms.InspectionCAKeys, permit IssuerSignaturePolicy, tenantID string, authority entities.TenantInspectionCA, req CreateInspectionCARequest) (*entities.TenantInspectionCA, error) {
	keyCtx, cancel := context.WithDeadline(ctx, authority.CreatedAt.Add(inspectionKeyTimeout))
	defer cancel()
	if err := s.checkInspectionReservation(keyCtx, tenantID, authority.ID); err != nil {
		return nil, err
	}
	signer, err := keys.CreateNonExportableCAKey(keyCtx, tenantID, authority.ID, authority.KeyBackend, authority.KeyAlgorithm)
	if err != nil {
		return nil, inspectionKeyError("create the key of", err)
	}
	if err := s.checkInspectionReservation(ctx, tenantID, authority.ID); err != nil {
		return nil, err
	}
	// The policy is asked before the key signs anything: it reads the
	// issuer's key and names, which need no signature.
	unsigned, err := unsignedInspectionCA(signer.Public(), tenantID, req.CommonName)
	if err != nil {
		return nil, fmt.Errorf("admin: the inspection authority's public key: %w", err)
	}
	if err := permit(ctx, tenantID, unsigned); err != nil {
		return nil, fmt.Errorf("admin: the inspection authority's key algorithm: %w", err)
	}
	cert, err := issueInspectionCA(signer, tenantID, authority.CreatedAt, req)
	if err != nil {
		return nil, fmt.Errorf("admin: issue the inspection authority's certificate: %w", err)
	}

	authority.SerialNumber = cert.SerialNumber.String()
	authority.CreatingUntil = nil
	authority.NotBefore = cert.NotBefore
	authority.NotAfter = cert.NotAfter
	authority.CertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	authority.Status = entities.CAStatusActive
	if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if err := reservedInspectionCA(tenant, tenantID, authority.ID); err != nil {
			return err
		}
		tenant.InspectionCA = &authority
		tenant.UpdatedAt = time.Now().UTC()
		return nil
	}); err != nil {
		return nil, inspectionRecordError("activate", err)
	}
	return &authority, nil
}

// reservedInspectionCA refuses a record of tenantID in which caID is not, or
// no longer, the authority being created.
func reservedInspectionCA(tenant *entities.Tenant, tenantID, caID string) error {
	if err := requireOwnRecord(tenant, tenantID); err != nil {
		return err
	}
	current := tenant.InspectionCA
	if current == nil || current.ID != caID || current.Status != entities.CAStatusCreating {
		return ErrInspectionCAInterrupted
	}
	return nil
}

// checkInspectionReservation refuses to go on with the creation of caID when
// ctx has ended, its reservation is gone or the tenant is. A deletion of the
// tenant commits in go-qrdb before it reads the record, and the reservation
// is written before go-qrdb is asked here: one of the two sees the other.
func (s *TenantAwareAdminService) checkInspectionReservation(ctx context.Context, tenantID, caID string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("admin: create the inspection authority: %w", err)
	}
	if live, err := s.tenantLive(ctx, tenantID); err != nil {
		return caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to get tenant: %s", err)
	} else if !live && s.tenantSvc != nil {
		return ErrTenantNotFound
	}
	tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	switch {
	case err != nil && isNotFoundError(err), err == nil && tenant == nil:
		return ErrInspectionCAInterrupted
	case err != nil:
		return inspectionRecordError("read", err)
	}
	return reservedInspectionCA(tenant, tenantID, caID)
}

// inspectionCASubject names the authority after its tenant.
func inspectionCASubject(tenantID, commonName string) pkix.Name {
	return pkix.Name{
		CommonName:         commonName,
		Organization:       []string{tenantID},
		OrganizationalUnit: []string{tenantID},
	}
}

// unsignedInspectionCA is what the crypto policy reads of the authority's
// certificate: its public key and its names.
func unsignedInspectionCA(pub crypto.PublicKey, tenantID, commonName string) (*x509.Certificate, error) {
	unsigned := &x509.Certificate{PublicKey: pub, IsCA: true}
	unsigned.Subject = inspectionCASubject(tenantID, commonName)
	unsigned.Issuer = unsigned.Subject
	switch pub.(type) {
	case *ecdsa.PublicKey:
		unsigned.PublicKeyAlgorithm = x509.ECDSA
	case *rsa.PublicKey:
		unsigned.PublicKeyAlgorithm = x509.RSA
	case ed25519.PublicKey:
		unsigned.PublicKeyAlgorithm = x509.Ed25519
	default:
		return nil, fmt.Errorf("unsupported key type %T", pub)
	}
	return unsigned, nil
}

// issueInspectionCA issues the authority's self-signed certificate. It allows
// one CA below it, the signing certificate of an inspecting point.
func issueInspectionCA(signer crypto.Signer, tenantID string, now time.Time, req CreateInspectionCARequest) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	return (&ca.Issuer{Signer: signer}).Issue(rand.Reader, &ca.CertificateSpec{
		Serial:    serial,
		Subject:   inspectionCASubject(tenantID, req.CommonName),
		NotBefore: now,
		NotAfter:  now.AddDate(req.ValidityYears, 0, 0),
		PublicKey: signer.Public(),
		Profile:   ca.NewInspectionAuthorityProfile(),
		Request: &ca.CertificateRequest{
			Subject:    ca.Subject{CommonName: req.CommonName, Organization: tenantID, OrganizationalUnit: tenantID},
			TenantID:   tenantID,
			IsCA:       true,
			MaxPathLen: 1,
		},
	})
}

// abandonInspectionCA removes what a failed creation made: the key first,
// then the reservation. The creator makes no key after this. While the key
// cannot be deleted the record keeps naming it, so that DestroyInspectionCA
// can finish; an entry removed meanwhile is written again.
func (s *TenantAwareAdminService) abandonInspectionCA(ctx context.Context, keys kms.InspectionCAKeys, tenantID string, reserved entities.TenantInspectionCA) error {
	// A cancelled request still removes what it made.
	ctx = context.WithoutCancel(ctx)
	keyErr := keys.DeleteNonExportableCAKey(ctx, tenantID, reserved.ID, reserved.KeyBackend, reserved.KeyAlgorithm)
	if keyErr != nil {
		s.logger.Error("failed to delete the key of an inspection authority whose creation failed",
			slog.String("tenant_id", tenantID),
			slog.String("ca_id", reserved.ID),
			slog.String("key_backend", reserved.KeyBackend),
			slog.String("error", keyErr.Error()))
		keyErr = fmt.Errorf("admin: delete the key of the failed inspection authority; destroy the authority to remove it: %w", keyErr)
	}
	_, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		now := time.Now().UTC()
		current := tenant.InspectionCA
		switch {
		case current != nil && current.ID != reserved.ID, current == nil && keyErr == nil:
			return ErrInspectionCANotFound
		case current == nil:
			left := reserved
			left.Status = entities.CAStatusRevoked
			left.RevokedAt = &now
			left.CreatingUntil = nil
			tenant.InspectionCA = &left
		case keyErr != nil:
			current.CreatingUntil = nil
		default:
			tenant.InspectionCA = nil
		}
		tenant.UpdatedAt = now
		return nil
	})
	// A destroy, or the tenant's deletion, that came first removed it.
	if err == nil || errors.Is(err, ErrInspectionCANotFound) || errors.Is(err, ErrTenantNotFound) || isNotFoundError(err) {
		return keyErr
	}
	return errors.Join(keyErr, fmt.Errorf("admin: clear the failed inspection authority; destroy the authority to remove it: %w", err))
}

// GetInspectionCA returns the tenant's inspection authority, or
// ErrInspectionCANotFound when it has none. An authority whose status is not
// active is one whose creation or destruction has not finished: it signs
// nothing, and DestroyInspectionCA removes it.
func (s *TenantAwareAdminService) GetInspectionCA(ctx context.Context, tenantID string) (*InspectionCAInfo, error) {
	if tenantID == "" {
		return nil, wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "get tenant inspection authority", tenantID); err != nil {
		return nil, err
	}
	if s.tenantDAO == nil {
		return nil, fmt.Errorf("%w: no tenant record store holds the tenant CA inventory", ErrTenantCAKeysNotConfigured)
	}
	tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if err != nil && !isNotFoundError(err) {
		return nil, inspectionRecordError("read", err)
	}
	if err != nil || tenant == nil {
		return nil, ErrInspectionCANotFound
	}
	if err := requireOwnRecord(tenant, tenantID); err != nil {
		return nil, err
	}
	if tenant.InspectionCA == nil {
		return nil, ErrInspectionCANotFound
	}
	return inspectionCAInfo(tenant.InspectionCA), nil
}

// DestroyInspectionCA revokes the tenant's inspection authority and destroys
// its key. The record says revoked before the key is deleted, and the
// authority leaves the record only once the backend that holds the key has
// confirmed that it is gone: a call that failed between the two is repeated
// until it answers nil. An authority destroyed while it was being created
// stays in the record as revoked, since its creator may still make the key:
// the creator removes both, and when it never came back a destroy after
// CreatingUntil does. ErrInspectionCANotFound means the tenant has no
// authority.
func (s *TenantAwareAdminService) DestroyInspectionCA(ctx context.Context, tenantID string) error {
	if tenantID == "" {
		return wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, "destroy tenant inspection authority", tenantID); err != nil {
		return err
	}
	if s.tenantDAO == nil {
		return fmt.Errorf("%w: no tenant record store holds the tenant CA inventory", ErrTenantCAKeysNotConfigured)
	}
	_, err := s.destroyInspectionCA(ctx, tenantID, "")
	return err
}

// destroyInspectionCA is DestroyInspectionCA for the authority caID, or
// whichever the tenant has when caID is empty. It reports whether the
// authority left the record: false with no error means that its key is
// deleted but its creator may still make it.
func (s *TenantAwareAdminService) destroyInspectionCA(ctx context.Context, tenantID, caID string) (removed bool, err error) {
	keys, err := s.inspectionCAKeys()
	if err != nil {
		return false, err
	}

	s.caCreateMu.Lock()
	defer s.caCreateMu.Unlock()

	now := time.Now().UTC()
	record, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		authority := tenant.InspectionCA
		if authority == nil || (caID != "" && authority.ID != caID) {
			return ErrInspectionCANotFound
		}
		if authority.Status != entities.CAStatusRevoked {
			authority.Status = entities.CAStatusRevoked
			authority.RevokedAt = &now
			tenant.UpdatedAt = now
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrTenantNotFound) || isNotFoundError(err) {
			return false, ErrInspectionCANotFound
		}
		return false, inspectionRecordError("revoke", err)
	}
	left := record.InspectionCA
	if err := keys.DeleteNonExportableCAKey(ctx, tenantID, left.ID, left.KeyBackend, left.KeyAlgorithm); err != nil {
		return false, caerrors.Wrap(caerrors.StorageFailure, err, "admin: the inspection authority is revoked but its key is not deleted yet; destroy it again: %s", err)
	}
	if left.CreatingUntil != nil && now.Before(*left.CreatingUntil) {
		s.logger.Info("tenant inspection authority revoked while it is being created; its record stays until its creator is done",
			slog.String("tenant_id", tenantID),
			slog.String("ca_id", left.ID),
			slog.Time("creating_until", *left.CreatingUntil))
		return false, nil
	}
	if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		authority := tenant.InspectionCA
		if authority == nil || authority.ID != left.ID {
			// Another call finished the same destruction.
			return nil
		}
		tenant.InspectionCA = nil
		tenant.RevokedInspectionCAs = unexpiredInspectionCAs(tenant.RevokedInspectionCAs, now)
		// An authority that never had a certificate has none to revoke.
		if authority.SerialNumber != "" {
			tenant.RevokedInspectionCAs = append(tenant.RevokedInspectionCAs, authority)
		}
		tenant.UpdatedAt = now
		return nil
	}); err != nil {
		return false, inspectionRecordError("remove", err)
	}
	s.logger.Info("tenant inspection authority destroyed",
		slog.String("tenant_id", tenantID),
		slog.String("ca_id", left.ID))
	return true, nil
}

// closeInspection keeps new inspection authorities out of the record of a
// tenant whose deletion begins, for a limited time: a deletion that fails
// leaves a live tenant, which may ask for one again. Best-effort: see
// checkInspectionReservation for what holds without it.
func (s *TenantAwareAdminService) closeInspection(ctx context.Context, tenantID string) {
	if s.tenantDAO == nil {
		return
	}
	until := time.Now().UTC().Add(inspectionClosedFor)
	_, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		tenant.InspectionClosedUntil = &until
		return nil
	})
	if err != nil && !errors.Is(err, ErrTenantNotFound) && !isNotFoundError(err) {
		s.logger.Warn("failed to mark the tenant's record at the start of its deletion",
			slog.String("tenant_id", tenantID),
			slog.String("error", err.Error()))
	}
}

// leftInspectionCA returns the inspection authority that the record kept
// under tenantID names, or nil. A record that cannot be read answers nil: it
// is not replaced either (saveTenantEntity).
func (s *TenantAwareAdminService) leftInspectionCA(ctx context.Context, tenantID string) *entities.TenantInspectionCA {
	if s.tenantDAO == nil {
		return nil
	}
	record, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if err != nil || record == nil || requireOwnRecord(record, tenantID) != nil {
		return nil
	}
	return record.InspectionCA
}

// removeLeftInspectionCA destroys the inspection authority caID that the
// record of a tenant go-qrdb no longer holds still names. The record must
// stay while it returns an error.
func (s *TenantAwareAdminService) removeLeftInspectionCA(ctx context.Context, tenantID, caID string) error {
	removed, err := s.destroyInspectionCA(ctx, tenantID, caID)
	if errors.Is(err, ErrInspectionCANotFound) {
		return nil
	}
	if err == nil && !removed {
		return errInspectionCAStillCreating
	}
	return err
}

// unexpiredInspectionCAs keeps the authorities whose certificates are still
// within their validity at now: an expired one needs no revocation.
func unexpiredInspectionCAs(revoked []*entities.TenantInspectionCA, now time.Time) []*entities.TenantInspectionCA {
	kept := make([]*entities.TenantInspectionCA, 0, len(revoked)+1)
	for _, a := range revoked {
		if a != nil && a.NotAfter.After(now) {
			kept = append(kept, a)
		}
	}
	return kept
}

// inspectionRecordError wraps a tenant record failure, and passes on the
// refusals the change itself made.
func inspectionRecordError(step string, err error) error {
	for _, refusal := range []error{ErrInspectionCAExists, ErrInspectionCANotFound, ErrInspectionCAInterrupted, ErrTenantNotFound, ErrTenantDeleted, ErrInvalidTenantID} {
		if errors.Is(err, refusal) {
			return err
		}
	}
	return caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to %s the inspection authority in the tenant record: %s", step, err)
}

// inspectionKeyError wraps a refusal of the key service. A refused algorithm
// is the caller's input.
func inspectionKeyError(step string, err error) error {
	if errors.Is(err, kms.ErrInvalidInput) {
		return wrapInputError("key_algorithm", err.Error())
	}
	return fmt.Errorf("admin: %s the inspection authority: %w", step, err)
}
