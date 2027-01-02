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
	"slices"
	"strings"
	"sync"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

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
// inspectionKeyTimeout of the reservation, or not at all: that is what it
// asks of the backend, which may answer later. The record therefore carries
// inspectionKeyWindow as the time to expect the creator back by, and no
// deadline after which anyone takes it for stopped (see finishedCreation).
const (
	inspectionKeyTimeout = 5 * time.Minute
	inspectionKeyWindow  = 2 * inspectionKeyTimeout
)

// ErrInspectionCAStillCreating is returned when an inspection authority was
// revoked but its record must stay, because its creator may still make the
// key. The call is repeated until it answers nil.
var ErrInspectionCAStillCreating = errors.New("admin: the tenant's inspection authority was still being created; its record is kept, repeat the request")

// inspectionState is what one service knows of inspection authorities beside
// the tenant records.
type inspectionState struct {
	mu sync.Mutex
	// ended names the authorities whose creation this service began and
	// ended without being able to say so in the tenant record.
	ended map[string]struct{}
}

// setEnded notes whether the creation of caID is known here to have ended.
func (i *inspectionState) setEnded(caID string, ended bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !ended {
		delete(i.ended, caID)
		return
	}
	if i.ended == nil {
		i.ended = make(map[string]struct{})
	}
	i.ended[caID] = struct{}{}
}

func (i *inspectionState) hasEnded(caID string) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	_, ended := i.ended[caID]
	return ended
}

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

	// Nothing is written until the key backend and the algorithm are
	// settled: a refusal leaves no record behind. A tenant whose record was
	// never written gets it with the reservation.
	prospect, stored, err := s.prospectiveCARecord(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var create func() *entities.Tenant
	if !stored {
		create = func() *entities.Tenant { return newTenantEntity(tenantID, prospect.Name, nil) }
	}
	var backend, algorithm string
	if req.KeyAlgorithm == "" {
		backend, algorithm, err = chooseInspectionKey(ctx, keys, permit, tenantID, req.CommonName, nil)
	} else {
		backend, algorithm, err = keys.NonExportableBackend(ctx, tenantID, req.KeyAlgorithm)
	}
	if err != nil {
		return nil, inspectionKeyError("choose the key of", err)
	}
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, caerrors.InternalServerError("admin: failed to generate the inspection authority's identifier: %s", err)
	}
	caID := kms.TenantInspectionCAIDPrefix + hex.EncodeToString(suffix[:])
	if err := requireNamedKeyServer(ctx, keys, tenantID, caID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	until := now.Add(inspectionKeyWindow)
	reserved := &entities.TenantInspectionCA{
		ID:            caID,
		CommonName:    req.CommonName,
		KeyAlgorithm:  algorithm,
		KeyBackend:    backend,
		CreatingUntil: &until,
		Status:        entities.CAStatusCreating,
		CreatedAt:     now,
	}
	if _, err := s.updateTenantRecord(ctx, tenantID, create, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		if tenant.InspectionCA != nil {
			return ErrInspectionCAExists
		}
		if tenant.Status == entities.TenantStatusDeleted {
			return ErrTenantDeleted
		}
		if len(tenant.InspectionHolds) > 0 {
			return fmt.Errorf("%w: its deletion has begun", ErrTenantDeleted)
		}
		tenant.InspectionCA = reserved
		tenant.UpdatedAt = now
		return nil
	}); err != nil {
		err = inspectionRecordError("reserve", err)
		if isInspectionRefusal(err) {
			return nil, err
		}
		// The store may have kept a reservation it did not confirm. No key
		// is made for it, so it is taken back.
		return nil, errors.Join(err, s.abandonInspectionCA(ctx, keys, tenantID, *reserved))
	}

	active, err := s.makeInspectionCA(ctx, keys, permit, tenantID, reserved, req)
	if err != nil && mayStillMakeKey(ctx, keys, tenantID, reserved.ID, err) {
		s.logger.Error("the key backend did not say whether it makes the key of an inspection authority; the reservation stays",
			slog.String("tenant_id", tenantID),
			slog.String("ca_id", reserved.ID),
			slog.String("key_backend", reserved.KeyBackend),
			slog.String("error", err.Error()))
		return nil, errors.Join(err, ErrInspectionCAStillCreating)
	}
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
// wraps cryptoagility.ErrNoAllowedAlgorithm. It makes no key. The algorithms
// in refused, by their full names, are left out: the device has turned out
// not to make them.
func chooseInspectionKey(ctx context.Context, keys kms.InspectionCAKeys, permit IssuerSignaturePolicy, tenantID, commonName string, refused []string) (backend, algorithm string, err error) {
	type held struct{ backend, algorithm string }
	type names struct{ algorithm, curve cryptoagility.Name }
	allowed := make(map[names]held)
	algorithms, curves := cryptoagility.NewSet(), cryptoagility.NewSet()
	for _, choice := range inspectionKeyChoices {
		at, full, err := keys.NonExportableBackend(ctx, tenantID, choice.name)
		if errors.Is(err, kms.ErrInvalidInput) {
			continue // the backend makes no such key
		}
		if err != nil {
			return "", "", err
		}
		if slices.Contains(refused, full) {
			continue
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
// after an error; reserved then names the algorithm the record names.
//
// The reservation is checked right before the key is made and right after.
// Whoever destroys the authority in between deletes a key that may not exist
// yet, so it leaves the entry in the record until the creation is known to
// have ended (finishedCreation): wherever the creator stops, the record names
// the key it may have made.
func (s *TenantAwareAdminService) makeInspectionCA(ctx context.Context, keys kms.InspectionCAKeys, permit IssuerSignaturePolicy, tenantID string, reserved *entities.TenantInspectionCA, req CreateInspectionCARequest) (*entities.TenantInspectionCA, error) {
	signer, err := s.makeInspectionKey(ctx, keys, permit, tenantID, reserved, req)
	if err != nil {
		return nil, err
	}
	authority := *reserved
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

// makeInspectionKey generates the key of the reserved authority. A backend
// may declare an algorithm the device behind it does not make: when the
// request named none, the next one allowed is tried under the same
// reservation, which names it before the key is made. One the request named is
// never replaced.
func (s *TenantAwareAdminService) makeInspectionKey(ctx context.Context, keys kms.InspectionCAKeys, permit IssuerSignaturePolicy, tenantID string, reserved *entities.TenantInspectionCA, req CreateInspectionCARequest) (crypto.Signer, error) {
	ctx, cancel := context.WithDeadline(ctx, reserved.CreatedAt.Add(inspectionKeyTimeout))
	defer cancel()
	var refused []string
	for {
		if err := s.checkInspectionReservation(ctx, tenantID, reserved.ID); err != nil {
			return nil, err
		}
		ended := false
		signer, err := keys.CreateNonExportableCAKey(ctx, tenantID, reserved.ID, reserved.KeyBackend, reserved.KeyAlgorithm, func(ctx context.Context) error {
			ended = true
			return s.endCreation(ctx, tenantID, reserved.ID)
		})
		if err == nil {
			return signer, nil
		}
		// A key that was made and refused has ended the reservation.
		notMade := !ended && errors.Is(err, kms.ErrInvalidInput)
		err = inspectionKeyError("create the key of", err)
		if req.KeyAlgorithm != "" || !notMade {
			return nil, err
		}
		refused = append(refused, reserved.KeyAlgorithm)
		backend, algorithm, chooseErr := chooseInspectionKey(ctx, keys, permit, tenantID, req.CommonName, refused)
		if chooseErr != nil {
			return nil, errors.Join(err, inspectionKeyError("choose the key of", chooseErr))
		}
		if backend != reserved.KeyBackend {
			return nil, errors.Join(err, inspectionKeyError("choose the key of", kms.ErrKeyBackendChanged))
		}
		if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
			if err := reservedInspectionCA(tenant, tenantID, reserved.ID); err != nil {
				return err
			}
			tenant.InspectionCA.KeyAlgorithm = algorithm
			tenant.UpdatedAt = time.Now().UTC()
			return nil
		}); err != nil {
			return nil, inspectionRecordError("reserve", err)
		}
		reserved.KeyAlgorithm = algorithm
	}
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

// ErrInspectionKeyServerUnknown refuses an inspection authority on a server that
// keeps its keys in a device or in files of its own and cannot name itself in
// the record: once the key was deleted no server could confirm that it is gone.
var ErrInspectionKeyServerUnknown = errors.New("admin: this server has no name of its own to record as the holder of the inspection authority's key")

// requireNamedKeyServer refuses, before anything is reserved for caID, a key
// backend that would be recorded without the server its keys are on.
func requireNamedKeyServer(ctx context.Context, keys kms.InspectionCAKeys, tenantID, caID string) error {
	at, err := keys.HeldKey(ctx, tenantID, caID)
	if err != nil && !errors.Is(err, kms.ErrKeyNotFound) {
		return inspectionKeyError("look for a key of", err)
	}
	if at.Unplaced != "" && at.Unplaced == at.Backend {
		return fmt.Errorf("%w: key backend %q; a server with datastore.mode \"remote\" keeps its name under datastore.path", ErrInspectionKeyServerUnknown, at.Backend)
	}
	return nil
}

// mayStillMakeKey reports whether the key backend may still make the key of
// caID although its creation failed with err: it was asked and did not answer.
// Once the key is there no other follows, so the creation has ended.
func mayStillMakeKey(ctx context.Context, keys kms.InspectionCAKeys, tenantID, caID string, err error) bool {
	var asked interface{ OutcomeUnknown() bool }
	if !errors.As(err, &asked) || !asked.OutcomeUnknown() {
		return false
	}
	_, err = keys.HeldKey(context.WithoutCancel(ctx), tenantID, caID)
	return err != nil
}

// abandonInspectionCA removes what a failed creation made. The creator makes
// no key after this, which is written first, with the revocation: whoever
// finds the record after an interruption can then finish without the creator.
// The key goes next and the entry last. While the key cannot be deleted the
// record keeps naming it, so that DestroyInspectionCA can finish; an entry
// removed meanwhile is written again. When the end cannot be written the key
// stays, as the evidence of it for the other replicas, and this service keeps
// the end in mind for a destroy it is asked for later.
func (s *TenantAwareAdminService) abandonInspectionCA(ctx context.Context, keys kms.InspectionCAKeys, tenantID string, reserved entities.TenantInspectionCA) error {
	// A cancelled request still removes what it made.
	ctx = context.WithoutCancel(ctx)
	if err := s.endCreation(ctx, tenantID, reserved.ID); err != nil {
		return fmt.Errorf("admin: note the end of the failed inspection authority; destroy the authority to remove it: %w", err)
	}
	// The deletion is this clean-up's own and ends by itself; the record is
	// written whatever time it took.
	keyCtx, cancel := context.WithTimeout(ctx, inspectionKeyTimeout)
	defer cancel()
	keyErr := keys.DeleteNonExportableCAKey(keyCtx, tenantID, reserved.ID, reserved.KeyBackend, reserved.KeyAlgorithm, reserved.ProviderKeyID)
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
	if err == nil || isInspectionRecordGone(err) {
		s.inspection.setEnded(reserved.ID, false)
		return keyErr
	}
	return errors.Join(keyErr, fmt.Errorf("admin: clear the failed inspection authority; destroy the authority to remove it: %w", err))
}

// endCreation notes, here and in the record, that the creator of the authority
// caID makes no key any more, whether or not its request still runs. It comes
// before every deletion of a key the creation made.
func (s *TenantAwareAdminService) endCreation(ctx context.Context, tenantID, caID string) error {
	s.inspection.setEnded(caID, true)
	// A record that no longer names the authority has nothing to note.
	if err := s.recordAbandoned(context.WithoutCancel(ctx), tenantID, caID); err != nil && !isInspectionRecordGone(err) {
		return err
	}
	return nil
}

// recordAbandoned revokes the authority caID and notes that its creator makes
// no key any more.
func (s *TenantAwareAdminService) recordAbandoned(ctx context.Context, tenantID, caID string) error {
	_, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		authority := tenant.InspectionCA
		if authority == nil || authority.ID != caID {
			return ErrInspectionCANotFound
		}
		now := time.Now().UTC()
		if authority.Status != entities.CAStatusRevoked {
			authority.Status = entities.CAStatusRevoked
			authority.RevokedAt = &now
		}
		authority.CreatingUntil = nil
		tenant.UpdatedAt = now
		return nil
	})
	return err
}

// isInspectionRecordGone reports whether err says that the tenant record, or
// the authority in it, is not there.
func isInspectionRecordGone(err error) bool {
	return errors.Is(err, ErrInspectionCANotFound) || errors.Is(err, ErrTenantNotFound) || isNotFoundError(err)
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
// the answer is then ErrInspectionCAStillCreating, and the creator removes
// both, or a repeated destroy that finds the key (finishedCreation).
// ErrInspectionCANotFound means the tenant has no authority.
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
	return s.destroyInspectionCA(ctx, tenantID, "")
}

// destroyInspectionCA is DestroyInspectionCA for the authority caID, or
// whichever the tenant has when caID is empty. Nil means that the authority
// has left the record.
func (s *TenantAwareAdminService) destroyInspectionCA(ctx context.Context, tenantID, caID string) error {
	keys, err := s.inspectionCAKeys()
	if err != nil {
		return err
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
			return ErrInspectionCANotFound
		}
		return inspectionRecordError("revoke", err)
	}
	left := record.InspectionCA
	if left.KeyBackend == "" {
		if left, err = s.bindInspectionKey(ctx, keys, tenantID, left); err != nil {
			return keptInspectionKeyError(err)
		}
	} else if left, err = s.placeInspectionKey(ctx, keys, tenantID, left); err != nil {
		return keptInspectionKeyError(err)
	}
	finished, err := s.finishedCreation(ctx, keys, tenantID, left)
	if err != nil {
		return keptInspectionKeyError(err)
	}
	if !finished {
		// Nothing is deleted: a key that turns up only now would be gone
		// with nothing written that says so, and no later call could tell
		// its creation from one that is still to make its key.
		s.logger.Info("tenant inspection authority revoked while it is being created; its record stays until its creator is done",
			slog.String("tenant_id", tenantID),
			slog.String("ca_id", left.ID),
			slog.Time("creating_until", *left.CreatingUntil))
		return ErrInspectionCAStillCreating
	}
	if left.CreatingUntil != nil {
		// Written before the key goes: a deletion interrupted after it is
		// repeated by a service that finds no key and never knew the creator.
		if left, err = s.recordCreationEnded(ctx, tenantID, left); err != nil {
			return err
		}
	}
	if left.ProviderKeyID == "" {
		// Written before the deletion is scheduled: the name of the key may
		// lead to it no more after that.
		id, err := keys.ProviderKeyID(ctx, tenantID, left.ID, left.KeyBackend, left.KeyAlgorithm)
		if err != nil {
			return keptInspectionKeyError(err)
		}
		if id != "" {
			if left, err = s.recordProviderKeyID(ctx, tenantID, left, id); err != nil {
				return err
			}
		}
	}
	if err := keys.DeleteNonExportableCAKey(ctx, tenantID, left.ID, left.KeyBackend, left.KeyAlgorithm, left.ProviderKeyID); err != nil {
		return keptInspectionKeyError(err)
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
		return inspectionRecordError("remove", err)
	}
	s.inspection.setEnded(left.ID, false)
	s.logger.Info("tenant inspection authority destroyed",
		slog.String("tenant_id", tenantID),
		slog.String("ca_id", left.ID))
	return nil
}

// keptInspectionKeyError wraps a failure to delete the key of a revoked
// authority, whose record therefore stays.
func keptInspectionKeyError(err error) error {
	return caerrors.Wrap(caerrors.StorageFailure, err, "admin: the inspection authority is revoked but its key is not deleted yet; destroy it again: %s", err)
}

// finishedCreation reports, before the key of the revoked authority left is
// deleted, whether its creation is known to have ended, so that no key can
// turn up once the deletion is confirmed. One of these events says so:
//
//   - The creator cleared CreatingUntil: it activated the authority, or
//     abandoned it.
//   - This service ran the creation, abandoned it and could not write that.
//   - The key is in the backend. A reservation generates one key under one
//     name, so once this one is deleted no other follows.
//
// That CreatingUntil has passed is no such event: a backend asked for the key
// may still answer after it. So the record of a creator that died before its
// key was there stays, and with it the last deletion of the tenant fails with
// ErrInspectionCAStillCreating, until the key turns up and is deleted. When it
// never does nothing here ends the wait: that a key was never asked for is
// known to no replica.
func (s *TenantAwareAdminService) finishedCreation(ctx context.Context, keys kms.InspectionCAKeys, tenantID string, left *entities.TenantInspectionCA) (bool, error) {
	if left.CreatingUntil == nil || s.inspection.hasEnded(left.ID) {
		return true, nil
	}
	held, err := keys.HeldKey(ctx, tenantID, left.ID)
	if err != nil && !errors.Is(err, kms.ErrKeyNotFound) {
		return false, fmt.Errorf("look for the key: %w", err)
	}
	// Another backend's answer says nothing about the key, neither that it is
	// there nor that it is not.
	if held.Backend != left.KeyBackend {
		return false, fmt.Errorf("%w: the key of tenant %s CA %s is recorded in another one", kms.ErrKeyBackendChanged, tenantID, left.ID)
	}
	return err == nil, nil
}

// recordCreationEnded clears CreatingUntil of the revoked authority left, whose
// creation has ended (finishedCreation), and returns the authority as recorded
// now.
func (s *TenantAwareAdminService) recordCreationEnded(ctx context.Context, tenantID string, left *entities.TenantInspectionCA) (*entities.TenantInspectionCA, error) {
	record, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		authority := tenant.InspectionCA
		if authority == nil || authority.ID != left.ID {
			return ErrInspectionCANotFound
		}
		authority.CreatingUntil = nil
		tenant.UpdatedAt = time.Now().UTC()
		return nil
	})
	if err != nil {
		return nil, inspectionRecordError("note the end of the creation of", err)
	}
	return record.InspectionCA, nil
}

// recordProviderKeyID names, in the record of the revoked authority left, the
// key id its provider holds for it, unless one is named already, and returns
// the authority as recorded now.
func (s *TenantAwareAdminService) recordProviderKeyID(ctx context.Context, tenantID string, left *entities.TenantInspectionCA, id string) (*entities.TenantInspectionCA, error) {
	record, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		authority := tenant.InspectionCA
		if authority == nil || authority.ID != left.ID {
			return ErrInspectionCANotFound
		}
		if authority.ProviderKeyID == "" {
			authority.ProviderKeyID = id
			tenant.UpdatedAt = time.Now().UTC()
		}
		return nil
	})
	if err != nil {
		return nil, inspectionRecordError("note the provider's key ID of", err)
	}
	return record.InspectionCA, nil
}

// bindInspectionKey names, in the record, the backend that holds the key of
// left, an authority recorded before key backends were. The backend at hand is
// taken only when it holds a key under the authority's name whose public key
// is the one in the authority's certificate; otherwise the error wraps
// kms.ErrKeyBackendChanged and nothing is written. Whether the backend would
// generate such a key today does not matter. It returns the authority as
// recorded now.
func (s *TenantAwareAdminService) bindInspectionKey(ctx context.Context, keys kms.InspectionCAKeys, tenantID string, left *entities.TenantInspectionCA) (*entities.TenantInspectionCA, error) {
	unbound := func(reason string) error {
		return fmt.Errorf("%w: the record of tenant %s CA %s names no key backend, and %s", kms.ErrKeyBackendChanged, tenantID, left.ID, reason)
	}
	block, _ := pem.Decode([]byte(left.CertificatePEM))
	if block == nil {
		return nil, unbound("has no certificate to know the key by")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, unbound("its certificate cannot be read: " + err.Error())
	}
	held, err := keys.HeldKey(ctx, tenantID, left.ID)
	if errors.Is(err, kms.ErrKeyNotFound) {
		return nil, unbound("the key backend at hand holds no such key")
	}
	if err != nil {
		return nil, err
	}
	public, ok := held.Public.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !public.Equal(cert.PublicKey) {
		return nil, unbound("the key backend at hand holds another key under the name")
	}
	return s.recordKeyBackend(ctx, tenantID, left, held)
}

// placeInspectionKey names, in the record, the server that holds the key of
// left, when the record names the key backend without it: that server alone can
// confirm later that the key is gone, and only while it still finds the key can
// it tell that it is the one. The key found must be of the recorded algorithm
// and, where the authority has a certificate, the certificate's; another one
// is refused with kms.ErrKeyBackendChanged. Nothing is written when the key is
// not found here, or its public key cannot be read. It returns the authority
// as recorded now.
func (s *TenantAwareAdminService) placeInspectionKey(ctx context.Context, keys kms.InspectionCAKeys, tenantID string, left *entities.TenantInspectionCA) (*entities.TenantInspectionCA, error) {
	if strings.Contains(left.KeyBackend, "@") {
		return left, nil
	}
	held, err := keys.HeldKey(ctx, tenantID, left.ID)
	if err != nil || held.Unplaced != left.KeyBackend || held.Backend == held.Unplaced {
		// Not found, unreadable, or nothing to add: what follows answers.
		return left, nil
	}
	other := func(reason string) error {
		return fmt.Errorf("%w: the record of tenant %s CA %s names no server, and %s", kms.ErrKeyBackendChanged, tenantID, left.ID, reason)
	}
	if left.KeyAlgorithm != "" && left.KeyAlgorithm != held.Algorithm {
		return nil, other("the key under the name is " + held.Algorithm + ", not " + left.KeyAlgorithm)
	}
	if left.CertificatePEM != "" {
		block, _ := pem.Decode([]byte(left.CertificatePEM))
		if block == nil {
			return nil, other("its certificate cannot be read")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, other("its certificate cannot be read: " + err.Error())
		}
		public, ok := held.Public.(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !public.Equal(cert.PublicKey) {
			return nil, other("this one holds another key under the name")
		}
	}
	return s.recordKeyBackend(ctx, tenantID, left, held)
}

// recordKeyBackend names held, the key found of left, in the record, unless the
// record has changed its key backend since left was read, and returns the
// authority as recorded now.
func (s *TenantAwareAdminService) recordKeyBackend(ctx context.Context, tenantID string, left *entities.TenantInspectionCA, held kms.HeldKey) (*entities.TenantInspectionCA, error) {
	record, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		authority := tenant.InspectionCA
		if authority == nil || authority.ID != left.ID {
			return ErrInspectionCANotFound
		}
		if authority.KeyBackend == left.KeyBackend {
			authority.KeyBackend = held.Backend
			authority.KeyAlgorithm = held.Algorithm
			tenant.UpdatedAt = time.Now().UTC()
		}
		return nil
	})
	if err != nil {
		return nil, inspectionRecordError("bind", err)
	}
	return record.InspectionCA, nil
}

// closeInspection keeps new inspection authorities out of the record of a
// tenant whose deletion begins: it adds a hold, which belongs to this deletion
// alone, and returns its name. While the record carries any hold no authority
// is reserved. A hold ends with the record, or when its own deletion is known
// to have failed (reopenInspection), never by time: a deletion may take as
// long as it takes, and one whose worker stopped may still commit. A tenant
// without a record gets one that carries the hold: an authority could
// otherwise be reserved with a record of its own. ErrTenantNotFound says that
// go-qrdb holds no such tenant: there is nothing to delete, and a tenant made
// under the ID later is another one. After any error the deletion must not
// begin.
func (s *TenantAwareAdminService) closeInspection(ctx context.Context, tenantID string) (hold string, err error) {
	name := tenantID
	if s.tenantSvc != nil {
		tenant, err := s.tenantSvc.GetTenant(ctx, tenantID)
		if errors.Is(err, qrdbsdk.ErrTenantMissing) || qrdbsdk.IsNotFound(err) {
			return "", ErrTenantNotFound
		}
		if err != nil {
			return "", caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to check that the tenant exists; nothing is deleted: %s", err)
		}
		name = tenant.Name
	}
	if s.tenantDAO == nil {
		return "", nil
	}
	hold = rand.Text()
	create := func() *entities.Tenant { return newTenantEntity(tenantID, name, nil) }
	if _, err := s.updateTenantRecord(ctx, tenantID, create, func(tenant *entities.Tenant) error {
		if err := requireOwnRecord(tenant, tenantID); err != nil {
			return err
		}
		tenant.InspectionHolds = append(slices.Clone(tenant.InspectionHolds), hold)
		return nil
	}); err != nil {
		// The store may have kept a hold it did not confirm.
		s.reopenInspection(ctx, tenantID, hold)
		if isInspectionRefusal(err) {
			return "", err
		}
		return "", caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to mark the tenant's record at the start of its deletion; nothing is deleted: %s", err)
	}
	return hold, nil
}

// reopenInspection lifts the hold closeInspection returned to a deletion that
// is known to have failed: the tenant lives and may get an inspection
// authority. The holds of other deletions, here or on another replica, stay.
// A hold that cannot be lifted is logged and stays until the tenant is
// deleted.
func (s *TenantAwareAdminService) reopenInspection(ctx context.Context, tenantID, hold string) {
	if hold == "" || s.tenantDAO == nil {
		return
	}
	errNotHeld := errors.New("the record does not carry the hold")
	// A request cancelled meanwhile still lets the living tenant go on.
	_, err := s.updateTenantRecord(context.WithoutCancel(ctx), tenantID, nil, func(tenant *entities.Tenant) error {
		at := slices.Index(tenant.InspectionHolds, hold)
		if tenant.ID != tenantID || at < 0 {
			return errNotHeld
		}
		tenant.InspectionHolds = slices.Delete(slices.Clone(tenant.InspectionHolds), at, at+1)
		return nil
	})
	if err != nil && !errors.Is(err, errNotHeld) && !errors.Is(err, ErrTenantNotFound) && !isNotFoundError(err) {
		s.logger.Warn("failed to lift the hold of a failed deletion from the tenant's record",
			slog.String("tenant_id", tenantID),
			slog.String("hold", hold),
			slog.String("error", err.Error()))
	}
}

// leftRecord returns the record kept under tenantID, or nil when there is
// none. A record that cannot be read, or is not the tenant's, is an error: it
// may name a key.
func (s *TenantAwareAdminService) leftRecord(ctx context.Context, tenantID string) (*entities.Tenant, error) {
	if s.tenantDAO == nil {
		return nil, nil
	}
	record, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if isNotFoundError(err) || (err == nil && record == nil) {
		return nil, nil
	}
	if err != nil {
		return nil, inspectionRecordError("read", err)
	}
	if err := requireOwnRecord(record, tenantID); err != nil {
		return nil, err
	}
	return record, nil
}

// removeLeftInspectionCA destroys the inspection authority caID that the
// record of a tenant go-qrdb no longer holds still names, and no other. The
// record must stay while it returns an error.
func (s *TenantAwareAdminService) removeLeftInspectionCA(ctx context.Context, tenantID, caID string) error {
	err := s.destroyInspectionCA(ctx, tenantID, caID)
	if errors.Is(err, ErrInspectionCANotFound) {
		return nil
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
	if isInspectionRefusal(err) {
		return err
	}
	return caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to %s the inspection authority in the tenant record: %s", step, err)
}

// isInspectionRefusal reports whether err is a refusal by a change to the
// tenant record, which then was not written.
func isInspectionRefusal(err error) bool {
	for _, refusal := range []error{ErrInspectionCAExists, ErrInspectionCANotFound, ErrInspectionCAInterrupted, ErrTenantNotFound, ErrTenantDeleted, ErrInvalidTenantID} {
		if errors.Is(err, refusal) {
			return true
		}
	}
	return false
}

// inspectionKeyError wraps a refusal of the key service. A refused algorithm
// is the caller's input.
func inspectionKeyError(step string, err error) error {
	if errors.Is(err, kms.ErrInvalidInput) {
		return wrapInputError("key_algorithm", err.Error())
	}
	return fmt.Errorf("admin: %s the inspection authority: %w", step, err)
}
