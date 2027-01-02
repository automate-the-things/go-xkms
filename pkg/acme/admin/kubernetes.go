// Copyright (c) 2026 Automate The Things, LLC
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

//go:build kubernetes

package admin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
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
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

const (
	// defaultKubernetesCAValidityYears is the life of a cluster's CAs whose
	// request names none.
	defaultKubernetesCAValidityYears = 5
	// maxKubernetesCAValidityYears bounds a requested life.
	maxKubernetesCAValidityYears = 100
	// maxKubernetesClusterNameLen keeps the longest common name, the
	// front-proxy CA's, within the 64 characters X.520 allows.
	maxKubernetesClusterNameLen = 49

	// A deletion or a rotation on one replica can revoke a reservation whose
	// creator, on another, is about to make its key. The record names that key
	// for as long as it can still appear: the creator makes keys only within
	// kubernetesKeyCreationLimit of the reservation, and only while the record
	// still says creating, and a revoked reservation stays in the record for
	// kubernetesReservationHold, so that every later sweep of the cluster
	// deletes the key again. The hold is the longer by what replicas' clocks
	// may differ and a key backend may take to finish a call given up on. A
	// creator that lives to clean up after itself ends the hold early.
	kubernetesKeyCreationLimit = 5 * time.Minute
	kubernetesReservationHold  = time.Hour
)

// kubernetesCARoles lists the CAs of a cluster: the purpose its record
// carries, the suffix of its common name and the profile that marks its
// certificate with the role.
var kubernetesCARoles = []struct {
	purpose, commonName string
	profile             func() ca.ProfileProvider
}{
	{entities.CAPurposeKubernetesCluster, " cluster CA", ca.NewKubernetesClusterCAProfile},
	{entities.CAPurposeKubernetesFrontProxy, " front-proxy CA", ca.NewKubernetesFrontProxyCAProfile},
}

// kubernetesMaker holds what the creation of a cluster's CAs needs, checked
// before anything is reserved.
type kubernetesMaker struct {
	keys       kms.TenantCAKeys
	permit     IssuerSignaturePolicy
	root       *x509.Certificate
	rootSigner crypto.Signer
	years      int
}

// CreateKubernetesClusterCAs makes the cluster CA and the front-proxy CA of
// one of the tenant's Kubernetes clusters, each with a key of its own that
// stays in the tenant's key backend: of req.KeyAlgorithm, or on P-256 when it
// names none. An algorithm the backend lacks is malformed input, one the
// tenant's crypto policy forbids is ErrKubernetesKeyAlgorithmNotAllowed, and
// neither leaves a key or a reservation. Both are issued by the tenant's own
// root CA: a tenant without one is refused with ErrTenantRootCANotFound. A
// cluster name that already has CAs is refused with
// ErrKubernetesClusterExists on every replica, since the names are reserved
// in the tenant record by compare-and-swap before a key is generated.
func (s *TenantAwareAdminService) CreateKubernetesClusterCAs(ctx context.Context, tenantID string, req KubernetesClusterCAsRequest) (*KubernetesClusterCAs, error) {
	return s.makeKubernetesClusterCAs(ctx, "create Kubernetes cluster CAs", tenantID, req, func(existing []*entities.TenantIntermediateCA) error {
		for _, ica := range existing {
			if ica.Status != entities.CAStatusRevoked || ica.KeyID != "" {
				return ErrKubernetesClusterExists
			}
		}
		return nil
	})
}

// RotateKubernetesClusterCAs replaces both CAs of a cluster. The new ones
// become active together; the replaced ones issue nothing from then on and
// their keys are deleted, but Get still returns their certificates until they
// expire, for the cluster to trust both while its certificates are renewed.
// Until the new CAs are active the old ones keep issuing. A rotation that
// never finished is superseded by the next. Without req.KeyAlgorithm each new
// CA keeps the key algorithm of the one it replaces, which the policy must
// still permit.
func (s *TenantAwareAdminService) RotateKubernetesClusterCAs(ctx context.Context, tenantID string, req KubernetesClusterCAsRequest) (*KubernetesClusterCAs, error) {
	return s.makeKubernetesClusterCAs(ctx, "rotate Kubernetes cluster CAs", tenantID, req, func(existing []*entities.TenantIntermediateCA) error {
		if !slices.ContainsFunc(existing, func(ica *entities.TenantIntermediateCA) bool { return ica.Status == entities.CAStatusActive }) {
			return ErrKubernetesClusterNotFound
		}
		for _, ica := range existing {
			if ica.Status == entities.CAStatusCreating {
				revokeKubernetesCA(ica, time.Now().UTC())
			}
		}
		return nil
	})
}

// makeKubernetesClusterCAs reserves a new pair of CAs for the cluster when
// admit accepts the CAs its record holds, makes them, and puts them in the
// place of the active ones. admit runs inside the compare-and-swap and may
// change the entries it is given.
func (s *TenantAwareAdminService) makeKubernetesClusterCAs(ctx context.Context, op, tenantID string, req KubernetesClusterCAsRequest, admit func([]*entities.TenantIntermediateCA) error) (*KubernetesClusterCAs, error) {
	if err := admitKubernetesCluster(ctx, op, tenantID, req.ClusterName); err != nil {
		return nil, err
	}
	if req.ValidityYears < 0 || req.ValidityYears > maxKubernetesCAValidityYears {
		return nil, wrapInputError("validity_years", fmt.Sprintf("validity must be 0 to %d years", maxKubernetesCAValidityYears))
	}
	maker := kubernetesMaker{keys: s.tenantCAKeys(), permit: s.issuerSignaturePolicy(), years: req.ValidityYears}
	if maker.keys == nil {
		return nil, ErrTenantCAKeysNotConfigured
	}
	if maker.permit == nil {
		return nil, ErrIssuerPolicyNotConfigured
	}
	if maker.years == 0 {
		maker.years = defaultKubernetesCAValidityYears
	}

	s.caCreateMu.Lock()
	defer s.caCreateMu.Unlock()

	var err error
	if maker.root, maker.rootSigner, err = s.kubernetesRoot(ctx, maker.keys, tenantID); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	made := make([]*entities.TenantIntermediateCA, 0, len(kubernetesCARoles))
	for _, role := range kubernetesCARoles {
		var suffix [16]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return nil, caerrors.InternalServerError("admin: failed to generate a Kubernetes CA's identifier: %s", err)
		}
		id := "int-" + role.purpose + "-" + hex.EncodeToString(suffix[:])
		made = append(made, &entities.TenantIntermediateCA{
			ID:          id,
			CommonName:  req.ClusterName + role.commonName,
			ParentType:  "tenant",
			Purpose:     role.purpose,
			ClusterName: req.ClusterName,
			KeyID:       id,
			Status:      entities.CAStatusCreating,
			CreatedAt:   now,
			UpdatedAt:   now,
		})
	}
	if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		existing := kubernetesClusterEntries(tenant, req.ClusterName)
		if err := admit(existing); err != nil {
			return err
		}
		for _, ica := range made {
			reserved := *ica
			ica.KeyAlgorithm = req.KeyAlgorithm
			if i := slices.IndexFunc(existing, func(old *entities.TenantIntermediateCA) bool {
				return old.Status == entities.CAStatusActive && old.Purpose == ica.Purpose
			}); i >= 0 && req.KeyAlgorithm == "" {
				ica.KeyAlgorithm = existing[i].KeyAlgorithm
			}
			reserved.KeyAlgorithm = ""
			tenant.IntermediateCAs = append(tenant.IntermediateCAs, &reserved)
		}
		tenant.UpdatedAt = now
		return nil
	}); err != nil {
		return nil, kubernetesRecordError("reserve", err)
	}

	record, err := s.activateKubernetesCAs(ctx, maker, tenantID, req.ClusterName, made)
	if err != nil {
		active, abandonErr := s.abandonKubernetesCAs(ctx, maker.keys, tenantID, req.ClusterName, made)
		if abandonErr != nil {
			// A transport answers a refusal with the refusal's text alone, so
			// what is left behind is named here.
			s.logger.Error("Kubernetes cluster CAs of a failed operation remain; delete the cluster's CAs to remove them",
				slog.String("op", op),
				slog.String("tenant_id", tenantID),
				slog.String("cluster", req.ClusterName),
				slog.Any("error", abandonErr))
		}
		if active == nil {
			return nil, errors.Join(err, abandonErr)
		}
		// The activation was stored and only its answer was lost.
		record = active
	}
	s.logger.Info("Kubernetes cluster CAs issued",
		slog.String("op", op),
		slog.String("tenant_id", tenantID),
		slog.String("cluster", req.ClusterName),
		slog.String("cluster_ca_id", made[0].ID),
		slog.String("front_proxy_ca_id", made[1].ID))
	// The new CAs are active and the replaced ones already issue nothing. A
	// replaced key that could not be deleted is named by the record, and so by
	// the answer, until a sweep, the next rotation or the deletion removes it.
	swept, err := s.sweepKubernetesCAs(context.WithoutCancel(ctx), maker.keys, tenantID, req.ClusterName)
	if swept != nil {
		record = swept
	}
	if err != nil {
		s.logger.Error("failed to delete the key of a replaced Kubernetes CA; sweep the cluster's CAs to retry",
			slog.String("tenant_id", tenantID),
			slog.String("cluster", req.ClusterName),
			slog.String("error", err.Error()))
	}
	return kubernetesClusterInfo(record, req.ClusterName, now), nil
}

// admitKubernetesCluster checks the tenant binding of ctx and the names a
// Kubernetes cluster operation is given.
func admitKubernetesCluster(ctx context.Context, op, tenantID, cluster string) error {
	if tenantID == "" {
		return wrapInputError("tenant_id", "tenant ID is required")
	}
	if err := admitTenant(ctx, op, tenantID); err != nil {
		return err
	}
	valid := cluster != "" && len(cluster) <= maxKubernetesClusterNameLen &&
		cluster[0] != '-' && cluster[len(cluster)-1] != '-'
	for _, c := range cluster {
		valid = valid && (c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-')
	}
	if !valid {
		return wrapInputError("cluster_name", fmt.Sprintf("the cluster name must be 1 to %d lower-case letters, digits or '-', beginning and ending with a letter or digit", maxKubernetesClusterNameLen))
	}
	return nil
}

// kubernetesRoot returns the certificate and signer of the tenant's own
// active root CA.
func (s *TenantAwareAdminService) kubernetesRoot(ctx context.Context, keys kms.TenantCAKeys, tenantID string) (*x509.Certificate, crypto.Signer, error) {
	tenant, err := s.kubernetesTenant(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	if err := requireKubernetesRoot(tenant, nil); err != nil {
		return nil, nil, err
	}
	cert, signer, err := loadCA(ctx, keys, tenantID, kms.TenantRootCAID, true)
	if isMissingCAKey(err) {
		return nil, nil, fmt.Errorf("%w: %w", ErrTenantRootCANotFound, err)
	}
	if err != nil {
		return nil, nil, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to load the tenant's root CA: %s", err)
	}
	if err := requireKubernetesRoot(tenant, cert); err != nil {
		return nil, nil, err
	}
	if !time.Now().Before(cert.NotAfter) {
		return nil, nil, fmt.Errorf("%w: the tenant's root CA has expired", ErrTenantRootCANotFound)
	}
	return cert, signer, nil
}

// requireKubernetesRoot refuses a tenant whose record holds no active root
// CA, or, when root is given, one whose certificate is not root. The key
// backend has one slot for the root, so what it holds is not always what the
// record names, and only the recorded root vouches for a cluster's CAs.
func requireKubernetesRoot(tenant *entities.Tenant, root *x509.Certificate) error {
	if tenant == nil || tenant.RootCA == nil {
		return ErrTenantRootCANotFound
	}
	if tenant.RootCA.Status != entities.CAStatusActive {
		return fmt.Errorf("%w: the tenant's root CA is %s", ErrTenantRootCANotFound, tenant.RootCA.Status)
	}
	if root == nil {
		return nil
	}
	recorded, err := parsePEMCertificate(tenant.RootCA.CertificatePEM)
	if err != nil {
		return fmt.Errorf("admin: tenant root CA record: %w", err)
	}
	if !recorded.Equal(root) {
		return fmt.Errorf("%w: the root CA in the key backend is not the one the tenant's record names", ErrTenantRootCANotFound)
	}
	return nil
}

// kubernetesTenant reads the tenant record, nil when the tenant has none.
func (s *TenantAwareAdminService) kubernetesTenant(ctx context.Context, tenantID string) (*entities.Tenant, error) {
	if s.tenantDAO == nil {
		return nil, fmt.Errorf("%w: no tenant record store holds the tenant CA inventory", ErrTenantCAKeysNotConfigured)
	}
	tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if err != nil {
		if isNotFoundError(err) {
			return nil, nil
		}
		return nil, kubernetesRecordError("read", err)
	}
	return tenant, nil
}

// activateKubernetesCAs makes the key and certificate of each reserved CA,
// then activates them together and retires the CAs they replace. The caller
// cleans up after an error.
func (s *TenantAwareAdminService) activateKubernetesCAs(ctx context.Context, maker kubernetesMaker, tenantID, cluster string, made []*entities.TenantIntermediateCA) (*entities.Tenant, error) {
	makeCtx, cancel := context.WithDeadline(ctx, made[0].CreatedAt.Add(kubernetesKeyCreationLimit))
	defer cancel()
	for i, role := range kubernetesCARoles {
		if err := s.requireKubernetesReservation(makeCtx, tenantID, cluster, made[i].ID); err != nil {
			return nil, err
		}
		if err := maker.make(makeCtx, tenantID, made[i], role.profile()); err != nil {
			return nil, err
		}
	}
	record, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		// A root replaced meanwhile did not issue these CAs: the ones they
		// would replace stay.
		if err := requireKubernetesRoot(tenant, maker.root); err != nil {
			return err
		}
		now := time.Now().UTC()
		activated := 0
		for _, ica := range kubernetesClusterEntries(tenant, cluster) {
			i := slices.IndexFunc(made, func(m *entities.TenantIntermediateCA) bool { return m.ID == ica.ID })
			switch {
			case i >= 0 && ica.Status == entities.CAStatusCreating:
				*ica = *made[i]
				ica.Status = entities.CAStatusActive
				ica.UpdatedAt = now
				activated++
			case i < 0 && ica.Status == entities.CAStatusActive:
				ica.Status = entities.CAStatusPendingRotation
				ica.UpdatedAt = now
			}
		}
		if activated != len(made) {
			return ErrKubernetesClusterInterrupted
		}
		tenant.UpdatedAt = now
		return nil
	})
	if err != nil {
		return nil, kubernetesRecordError("activate", err)
	}
	return record, nil
}

// requireKubernetesReservation refuses with ErrKubernetesClusterInterrupted
// when the record no longer reserves the CA id for its creator.
func (s *TenantAwareAdminService) requireKubernetesReservation(ctx context.Context, tenantID, cluster, id string) error {
	tenant, err := s.kubernetesTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if tenant == nil || !slices.ContainsFunc(kubernetesClusterEntries(tenant, cluster), func(ica *entities.TenantIntermediateCA) bool {
		return ica.ID == id && ica.Status == entities.CAStatusCreating
	}) {
		return ErrKubernetesClusterInterrupted
	}
	return nil
}

// make generates the key of the reserved CA, of the algorithm its
// KeyAlgorithm names once the backend and the policy accept it, issues its
// certificate under the tenant's root, and fills authority with both. After a
// key creation that failed, and so may yet finish in the backend, authority's
// NotAfter is the end of the reservation's hold.
func (m kubernetesMaker) make(ctx context.Context, tenantID string, authority *entities.TenantIntermediateCA, profile ca.ProfileProvider) error {
	refused := false
	signer, err := m.keys.CreateCAKey(ctx, tenantID, authority.ID, authority.KeyAlgorithm, func(key crypto.PublicKey) error {
		err := m.permitKey(ctx, tenantID, &x509.Certificate{
			Subject:            pkix.Name{CommonName: authority.CommonName},
			PublicKeyAlgorithm: publicKeyAlgorithm(key),
			PublicKey:          key,
		})
		refused = err != nil
		return err
	})
	switch {
	case refused:
		return err
	case errors.Is(err, kms.ErrInvalidInput):
		return wrapInputError("key_algorithm", err.Error())
	case err != nil:
		authority.NotAfter = authority.CreatedAt.Add(kubernetesReservationHold)
		return fmt.Errorf("admin: create the key of the %s: %w", authority.CommonName, err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("admin: generate the serial number of the %s: %w", authority.CommonName, err)
	}
	notAfter := authority.CreatedAt.AddDate(m.years, 0, 0)
	if notAfter.After(m.root.NotAfter) {
		notAfter = m.root.NotAfter
	}
	cert, err := (&ca.Issuer{Signer: m.rootSigner, Certificate: m.root}).Issue(rand.Reader, &ca.CertificateSpec{
		Serial: serial,
		Subject: pkix.Name{
			CommonName:         authority.CommonName,
			Organization:       []string{tenantID},
			OrganizationalUnit: []string{tenantID},
		},
		NotBefore: authority.CreatedAt,
		NotAfter:  notAfter,
		PublicKey: signer.Public(),
		Profile:   profile,
		Request: &ca.CertificateRequest{
			Subject:        ca.Subject{CommonName: authority.CommonName, Organization: tenantID, OrganizationalUnit: tenantID},
			TenantID:       tenantID,
			IsCA:           true,
			MaxPathLen:     0,
			MaxPathLenZero: true,
		},
	})
	if err != nil {
		return caerrors.Wrap(caerrors.SigningFailure, err, "admin: failed to issue the %s: %s", authority.CommonName, err)
	}
	// The policy answered for the algorithm before the key was made; this
	// asks it about the key the backend returned.
	if err := m.permitKey(ctx, tenantID, cert); err != nil {
		return err
	}
	if err := m.keys.StoreCACertificate(ctx, tenantID, authority.ID, cert); err != nil {
		return caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to store the certificate of the %s: %s", authority.CommonName, err)
	}
	authority.SerialNumber = cert.SerialNumber.String()
	authority.KeyAlgorithm = keyAlgorithmName(cert)
	authority.NotBefore = cert.NotBefore
	authority.NotAfter = cert.NotAfter
	authority.CertificatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	return nil
}

// permitKey asks the tenant's crypto policy about the key of cert. A policy
// that forbids its algorithm is ErrKubernetesKeyAlgorithmNotAllowed; one that
// cannot be read is another error.
func (m kubernetesMaker) permitKey(ctx context.Context, tenantID string, cert *x509.Certificate) error {
	err := m.permit(ctx, tenantID, cert)
	if errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) {
		return fmt.Errorf("%w: the %s: %w", ErrKubernetesKeyAlgorithmNotAllowed, cert.Subject.CommonName, err)
	}
	if err != nil {
		return fmt.Errorf("admin: the key algorithm of the %s: %w", cert.Subject.CommonName, err)
	}
	return nil
}

// publicKeyAlgorithm is the X.509 algorithm of a tenant CA's key.
func publicKeyAlgorithm(key crypto.PublicKey) x509.PublicKeyAlgorithm {
	switch key.(type) {
	case *ecdsa.PublicKey:
		return x509.ECDSA
	case *rsa.PublicKey:
		return x509.RSA
	}
	return x509.Ed25519
}

// keyAlgorithmName names the algorithm of cert's key with its curve or size.
func keyAlgorithmName(cert *x509.Certificate) string {
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return cert.PublicKeyAlgorithm.String() + "-" + pub.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", pub.N.BitLen())
	}
	return cert.PublicKeyAlgorithm.String()
}

// abandonKubernetesCAs removes the keys and reservations of a creation or
// rotation that failed. While a key cannot be deleted the record keeps naming
// it, so that a deletion can finish. When the record holds exactly the made
// CAs active, the operation did not fail: that record is returned and nothing
// is removed.
func (s *TenantAwareAdminService) abandonKubernetesCAs(ctx context.Context, keys kms.TenantCAKeys, tenantID, cluster string, made []*entities.TenantIntermediateCA) (*entities.Tenant, error) {
	// A cancelled request still removes what it made.
	ctx = context.WithoutCancel(ctx)
	activated, others := 0, 0
	record, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		activated, others = 0, 0
		for _, ica := range kubernetesClusterEntries(tenant, cluster) {
			active := ica.Status == entities.CAStatusActive
			i := slices.IndexFunc(made, func(m *entities.TenantIntermediateCA) bool { return m.ID == ica.ID })
			if i < 0 {
				if active {
					others++
				}
				continue
			}
			if active {
				activated++
			}
			if ica.Status == entities.CAStatusCreating {
				ica.Status = entities.CAStatusRevoked
			}
			if ica.SerialNumber == "" {
				// No key is made from here on: only one whose creation
				// failed is still waited for.
				ica.NotAfter = time.Time{}
				if made[i].SerialNumber == "" {
					ica.NotAfter = made[i].NotAfter
				}
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrTenantNotFound) && !isNotFoundError(err) {
		return nil, fmt.Errorf("admin: clear the failed Kubernetes CAs; delete the cluster's CAs to remove them: %w", err)
	}
	if err == nil && activated == len(made) && others == 0 {
		return record, nil
	}
	if err == nil && activated > 0 {
		// The CAs are written active together and retired together, so this
		// record was changed by something else: an active CA keeps its key.
		return nil, nil
	}
	// The keys are deleted by name, not only through the record: a deletion
	// or another rotation may have dropped the reservations before the keys
	// were made.
	var failed error
	for _, m := range made {
		if err := keys.DeleteCA(ctx, tenantID, m.ID); err != nil {
			failed = errors.Join(failed, fmt.Errorf("admin: delete the key of the failed %s; delete the cluster's CAs to remove it: %w", m.CommonName, err))
		}
	}
	if failed != nil {
		return nil, failed
	}
	if _, err := s.sweepKubernetesCAs(ctx, keys, tenantID, cluster); err != nil {
		return nil, fmt.Errorf("admin: clear the failed Kubernetes CAs; delete the cluster's CAs to remove them: %w", err)
	}
	return nil, nil
}

// sweepKubernetesCAs deletes the key of every CA of the cluster that issues
// no longer, and then drops from the record those whose certificate has
// expired, or whose hold is over when they never had one. An entry names its
// key until the key is gone. A held entry's key is deleted at every sweep,
// since it may have been made after the last. The record is returned as the
// sweep left it, or nil when it could not be written.
func (s *TenantAwareAdminService) sweepKubernetesCAs(ctx context.Context, keys kms.TenantCAKeys, tenantID, cluster string) (*entities.Tenant, error) {
	tenant, err := s.kubernetesTenant(ctx, tenantID)
	if err != nil || tenant == nil {
		return nil, err
	}
	// Read before the keys are deleted: a hold that ends meanwhile lasts
	// until the next sweep.
	now := time.Now().UTC()
	deleted := make(map[string]bool)
	var failed error
	for _, ica := range kubernetesClusterEntries(tenant, cluster) {
		if kubernetesCAInUse(ica) || ica.KeyID == "" && ica.SerialNumber != "" {
			continue
		}
		if err := keys.DeleteCA(ctx, tenantID, ica.ID); err != nil {
			failed = errors.Join(failed, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to delete the key of Kubernetes CA %s: %s", ica.ID, err))
			continue
		}
		deleted[ica.ID] = true
	}
	record, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		for _, ica := range kubernetesClusterEntries(tenant, cluster) {
			if deleted[ica.ID] {
				ica.KeyID = ""
			}
		}
		tenant.IntermediateCAs = slices.DeleteFunc(tenant.IntermediateCAs, func(ica *entities.TenantIntermediateCA) bool {
			return isKubernetesClusterEntry(ica, cluster) && !kubernetesCAInUse(ica) && ica.KeyID == "" &&
				(ica.SerialNumber != "" || deleted[ica.ID]) && !ica.NotAfter.After(now)
		})
		tenant.UpdatedAt = now
		return nil
	})
	if err != nil {
		record = nil
		if !errors.Is(err, ErrTenantNotFound) && !isNotFoundError(err) {
			failed = errors.Join(failed, kubernetesRecordError("clear", err))
		}
	}
	return record, failed
}

// GetKubernetesClusterCAs returns the CAs of one of the tenant's clusters, or
// ErrKubernetesClusterNotFound. A CA whose status is creating is one whose
// creation has not finished: it issues nothing, and
// DeleteKubernetesClusterCAs removes it.
func (s *TenantAwareAdminService) GetKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) (*KubernetesClusterCAs, error) {
	if err := admitKubernetesCluster(ctx, "get Kubernetes cluster CAs", tenantID, cluster); err != nil {
		return nil, err
	}
	tenant, err := s.kubernetesTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if tenant != nil {
		if info := kubernetesClusterInfo(tenant, cluster, time.Now()); info.ClusterCA != nil || info.FrontProxyCA != nil {
			return info, nil
		}
	}
	return nil, ErrKubernetesClusterNotFound
}

// SweepKubernetesClusterCAs deletes the keys of the cluster's CAs that issue
// no longer, for a rotation that could not: the CAs PendingDeletion names. It
// touches no active CA and none that is being created, may be repeated, and
// succeeds when nothing is pending. An error means that a key may still be
// there. Like a deletion it does not ask for an active tenant, since it only
// removes keys nothing uses. ErrKubernetesClusterNotFound means what it means
// to GetKubernetesClusterCAs.
func (s *TenantAwareAdminService) SweepKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) (*KubernetesClusterCAs, error) {
	if err := admitKubernetesCluster(ctx, "sweep Kubernetes cluster CAs", tenantID, cluster); err != nil {
		return nil, err
	}
	keys := s.tenantCAKeys()
	if keys == nil {
		return nil, ErrTenantCAKeysNotConfigured
	}

	s.caCreateMu.Lock()
	defer s.caCreateMu.Unlock()

	if _, err := s.GetKubernetesClusterCAs(ctx, tenantID, cluster); err != nil {
		return nil, err
	}
	if _, err := s.sweepKubernetesCAs(ctx, keys, tenantID, cluster); err != nil {
		return nil, fmt.Errorf("admin: not all keys of the cluster's replaced CAs are deleted yet; sweep them again: %w", err)
	}
	s.logger.Info("Kubernetes cluster CAs swept",
		slog.String("tenant_id", tenantID),
		slog.String("cluster", cluster))
	return s.GetKubernetesClusterCAs(ctx, tenantID, cluster)
}

// DeleteKubernetesClusterCAs revokes every CA of the cluster and destroys
// their keys. The record says revoked before a key is deleted: a call that
// failed between the two is repeated until it answers nil. The revoked CAs
// stay in the tenant record until they expire, and the cluster name may be
// used again at once. A CA revoked while it was being created stays for
// kubernetesReservationHold, and each deletion until then deletes its key
// again. ErrKubernetesClusterNotFound means there was nothing left to delete.
func (s *TenantAwareAdminService) DeleteKubernetesClusterCAs(ctx context.Context, tenantID, cluster string) error {
	if err := admitKubernetesCluster(ctx, "delete Kubernetes cluster CAs", tenantID, cluster); err != nil {
		return err
	}
	keys := s.tenantCAKeys()
	if keys == nil {
		return ErrTenantCAKeysNotConfigured
	}
	if s.tenantDAO == nil {
		return fmt.Errorf("%w: no tenant record store holds the tenant CA inventory", ErrTenantCAKeysNotConfigured)
	}

	s.caCreateMu.Lock()
	defer s.caCreateMu.Unlock()

	if _, err := s.updateTenantRecord(ctx, tenantID, nil, func(tenant *entities.Tenant) error {
		now := time.Now().UTC()
		found := false
		for _, ica := range kubernetesClusterEntries(tenant, cluster) {
			found = found || ica.Status != entities.CAStatusRevoked || ica.KeyID != "" || ica.SerialNumber == ""
			if ica.Status != entities.CAStatusRevoked {
				revokeKubernetesCA(ica, now)
			}
		}
		if !found {
			return ErrKubernetesClusterNotFound
		}
		tenant.UpdatedAt = now
		return nil
	}); err != nil {
		if errors.Is(err, ErrTenantNotFound) || isNotFoundError(err) {
			return ErrKubernetesClusterNotFound
		}
		return kubernetesRecordError("revoke", err)
	}
	if _, err := s.sweepKubernetesCAs(ctx, keys, tenantID, cluster); err != nil {
		return fmt.Errorf("admin: the cluster's CAs are revoked but not all their keys are deleted yet; delete them again: %w", err)
	}
	s.logger.Info("Kubernetes cluster CAs deleted",
		slog.String("tenant_id", tenantID),
		slog.String("cluster", cluster))
	return nil
}

// revokeKubernetesCA marks ica revoked. One still being created, which has no
// certificate, is held in the record until its key can no longer appear.
func revokeKubernetesCA(ica *entities.TenantIntermediateCA, now time.Time) {
	if ica.SerialNumber == "" {
		ica.NotAfter = ica.CreatedAt.Add(kubernetesReservationHold)
	}
	ica.Status = entities.CAStatusRevoked
	ica.UpdatedAt = now
}

// kubernetesCAInUse reports whether ica issues, or is being made to issue.
func kubernetesCAInUse(ica *entities.TenantIntermediateCA) bool {
	return ica.Status == entities.CAStatusActive || ica.Status == entities.CAStatusCreating
}

// isKubernetesClusterEntry reports whether ica is a CA of cluster.
func isKubernetesClusterEntry(ica *entities.TenantIntermediateCA, cluster string) bool {
	return ica != nil && ica.ClusterName == cluster && entities.IsKubernetesCAPurpose(ica.Purpose)
}

// kubernetesClusterEntries returns the CAs the record holds for cluster.
func kubernetesClusterEntries(tenant *entities.Tenant, cluster string) []*entities.TenantIntermediateCA {
	var entries []*entities.TenantIntermediateCA
	for _, ica := range tenant.IntermediateCAs {
		if isKubernetesClusterEntry(ica, cluster) {
			entries = append(entries, ica)
		}
	}
	return entries
}

// kubernetesClusterInfo describes the CAs the record holds for cluster. An
// active CA comes before one still being created.
func kubernetesClusterInfo(tenant *entities.Tenant, cluster string, now time.Time) *KubernetesClusterCAs {
	info := &KubernetesClusterCAs{ClusterName: cluster}
	for _, ica := range kubernetesClusterEntries(tenant, cluster) {
		described := &KubernetesCAInfo{
			ID:             ica.ID,
			Purpose:        ica.Purpose,
			CommonName:     ica.CommonName,
			SerialNumber:   ica.SerialNumber,
			KeyAlgorithm:   ica.KeyAlgorithm,
			NotBefore:      ica.NotBefore,
			NotAfter:       ica.NotAfter,
			Status:         ica.Status,
			CertificatePEM: ica.CertificatePEM,
			CreatedAt:      ica.CreatedAt,
		}
		if kubernetesCAInUse(ica) {
			slot := &info.ClusterCA
			if ica.Purpose == entities.CAPurposeKubernetesFrontProxy {
				slot = &info.FrontProxyCA
			}
			if *slot == nil || ica.Status == entities.CAStatusActive {
				*slot = described
			}
		} else if ica.Status == entities.CAStatusPendingRotation && ica.NotAfter.After(now) {
			info.Previous = append(info.Previous, described)
		}
		if !kubernetesCAInUse(ica) && ica.KeyID != "" {
			info.PendingDeletion = append(info.PendingDeletion, described)
		}
	}
	return info
}

// kubernetesRecordError wraps a tenant record failure, and passes on the
// refusals the change itself made.
func kubernetesRecordError(step string, err error) error {
	for _, refusal := range []error{ErrKubernetesClusterExists, ErrKubernetesClusterNotFound, ErrKubernetesClusterInterrupted, ErrTenantRootCANotFound, ErrTenantNotFound} {
		if errors.Is(err, refusal) {
			return err
		}
	}
	return caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to %s the cluster's CAs in the tenant record: %s", step, err)
}
