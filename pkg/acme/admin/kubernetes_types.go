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

package admin

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// Kubernetes cluster CA errors. Every build defines them, so that a build
// without the kubernetes tag answers each operation with the same typed
// refusal on every transport.
var (
	// ErrKubernetesNotBuiltIn is the answer of a build without the
	// kubernetes tag.
	ErrKubernetesNotBuiltIn = errors.New("admin: Kubernetes cluster CAs are not built in; build with the kubernetes tag")
	// ErrKubernetesClusterExists refuses a second set of CAs under one
	// cluster name, and one while a deletion of the first has not finished.
	ErrKubernetesClusterExists = errors.New("admin: the tenant's cluster already has CAs; rotate or delete them")
	// ErrKubernetesClusterNotFound means the tenant has no CAs under the
	// cluster name.
	ErrKubernetesClusterNotFound = errors.New("admin: the tenant has no CAs for this cluster")
	// ErrKubernetesClusterInterrupted means a deletion or another rotation
	// came between the start and the end of a creation or rotation.
	ErrKubernetesClusterInterrupted = errors.New("admin: the cluster's CAs were deleted or rotated while these were being created")
	// ErrKubernetesKeyAlgorithmNotAllowed means the crypto policies of the
	// tenant forbid the key algorithm the new CAs would have.
	ErrKubernetesKeyAlgorithmNotAllowed = errors.New("admin: the crypto policy does not allow this key algorithm for the cluster's CAs; name an allowed key_algorithm")
)

// KubernetesClusterCAsRequest asks for the CAs of one Kubernetes cluster.
type KubernetesClusterCAsRequest struct {
	// ClusterName names the cluster within the tenant: 1 to 49 lower-case
	// letters, digits or '-', beginning and ending with a letter or digit.
	ClusterName string `json:"cluster_name"`
	// ValidityYears is the life of both CAs; 0 means 5 years. Neither CA
	// outlives the tenant's root CA.
	ValidityYears int `json:"validity_years,omitempty"`
	// KeyAlgorithm names the key algorithm of both CAs with its curve or
	// size, such as "ECDSA-P384". Empty means ECDSA on P-256 for new CAs, and
	// for a rotation the algorithm of the CAs it replaces.
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
}

// KubernetesCAInfo describes one CA of a Kubernetes cluster.
type KubernetesCAInfo struct {
	ID string `json:"id"`
	// Purpose is entities.CAPurposeKubernetesCluster or
	// entities.CAPurposeKubernetesFrontProxy.
	Purpose        string    `json:"purpose"`
	CommonName     string    `json:"common_name"`
	SerialNumber   string    `json:"serial_number,omitempty"`
	KeyAlgorithm   string    `json:"key_algorithm,omitempty"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
	Status         string    `json:"status"`
	CertificatePEM string    `json:"certificate_pem,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// KubernetesClusterCAs describes the CAs of one Kubernetes cluster.
type KubernetesClusterCAs struct {
	ClusterName  string            `json:"cluster_name"`
	ClusterCA    *KubernetesCAInfo `json:"cluster_ca,omitempty"`
	FrontProxyCA *KubernetesCAInfo `json:"front_proxy_ca,omitempty"`
	// Previous holds the CAs that rotations replaced and that have not
	// expired. They issue nothing; the cluster keeps trusting them until the
	// certificates they issued are renewed.
	Previous []*KubernetesCAInfo `json:"previous,omitempty"`
	// PendingDeletion holds the CAs that issue nothing but whose key the key
	// backend still holds, because deleting it failed.
	// SweepKubernetesClusterCAs deletes those keys.
	PendingDeletion []*KubernetesCAInfo `json:"pending_deletion,omitempty"`
}

// kubernetesIssuerRegistry is a CA that checks the issuer of a Kubernetes
// certificate against the tenants' CA records (*ca.CA).
type kubernetesIssuerRegistry interface {
	SetKubernetesIssuerLookup(lookup ca.KubernetesIssuerLookup)
}

// ServeKubernetesIssuers makes authority check the issuer of every Kubernetes
// certificate against this service's tenant records. Whoever composes the
// service with its CA calls it once at start. An authority that takes no
// lookup, a nil one included, is left as it is.
func (s *TenantAwareAdminService) ServeKubernetesIssuers(authority ca.TCGCA) {
	if registry, ok := authority.(kubernetesIssuerRegistry); ok {
		registry.SetKubernetesIssuerLookup(s.kubernetesIssuer)
	}
}

// kubernetesIssuer implements ca.KubernetesIssuerLookup over the tenant
// record. It reads the record on every call, so a CA deleted or rotated out
// on another replica stops issuing here at once. No CA of a tenant that is
// suspended, disabled or deleted is active.
func (s *TenantAwareAdminService) kubernetesIssuer(ctx context.Context, tenantID string, issuer *x509.Certificate) (ca.KubernetesIssuerRecord, error) {
	var record ca.KubernetesIssuerRecord
	if s.tenantDAO == nil {
		return record, fmt.Errorf("%w: no tenant record store holds the tenant CA inventory", ErrTenantCAKeysNotConfigured)
	}
	tenant, err := s.tenantDAO.Get(ctx, entities.StringToEntityID(tenantID))
	if err != nil && !isNotFoundError(err) {
		return record, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to read the tenant record: %s", err)
	}
	if tenant == nil || issuer == nil {
		return record, nil
	}
	if root := tenant.RootCA; root != nil && root.Status == entities.CAStatusActive {
		if record.Root, err = parsePEMCertificate(root.CertificatePEM); err != nil {
			return ca.KubernetesIssuerRecord{}, fmt.Errorf("admin: tenant root CA record: %w", err)
		}
	}
	operational, err := s.kubernetesTenantOperational(ctx, tenant, tenantID)
	if err != nil {
		return ca.KubernetesIssuerRecord{}, err
	}
	if !operational {
		return record, nil
	}
	for _, ica := range tenant.IntermediateCAs {
		if ica == nil || !entities.IsKubernetesCAPurpose(ica.Purpose) || ica.Status != entities.CAStatusActive {
			continue
		}
		cert, err := parsePEMCertificate(ica.CertificatePEM)
		if err != nil {
			return ca.KubernetesIssuerRecord{}, fmt.Errorf("admin: Kubernetes CA %s record: %w", ica.ID, err)
		}
		if cert.Equal(issuer) {
			record.Active = true
			break
		}
	}
	return record, nil
}

// kubernetesTenantOperational reports whether the tenant may issue: its local
// record is active and so is its status in go-qrdb, which owns it. It is the
// check ACME finalization makes, which passes too when no status source is
// set, and it is made at every issuance, since a suspension changes no CA
// record. A status that cannot be read is an error.
func (s *TenantAwareAdminService) kubernetesTenantOperational(ctx context.Context, tenant *entities.Tenant, tenantID string) (bool, error) {
	if !tenant.IsActive() {
		return false, nil
	}
	if s.tenantSvc == nil {
		return true, nil
	}
	current, err := s.tenantSvc.GetTenant(ctx, tenantID)
	if errors.Is(err, qrdbsdk.ErrTenantMissing) || qrdbsdk.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, caerrors.Wrap(caerrors.StorageFailure, err, "admin: failed to read the tenant's status: %s", err)
	}
	return current.Status == qrdbsdk.TenantStatusActive, nil
}
