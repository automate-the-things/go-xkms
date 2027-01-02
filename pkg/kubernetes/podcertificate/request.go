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

//go:build kubernetes

// Package podcertificate reads the requests of the Kubernetes pod-certificate
// API (certificates.k8s.io/v1 PodCertificateRequest) that name a tenant's
// signer. Map turns one request into the service identity a native unit of
// the same name and namespace gets, with the key, the node and the Pod it is
// for. It decides nothing about the node's evidence and issues nothing.
package podcertificate

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/url"
	"strings"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity"
)

const (
	// signerPath follows the tenant in the signer name.
	signerPath = "/pod"

	// reservedPrefix starts every signer name Kubernetes keeps for itself. No
	// slash ends it: the API reserves all names beginning with these letters,
	// kubernetes.io.example/pod included (PodCertificateRequestSpec.SignerName).
	reservedPrefix = "kubernetes.io"

	// defaultMaxExpiration is the bound the API gives a request that names
	// none (PodCertificateRequestSpec.MaxExpirationSeconds).
	defaultMaxExpiration = 24 * time.Hour
)

// Request is a pod certificate request under the tenant's signer name.
type Request struct {
	// ID is the service identity to issue; its TenantID is the tenant.
	ID spiffe.ID

	// PodUID identifies the Pod the certificate is for.
	PodUID string

	// NodeName and NodeUID identify the node the Pod is assigned to.
	NodeName string
	NodeUID  string

	// PublicKey is the key the kubelet generated. It fits the key policy of
	// the x509-svid profile, and the request proves its possession.
	PublicKey crypto.PublicKey

	// MaxLifetime is the upper bound the request puts on the certificate's
	// lifetime. It asks for no lifetime.
	MaxLifetime time.Duration
}

// SignerName is the signer name of a tenant's Pods: <tenant>/pod.
func SignerName(tenant string) string {
	return tenant + signerPath
}

// Map reads a request for the signer of tenant. A request of any other signer
// is ErrNotOurs, whatever else it holds. The identity comes from the service
// account and namespace the API server checked; names in the stub PKCS#10
// request are ignored.
func Map(tenant string, pcr *certificatesv1.PodCertificateRequest) (*Request, error) {
	if pcr == nil {
		return nil, &errs.Detail{Err: ErrFieldMissing, Detail: "request"}
	}
	spec := &pcr.Spec
	if strings.HasPrefix(spec.SignerName, reservedPrefix) || spec.SignerName != SignerName(tenant) {
		return nil, &errs.Detail{Err: ErrNotOurs, Detail: spec.SignerName}
	}

	// An empty namespace is refused here: ServiceID reads it as "default".
	for _, field := range []struct{ name, value string }{
		{"metadata.namespace", pcr.Namespace},
		{"spec.podName", spec.PodName},
		{"spec.podUID", string(spec.PodUID)},
		{"spec.serviceAccountUID", string(spec.ServiceAccountUID)},
		{"spec.nodeName", string(spec.NodeName)},
		{"spec.nodeUID", string(spec.NodeUID)},
	} {
		if field.value == "" {
			return nil, &errs.Detail{Err: ErrFieldMissing, Detail: field.name}
		}
	}

	id, err := workloadidentity.ServiceID(tenant, spec.ServiceAccountName, pcr.Namespace)
	if err != nil {
		return nil, err
	}
	uri, err := id.URI()
	if err != nil {
		return nil, err
	}
	key, err := requestedKey(tenant, uri, spec.StubPKCS10Request)
	if err != nil {
		return nil, err
	}

	bound := defaultMaxExpiration
	if spec.MaxExpirationSeconds != nil {
		bound = time.Duration(*spec.MaxExpirationSeconds) * time.Second
	}
	return &Request{
		ID:          id,
		PodUID:      string(spec.PodUID),
		NodeName:    string(spec.NodeName),
		NodeUID:     string(spec.NodeUID),
		PublicKey:   key,
		MaxLifetime: bound,
	}, nil
}

// requestedKey returns the key of a stub PKCS#10 request once the x509-svid
// profile accepts it for the identity and the request's signature proves its
// possession. The policy goes first, so a key of a kind the profile does not
// certify is reported as that and not as a bad signature.
func requestedKey(tenant string, uri *url.URL, der []byte) (crypto.PublicKey, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrStubRequestInvalid, Cause: err}
	}
	profile, ok := ca.NewX509SVIDProfile().(ca.TemplateValidator)
	if !ok {
		return nil, &errs.Detail{Err: ca.ErrUnsupportedProfileKey, Detail: ca.ProfileNameX509SVID + ": the profile states no key policy"}
	}
	if err := profile.ValidateTemplate(&x509.Certificate{
		Subject:   pkix.Name{OrganizationalUnit: []string{tenant}},
		URIs:      []*url.URL{uri},
		PublicKey: csr.PublicKey,
	}); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, &errs.Joined{Lead: ErrStubRequestInvalid, Cause: err}
	}
	return csr.PublicKey, nil
}
