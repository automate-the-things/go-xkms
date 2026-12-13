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

package cmd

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
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// ErrCALocalOpenFailed is returned when the local trusted-CA store cannot be opened.
var ErrCALocalOpenFailed = errors.New("ca: opening the local CA store failed")

// ErrCALocalNoBarrier is returned when local mode is asked for but no
// barrier is initialised: the CA root key is never kept unencrypted.
var ErrCALocalNoBarrier = errors.New("ca: local mode needs an initialised barrier (run \"xkey barrier init\")")

// ErrCALocalBarrierSealed is returned when the barrier that holds the
// local CA root key will not unseal.
var ErrCALocalBarrierSealed = errors.New("ca: the barrier holding the local CA is sealed")

// ErrCALocalIssueRequest is returned when local issuance gets no request.
var ErrCALocalIssueRequest = errors.New("ca: local issuance needs a request")

// ErrCALocalAlgorithm is returned for a leaf key algorithm local issuance
// cannot generate.
var ErrCALocalAlgorithm = errors.New("ca: unsupported leaf key algorithm")

// ErrCALocalSAN is returned for a subject alternative name local issuance
// cannot encode.
var ErrCALocalSAN = errors.New("ca: invalid subject alternative name")

// localCACommonName is the subject common name of the local root CA.
const localCACommonName = "xKey Local CA"

// localCAEmbeddedKeysPrefix is where, behind the barrier, the embedded
// service keeps its own key material.
const localCAEmbeddedKeysPrefix = "ca/embedded/keys/"

// localCAEmbeddedDir, under the xkey data directory, holds only the
// embedded service's non-secret state (certificates, attestation data).
const localCAEmbeddedDir = "ca-embedded"

// openLocalCA serves the local trusted CA from store, the barrier backend
// that holds the root key; dir keeps only non-secret embedded-service
// state. The returned func closes the store.
func openLocalCA(ctx context.Context, store xkms.StorageBackend, dir string) (transport.Client, func() error, error) {
	fail := func(cause error) (transport.Client, func() error, error) {
		return nil, nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: errors.Join(cause, store.Close())}
	}

	root, err := xkms.NewLocalTrustedCA(ctx, store, localCACommonName)
	if err != nil {
		return fail(err)
	}
	// The embedded service's own key material sits behind the barrier too.
	keyStorage, err := xkms.NewStoragePrefixBackend(store, localCAEmbeddedKeysPrefix)
	if err != nil {
		return fail(err)
	}
	svc, err := xkms.NewEmbeddedService(xkms.EmbeddedServiceConfig{
		KeyDir:     dir,
		KeyStorage: keyStorage,
		CA:         root,
	})
	if err != nil {
		return fail(err)
	}
	client, err := xkms.NewEmbedded(svc)
	if err != nil {
		xkms.Reset()
		return fail(err)
	}
	closeStore := func() error {
		xkms.Reset()
		return store.Close()
	}
	return client, closeStore, nil
}

// caLocalMode reports whether the CA commands use the local store.
func caLocalMode(cmd *cobra.Command) bool {
	// Local mode is only chosen by the --local flag on a real command.
	if cmd == nil {
		return false
	}
	local, err := cmd.Flags().GetBool("local")
	return err == nil && local
}

// localCAClient closes the local store together with the client.
type localCAClient struct {
	transport.Client
	closeStore func() error
}

// Close closes the client and then the local store.
func (c *localCAClient) Close() error {
	return errors.Join(c.Client.Close(), c.closeStore())
}

// connectLocalCA opens the local CA through the xkey barrier, refusing when
// no barrier is initialised or it will not unseal.
func connectLocalCA(cmd *cobra.Command) (transport.Client, error) {
	dataDir, err := resolveDataDir("")
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: err}
	}
	// The CA root private key is kept only behind the barrier: with no
	// barrier there is nowhere to keep it sealed, so local mode refuses.
	if !barrierRootKeyExists(dataDir) {
		return nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: ErrCALocalNoBarrier}
	}
	store, _, err := resolveSecretStoreBackend(cmd, dataDir, "CA", slog.Default())
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: errors.Join(ErrCALocalBarrierSealed, err)}
	}
	if store == nil {
		return nil, &SentinelCauseError{Sentinel: ErrCALocalOpenFailed, Cause: ErrCALocalNoBarrier}
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	client, closeStore, err := openLocalCA(ctx, store, filepath.Join(dataDir, localCAEmbeddedDir))
	if err != nil {
		return nil, err
	}
	return &localCAClient{Client: client, closeStore: closeStore}, nil
}

// IssueCertificate generates the leaf key here, in the caller, and has the
// local CA sign its CSR, so the caller receives the private key and the CA
// keeps no copy of it.
func (c *localCAClient) IssueCertificate(ctx context.Context, req *transport.IssueCertificateRequest) (*transport.IssueCertificateResponse, error) {
	if req == nil {
		return nil, ErrCALocalIssueRequest
	}
	key, err := generateLocalLeafKey(req.Algorithm)
	if err != nil {
		return nil, err
	}
	csrPEM, err := localLeafCSR(key, req)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	signed, err := c.SignCSR(ctx, &transport.SignCSRRequest{
		CSRPEM:       csrPEM,
		Profile:      req.Profile,
		ValidityDays: req.ValidityDays,
		TenantID:     req.TenantID,
	})
	if err != nil {
		return nil, err
	}
	return &transport.IssueCertificateResponse{
		CertificatePEM: signed.CertificatePEM,
		ChainPEM:       signed.ChainPEM,
		PrivateKeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		SerialNumber:   signed.SerialNumber,
	}, nil
}

// generateLocalLeafKey generates a leaf key for algorithm; empty means
// ECDSA P-256.
func generateLocalLeafKey(algorithm string) (crypto.Signer, error) {
	switch strings.ToLower(algorithm) {
	case "", "ecdsa-p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ecdsa-p521":
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "rsa2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa3072":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "rsa4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "ed25519":
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	default:
		return nil, fmt.Errorf("%w: %q", ErrCALocalAlgorithm, algorithm)
	}
}

// localLeafCSR builds the PEM CSR for req's subject and SANs, signed by key.
func localLeafCSR(key crypto.Signer, req *transport.IssueCertificateRequest) ([]byte, error) {
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: req.CommonName}}
	if req.Organization != "" {
		tmpl.Subject.Organization = []string{req.Organization}
	}
	for _, san := range req.SANs {
		kind, value, _ := strings.Cut(san, ":")
		switch strings.ToUpper(kind) {
		case "DNS":
			tmpl.DNSNames = append(tmpl.DNSNames, value)
		case "IP":
			ip := net.ParseIP(value)
			if ip == nil {
				return nil, fmt.Errorf("%w: %q", ErrCALocalSAN, san)
			}
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		case "EMAIL":
			tmpl.EmailAddresses = append(tmpl.EmailAddresses, value)
		case "URI":
			u, err := url.Parse(value)
			if err != nil {
				return nil, fmt.Errorf("%w: %q", ErrCALocalSAN, san)
			}
			tmpl.URIs = append(tmpl.URIs, u)
		default:
			if ip := net.ParseIP(san); ip != nil {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			} else {
				tmpl.DNSNames = append(tmpl.DNSNames, san)
			}
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}
