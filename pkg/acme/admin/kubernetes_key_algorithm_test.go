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
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// requireKubeAlgorithm requires that both CAs of the cluster have a key of
// the algorithm named want, in the answer and in the certificate.
func requireKubeAlgorithm(t *testing.T, cas *KubernetesClusterCAs, want string) {
	t.Helper()
	require.NotNil(t, cas)
	for _, info := range []*KubernetesCAInfo{cas.ClusterCA, cas.FrontProxyCA} {
		assert.Equal(t, want, info.KeyAlgorithm)
		assert.Equal(t, want, keyAlgorithmName(kubeCert(t, info)))
	}
}

// allowOnly is a crypto policy that permits the named key algorithms.
func allowOnly(names ...string) IssuerSignaturePolicy {
	return func(_ context.Context, _ string, issuer *x509.Certificate) error {
		if name := keyAlgorithmName(issuer); !slices.Contains(names, name) {
			return fmt.Errorf("%w: %s", cryptoagility.ErrNoAllowedAlgorithm, name)
		}
		return nil
	}
}

func TestClusterCA_KeyAlgorithmChoice(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)

	cas, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	requireKubeAlgorithm(t, cas, "ECDSA-P-256")

	req := kubeReq("prod")
	for _, step := range []struct{ choice, want string }{
		{"ECDSA-P384", "ECDSA-P-384"},
		{"", "ECDSA-P-384"},
		{"RSA-3072", "RSA-3072"},
		{"", "RSA-3072"},
		{"Ed25519", "Ed25519"},
		{"", "Ed25519"},
		{"ECDSA-P-256", "ECDSA-P-256"},
	} {
		req.KeyAlgorithm = step.choice
		cas, err = svc.RotateKubernetesClusterCAs(ctx, kubeTenant, req)
		require.NoError(t, err, "choice %q", step.choice)
		requireKubeAlgorithm(t, cas, step.want)
	}
}

func TestClusterCA_KeyAlgorithmRefusedByPolicy(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keysBefore := f.keyCount(t)
	policy := func(names ...string) {
		allowed := allowOnly(names...)
		svc.SetIssuerSignaturePolicy(func(ctx context.Context, tenant string, issuer *x509.Certificate) error {
			err := allowed(ctx, tenant, issuer)
			if err != nil {
				assert.Equal(t, keysBefore, f.keyCount(t), "the policy refuses before a key is made")
			}
			return err
		})
	}

	policy("ECDSA-P-384")
	_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, ErrKubernetesKeyAlgorithmNotAllowed, "the default is P-256, which is not allowed")
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	require.ErrorIs(t, KubernetesClusterRefusal(err), ErrKubernetesKeyAlgorithmNotAllowed)
	assert.Equal(t, keysBefore, f.keyCount(t))
	assert.Empty(t, tenantRecord(t, svc, kubeTenant).IntermediateCAs)

	req := kubeReq("prod")
	req.KeyAlgorithm = "ECDSA-P384"
	made, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, req)
	require.NoError(t, err)
	requireKubeAlgorithm(t, made, "ECDSA-P-384")
	keysBefore = f.keyCount(t)

	// A rotation keeps the replaced algorithm only while it is allowed.
	policy("ECDSA-P-521")
	_, err = svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, ErrKubernetesKeyAlgorithmNotAllowed)
	assert.Equal(t, keysBefore, f.keyCount(t))
	require.Len(t, tenantRecord(t, svc, kubeTenant).IntermediateCAs, 2)
	requireActiveIssuer(t, svc, kubeTenant, kubeCert(t, made.ClusterCA), true)

	// A policy that cannot be read is no refusal of the choice, and it too is
	// asked before a key is made.
	errPolicyDown := errors.New("policy store unavailable")
	svc.SetIssuerSignaturePolicy(func(context.Context, string, *x509.Certificate) error {
		assert.Equal(t, keysBefore, f.keyCount(t))
		return errPolicyDown
	})
	_, err = svc.RotateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.ErrorIs(t, err, errPolicyDown)
	require.NoError(t, KubernetesClusterRefusal(err))
	require.Len(t, tenantRecord(t, svc, kubeTenant).IntermediateCAs, 2)
}

// TestClusterCA_KeyAlgorithmOverREST makes and rotates the CAs of a cluster
// through the admin API's handlers, on the service and the key backend.
func TestClusterCA_KeyAlgorithmOverREST(t *testing.T) {
	f := newInspectionFixture(t)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	h := NewTenantHandlers(svc, slog.New(slog.DiscardHandler))
	send := func(serve http.HandlerFunc, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, kubernetesClustersURL, strings.NewReader(body))
		req = mux.SetURLVars(req, map[string]string{"id": kubeTenant, "cluster": "prod"})
		rec := httptest.NewRecorder()
		serve(rec, addUserToRequest(req, createAdminUser(kubeTenant)))
		return rec
	}
	answer := func(rec *httptest.ResponseRecorder) *KubernetesClusterCAs {
		var cas KubernetesClusterCAs
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &cas))
		return &cas
	}

	rec := send(h.CreateTenantKubernetesClusterCAs, `{"cluster_name":"prod","key_algorithm":"ECDSA-P384"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body)
	requireKubeAlgorithm(t, answer(rec), "ECDSA-P-384")

	rec = send(h.RotateTenantKubernetesClusterCAs, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body)
	requireKubeAlgorithm(t, answer(rec), "ECDSA-P-384")

	keysBefore := f.keyCount(t)
	rec = send(h.RotateTenantKubernetesClusterCAs, `{"key_algorithm":"ECDSA-P999"}`)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body)
	svc.SetIssuerSignaturePolicy(allowOnly("ECDSA-P-384"))
	rec = send(h.RotateTenantKubernetesClusterCAs, `{"key_algorithm":"ECDSA-P256"}`)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body)
	assert.Contains(t, rec.Body.String(), ErrKubernetesKeyAlgorithmNotAllowed.Error())
	assert.Equal(t, keysBefore, f.keyCount(t))
}

// p256Provider is a key backend that declares ECDSA on P-256 alone.
type p256Provider struct{ sealedProvider }

func (p p256Provider) Capabilities() types.Capabilities {
	caps := p.sealedProvider.Capabilities()
	caps.KeyAlgorithms = types.KeyAlgorithms{ECDSACurves: []string{"P-256"}}
	return caps
}

func TestClusterCA_KeyAlgorithmTheBackendLacks(t *testing.T) {
	ctx := context.Background()
	f := newInspectionFixture(t)
	provider, err := software.NewBackend(&software.Config{KeyStorage: f.keyStorage})
	require.NoError(t, err)
	f.base, err = xkms.New(&xkms.BackendConfig{Backend: p256Provider{sealedProvider{provider}}, CertStorage: f.certStorage})
	require.NoError(t, err)
	f.keys = backendkms.NewForBackend(f.base)
	svc := f.replica(t)
	kubeRoot(t, svc, kubeTenant)
	keysBefore := f.keyCount(t)

	for _, algorithm := range []string{"ECDSA-P384", "RSA-3072", "Ed25519", "ECDSA-P999"} {
		req := kubeReq("prod")
		req.KeyAlgorithm = algorithm
		_, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, req)
		require.Error(t, err, algorithm)
		assert.True(t, caerrors.IsType(KubernetesClusterRefusal(err), caerrors.Malformed), "%s: %v", algorithm, err)
		require.ErrorContains(t, KubernetesClusterRefusal(err), "key_algorithm", algorithm)
		assert.Equal(t, keysBefore, f.keyCount(t), algorithm)
		assert.Empty(t, tenantRecord(t, svc, kubeTenant).IntermediateCAs, algorithm)
	}
	made, err := svc.CreateKubernetesClusterCAs(ctx, kubeTenant, kubeReq("prod"))
	require.NoError(t, err)
	requireKubeAlgorithm(t, made, "ECDSA-P-256")
}
