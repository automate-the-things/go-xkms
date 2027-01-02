// Copyright (c) 2025 Jeremy Hahn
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

//go:build integration

package cluster

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// envACMECAFile names the CA certificate the nodes' ACME listeners chain to,
// the one gen-certs.sh makes.
const envACMECAFile = "CLUSTER_ACME_CA_FILE"

// acmeURLs returns the base URLs of the three nodes' ACME listeners, indexed
// as nodeURLs is.
func acmeURLs(t *testing.T) [3]string {
	t.Helper()
	return [3]string{
		requiredEnv(t, "CLUSTER_NODE1_ACME_URL"),
		requiredEnv(t, "CLUSTER_NODE2_ACME_URL"),
		requiredEnv(t, "CLUSTER_NODE3_ACME_URL"),
	}
}

// acmeHTTPClient trusts the CA of the nodes' ACME listeners and nothing else.
func acmeHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(requiredEnv(t, envACMECAFile))
	if err != nil {
		t.Fatalf("read the ACME listeners' CA: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("the ACME listeners' CA file holds no certificate")
	}
	return &http.Client{
		Timeout: 2 * requestTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		},
	}
}

// createTenantBinding creates an external account binding of tenantID through
// the admin API of the node at baseURL.
func createTenantBinding(t *testing.T, ctx context.Context, baseURL, tenantID string) *acme.ExternalAccountBinding {
	t.Helper()
	body, err := json.Marshal(admin.CreateEABRequest{Purpose: entities.EABPurposeAccountBinding})
	if err != nil {
		t.Fatalf("encode the binding request: %v", err)
	}
	code, answer, err := post(ctx, baseURL+"/api/v1/tenants/"+url.PathEscape(tenantID)+"/eab", string(body))
	if err != nil || code != http.StatusCreated {
		t.Fatalf("create a binding on %s: status=%d err=%v", baseURL, code, err)
	}
	var created admin.CreateEABResponse
	if err := json.Unmarshal(answer, &created); err != nil {
		t.Fatalf("decode the binding: %v", err)
	}
	key, err := base64.RawURLEncoding.DecodeString(created.MACKey)
	if err != nil || len(key) == 0 || created.ID == "" {
		t.Fatalf("the created binding has no key identifier or no usable MAC key: %v", err)
	}
	return &acme.ExternalAccountBinding{KID: created.ID, Key: key}
}

// registerAccount registers a new ACME account through the node at acmeURL,
// bound by binding.
func registerAccount(t *testing.T, ctx context.Context, client *http.Client, acmeURL string, binding *acme.ExternalAccountBinding) error {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate an account key: %v", err)
	}
	rctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	c := &acme.Client{Key: key, HTTPClient: client, DirectoryURL: acmeURL + "/acme/directory"}
	account, err := c.Register(rctx, &acme.Account{ExternalAccountBinding: binding}, acme.AcceptTOS)
	if err != nil {
		return err
	}
	if account.Status != acme.StatusValid {
		t.Fatalf("account registered through %s: status %q, want %q", acmeURL, account.Status, acme.StatusValid)
	}
	return nil
}

// TestCluster_ACMEBindingClaimedOnAnotherNode: each node seals with a barrier
// of its own, so the MAC key of an external account binding is under the
// keyring the nodes share. A binding made on one node is claimed through
// another, and a binding made on a node that has since been killed is claimed
// through each of the two that are left.
func TestCluster_ACMEBindingClaimedOnAnotherNode(t *testing.T) {
	requireDocker(t)
	nodes := nodeURLs(t)
	acmeNodes := acmeURLs(t)
	client := acmeHTTPClient(t)
	ctx := context.Background()
	waitAllReady(t, ctx, nodes)
	waitLeader(t, ctx, nodes)

	const makerIdx = 1
	maker := nodes[makerIdx-1]
	tenantID := fmt.Sprintf("acme-binding-%d", time.Now().UnixNano())
	body, err := json.Marshal(admin.CreateTenantRequest{
		ID:                  tenantID,
		Name:                tenantID,
		AdminUsername:       testutil.FirstBootTenantAdmin,
		AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(),
	})
	if err != nil {
		t.Fatalf("encode the tenant request: %v", err)
	}
	code, answer, err := post(ctx, maker+"/api/v1/tenants", string(body))
	if err != nil || code != http.StatusCreated {
		t.Fatalf("create tenant %s: status=%d err=%v body=%s", tenantID, code, err, answer)
	}

	claimed := createTenantBinding(t, ctx, maker, tenantID)
	later := [2]*acme.ExternalAccountBinding{
		createTenantBinding(t, ctx, maker, tenantID),
		createTenantBinding(t, ctx, maker, tenantID),
	}

	// claim registers an account through node nodeIdx, which may need a
	// moment to apply the write that made the binding, or to see a leader.
	claim := func(nodeIdx int, binding *acme.ExternalAccountBinding) {
		t.Helper()
		poll(t, 60*time.Second, 1*time.Second, func() (bool, string) {
			if err := registerAccount(t, ctx, client, acmeNodes[nodeIdx-1], binding); err != nil {
				return false, fmt.Sprintf("claim a binding through node%d: %v", nodeIdx, err)
			}
			return true, ""
		})
	}
	claim(2, claimed)

	// The claim is the cluster's, not node 2's: a third node refuses a
	// second account for it once it has applied the claim.
	poll(t, 20*time.Second, 1*time.Second, func() (bool, string) {
		code, answer, err := get(ctx, nodes[2]+"/api/v1/tenants/"+url.PathEscape(tenantID)+"/eab/"+url.PathEscape(claimed.KID))
		if err != nil || code != http.StatusOK {
			return false, fmt.Sprintf("read the claimed binding on node3: status=%d err=%v", code, err)
		}
		var info admin.EABInfo
		if err := json.Unmarshal(answer, &info); err != nil {
			return false, fmt.Sprintf("decode the claimed binding: %v", err)
		}
		return info.Status == entities.EABStatusUsed, fmt.Sprintf("the claimed binding is %q on node3", info.Status)
	})
	if err := registerAccount(t, ctx, client, acmeNodes[2], claimed); err == nil {
		t.Fatal("node3 registered a second account with a claimed binding")
	}

	t.Cleanup(func() { restoreCluster(t, ctx, nodes, makerIdx) })
	dockerAction(t, "kill", nodeContainer(t, makerIdx))
	claim(2, later[0])
	claim(3, later[1])
}
