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

package service

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"

	"github.com/jeremyhahn/go-xkms/pkg/acme/client"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
)

// claimsOf runs use on the claims of cfg, through a store handle of its own.
func claimsOf(t *testing.T, cfg *Config, use func(qrdbsdk.GenericDAO[*deploymentClaim])) {
	t.Helper()
	require.NoError(t, withDeploymentClaims(cfg, func(claims qrdbsdk.GenericDAO[*deploymentClaim]) error {
		use(claims)
		return nil
	}))
}

// leaseEnds deletes every claim of cfg, as another process does once the lease
// of a claim has passed.
func leaseEnds(t *testing.T, cfg *Config) {
	t.Helper()
	claimsOf(t, cfg, func(claims qrdbsdk.GenericDAO[*deploymentClaim]) {
		all, err := allClaims(context.Background(), claims)
		assert.NoError(t, err)
		for _, claim := range all {
			assert.NoError(t, claims.Delete(context.Background(), claim))
		}
	})
}

// managerOf returns the manager of a process of its own: it shares nothing with
// others but the store's location.
func managerOf(t *testing.T, cfg *Config) *certificateManager {
	t.Helper()
	cm, ok := newCommand(t, cfg).Certificates().(*certificateManager)
	require.True(t, ok)
	return cm
}

// otherKeyPEM is a new private key as the client holds it.
func otherKeyPEM(t *testing.T) []byte {
	t.Helper()
	keyPEM, err := encodeKeyPEM(otherKey(t))
	require.NoError(t, err)
	return keyPEM
}

// TestCertificateManager_EveryChangeTakesTheClaim: while one process holds the
// claim of a spec, another neither orders nor revokes, also for a spec without a
// deploy section.
func TestCertificateManager_EveryChangeTakesTheClaim(t *testing.T) {
	ctx := context.Background()
	a := newTestAuthority(t, 24*time.Hour)
	dir := t.TempDir()
	revocations := 0
	a.onRevocation(func() { revocations++ })
	first, second := managerOf(t, commandConfig(a, dir)), managerOf(t, commandConfig(a, dir))
	issued, err := first.Request(ctx, "web")
	require.NoError(t, err)

	_, release, err := first.claimDeployment(ctx, "web")
	require.NoError(t, err)
	var busy deploymentClaimedError
	_, err = second.Request(ctx, "web")
	require.ErrorAs(t, err, &busy)
	require.ErrorAs(t, second.Revoke(ctx, "web", 0), &busy)
	assert.Equal(t, int64(1), a.issued.Load())
	assert.Zero(t, revocations)
	info, err := second.Show(ctx, "web")
	require.NoError(t, err)
	assert.Equal(t, issued.Certificate.Raw, info.Certificate.Raw)

	release()
	require.NoError(t, second.Revoke(ctx, "web", 0))
	assert.Equal(t, 1, revocations)
}

// TestCertificateManager_NoDeploymentDuringARevocation: while the server answers
// a revocation, the process that holds the key does not deploy.
func TestCertificateManager_NoDeploymentDuringARevocation(t *testing.T) {
	ctx := context.Background()
	a := newTestAuthority(t, 24*time.Hour)
	dir, out := t.TempDir(), t.TempDir()
	cfg := commandConfig(a, dir)
	holder := managerOf(t, cfg)
	_, err := holder.Request(ctx, "web")
	require.NoError(t, err)
	deployedInto(cfg, out, "")

	var during error
	a.onRevocation(func() { during = holder.Deploy(ctx, "web") })
	require.NoError(t, managerOf(t, commandConfig(a, dir)).Revoke(ctx, "web", 0))
	var busy deploymentClaimedError
	require.ErrorAs(t, during, &busy)
	entries, err := os.ReadDir(out)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestCertificateManager_PendingRevocationSurvivesARestart: when both cleanup
// writes fail, a later process knows of the revocation. It does not deploy the
// certificate, and asks the server nothing for that. It asks again before it
// replaces the record.
func TestCertificateManager_PendingRevocationSurvivesARestart(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name     string
		use      func(*testing.T, *certificateManager)
		asked    int
		deployed bool
	}{
		{"deploy", func(t *testing.T, cm *certificateManager) {
			err := cm.Deploy(ctx, "web")
			var failed ErrDeployFailed
			require.ErrorAs(t, err, &failed)
			var pending pendingRevocationError
			require.ErrorAs(t, err, &pending)
		}, 1, false},
		{"request", func(t *testing.T, cm *certificateManager) {
			_, err := cm.Request(ctx, "web")
			require.NoError(t, err)
		}, 2, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			state := watchState(t)
			a := newTestAuthority(t, 60*24*time.Hour)
			dir, out := t.TempDir(), t.TempDir()
			result, err := managerOf(t, commandConfig(a, dir)).Request(ctx, "web")
			require.NoError(t, err)
			revocations := 0
			a.onRevocation(func() {
				revocations++
				state.noDelete.Store(revocations == 1)
				state.noSwap.Store(revocations == 1)
			})
			require.ErrorIs(t, managerOf(t, commandConfig(a, dir)).Revoke(ctx, "web", 1), errRefusedWrite)
			state.noDelete.Store(false)
			state.noSwap.Store(false)

			// Files that are right do not finish the deployment either.
			later := managerOf(t, deployedInto(commandConfig(a, dir), out, ""))
			deploy := later.config.Certificates["web"].Deploy
			require.NoError(t, os.WriteFile(deploy.CertPath, result.CertPEM, 0o600))
			require.NoError(t, os.WriteFile(deploy.KeyPath, result.KeyPEM, 0o600))
			deployed, err := later.deployFromDisk(ctx, "web")
			require.NoError(t, err)
			require.False(t, deployed)
			require.NoError(t, os.Remove(deploy.CertPath))
			require.NoError(t, os.Remove(deploy.KeyPath))
			info, err := later.Show(ctx, "web")
			require.NoError(t, err)
			require.True(t, info.revoked)

			tt.use(t, later)
			assert.Equal(t, tt.asked, revocations, "requests to revoke")
			assert.Equal(t, tt.deployed, exists(filepath.Join(out, "cert.pem")))
			info, err = later.Show(ctx, "web")
			require.NoError(t, err)
			assert.Equal(t, !tt.deployed, info.revoked, "only an order replaces the record of the revoked certificate")
		})
	}
}

// TestCertificateManager_AnswerOfARevocation: a refusal leaves the certificate
// as it was. After any other failure the revocation is pending: nothing is
// ordered in its place until the server answers.
func TestCertificateManager_AnswerOfARevocation(t *testing.T) {
	ctx := context.Background()
	const problem = "application/problem+json"
	for _, tt := range []struct {
		name              string
		status            int
		contentType, body string
		refused           bool
	}{
		{"unauthorized", http.StatusForbidden, problem, `{"type":"urn:ietf:params:acme:error:unauthorized","detail":"refused"}`, true},
		{"bad reason", http.StatusBadRequest, problem, `{"type":"urn:ietf:params:acme:error:badRevocationReason","detail":"refused"}`, true},
		{"malformed", http.StatusBadRequest, problem, `{"type":"urn:ietf:params:acme:error:malformed","detail":"refused"}`, false},
		{"proxy", http.StatusForbidden, "text/html", "<h1>Forbidden</h1>", false},
		// Without a status the connection ends before the answer.
		{"no answer", 0, "", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := newTestAuthority(t, 24*time.Hour)
			serve := a.Config.Handler
			a.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/revoke-cert" {
					serve.ServeHTTP(w, r)
					return
				}
				if tt.status == 0 {
					panic(http.ErrAbortHandler)
				}
				w.Header().Set("Content-Type", tt.contentType)
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})
			cm := managerOf(t, commandConfig(a, t.TempDir()))
			_, err := cm.Request(ctx, "web")
			require.NoError(t, err)
			require.Error(t, cm.Revoke(ctx, "web", 0))

			info, err := cm.Show(ctx, "web")
			require.NoError(t, err)
			assert.Equal(t, !tt.refused, info.revoked)
			_, err = cm.Request(ctx, "web")
			if tt.refused {
				require.NoError(t, err)
				return
			}
			var pending pendingRevocationError
			require.ErrorAs(t, err, &pending)
			assert.Equal(t, int64(1), a.issued.Load())
		})
	}
}

// TestIsRefusal checks which failures say that the certificate is still good.
func TestIsRefusal(t *testing.T) {
	assert.True(t, isRefusal(fmt.Errorf("revoke: %w", &acme.Error{StatusCode: http.StatusForbidden, ProblemType: client.ErrTypeUnauthorized})))
	assert.True(t, isRefusal(&acme.Error{StatusCode: http.StatusBadRequest, ProblemType: client.ErrTypeBadRevocationReason}))
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusRequestTimeout} {
		assert.False(t, isRefusal(&acme.Error{StatusCode: status}), "%d without a problem document", status)
	}
	for _, problem := range []string{"badNonce", "malformed", "accountDoesNotExist", "userActionRequired"} {
		assert.False(t, isRefusal(&acme.Error{StatusCode: http.StatusBadRequest, ProblemType: "urn:ietf:params:acme:error:" + problem}), problem)
	}
	assert.False(t, isRefusal(&acme.Error{StatusCode: http.StatusInternalServerError, ProblemType: client.ErrTypeUnauthorized}))
	assert.False(t, isRefusal(&acme.Error{StatusCode: http.StatusTooManyRequests}))
	assert.False(t, isRefusal(&acme.Error{StatusCode: http.StatusInternalServerError}))
	assert.False(t, isRefusal(context.DeadlineExceeded))
}

// revocationPending makes the revocation of the certificate of web pending.
func revocationPending(t *testing.T, cm *certificateManager, reason int) {
	t.Helper()
	ctx := context.Background()
	records, err := openIssuedCertificates(cm.config)
	require.NoError(t, err)
	stored, err := records.load(ctx, "web")
	require.NoError(t, err)
	require.NotNil(t, stored)
	require.NoError(t, records.setPending(ctx, stored, &pendingRevocation{Reason: reason, RequestedAt: time.Now().UTC()}))
	require.NoError(t, records.close())
}

// pausingAccounts is an AccountManager that runs before each time it is asked for
// a client.
type pausingAccounts struct {
	AccountManager
	before func()
}

func (m *pausingAccounts) Client(ctx context.Context, name string) (*client.Client, error) {
	m.before()
	return m.AccountManager.Client(ctx, name)
}

// TestCertificateManager_LostClaimIsNotARevocation: a process whose claim went
// to another while the server answered its revocation, or before its order, says
// so. It orders nothing and leaves the record to the other.
func TestCertificateManager_LostClaimIsNotARevocation(t *testing.T) {
	ctx := context.Background()
	request := func(cm *certificateManager) error {
		_, err := cm.Request(ctx, "web")
		return err
	}
	for _, tt := range []struct {
		name    string
		pending bool
		use     func(*certificateManager) error
	}{
		{"revoke", true, func(cm *certificateManager) error { return cm.Revoke(ctx, "web", 1) }},
		{"request after a revocation", true, request},
		{"request", false, request},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := newTestAuthority(t, 24*time.Hour)
			dir := t.TempDir()
			late, other := managerOf(t, commandConfig(a, dir)), managerOf(t, commandConfig(a, dir))
			_, err := late.Request(ctx, "web")
			require.NoError(t, err)
			takeOver := func() {
				leaseEnds(t, other.config)
				_, release, err := other.claimDeployment(ctx, "web")
				if assert.NoError(t, err) {
					t.Cleanup(release)
				}
			}
			if tt.pending {
				revocationPending(t, late, 1)
				a.onRevocation(takeOver)
			} else {
				late.accounts = &pausingAccounts{AccountManager: late.accounts, before: takeOver}
			}

			err = tt.use(late)
			var lost deploymentClaimLostError
			require.ErrorAs(t, err, &lost)
			var kept revokedCertificateRecordError
			assert.NotErrorAs(t, err, &kept)
			var pending pendingRevocationError
			assert.NotErrorAs(t, err, &pending)
			assert.Equal(t, int64(1), a.issued.Load(), "nothing is ordered")
			info, err := other.Show(ctx, "web")
			require.NoError(t, err)
			assert.Equal(t, tt.pending, info.revoked)
		})
	}
}

// TestCertificateManager_DeployReportsTheRevocationFirst: a certificate that is
// revoked or may be is reported as that, also when its specification has no
// deploy section or is gone.
func TestCertificateManager_DeployReportsTheRevocationFirst(t *testing.T) {
	ctx := context.Background()
	for _, removed := range []bool{false, true} {
		t.Run("specification removed "+strconv.FormatBool(removed), func(t *testing.T) {
			a := newTestAuthority(t, 24*time.Hour)
			cm := managerOf(t, commandConfig(a, t.TempDir()))
			_, err := cm.Request(ctx, "web")
			require.NoError(t, err)
			if removed {
				delete(cm.config.Certificates, "web")
			}
			var nothing ErrNothingToDeploy
			require.ErrorAs(t, cm.Deploy(ctx, "web"), &nothing)

			revocationPending(t, cm, 1)
			var pending pendingRevocationError
			require.ErrorAs(t, cm.Deploy(ctx, "web"), &pending)

			records, err := openIssuedCertificates(cm.config)
			require.NoError(t, err)
			stored, err := records.load(ctx, "web")
			require.NoError(t, err)
			require.NoError(t, records.markRevoked(ctx, stored, time.Now()))
			require.NoError(t, records.close())
			var revoked revokedCertificateError
			require.ErrorAs(t, cm.Deploy(ctx, "web"), &revoked)
		})
	}
}

// failRevocations makes a answer each request to revoke with an error of the
// server, after it has run before.
func failRevocations(a *testAuthority, before func()) {
	serve := a.Config.Handler
	a.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/revoke-cert" {
			serve.ServeHTTP(w, r)
			return
		}
		before()
		http.Error(w, "refused", http.StatusForbidden)
	})
}

// TestCertificateManager_LostClaimIsSeenWhenARevocationFails: another process
// takes over while the server fails the revocation. The error says that the claim
// is lost, and the pending revocation is left to the other process.
func TestCertificateManager_LostClaimIsSeenWhenARevocationFails(t *testing.T) {
	ctx := context.Background()
	for name, use := range map[string]func(*certificateManager) error{
		"revoke": func(cm *certificateManager) error { return cm.Revoke(ctx, "web", 1) },
		"request": func(cm *certificateManager) error {
			revocationPending(t, cm, 1)
			_, err := cm.Request(ctx, "web")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := newTestAuthority(t, 24*time.Hour)
			dir := t.TempDir()
			late, other := managerOf(t, commandConfig(a, dir)), managerOf(t, commandConfig(a, dir))
			_, err := late.Request(ctx, "web")
			require.NoError(t, err)
			failRevocations(a, func() {
				leaseEnds(t, other.config)
				_, release, err := other.claimDeployment(ctx, "web")
				if assert.NoError(t, err) {
					t.Cleanup(release)
				}
			})

			err = use(late)
			var lost deploymentClaimLostError
			require.ErrorAs(t, err, &lost)
			var pending pendingRevocationError
			assert.NotErrorAs(t, err, &pending)
			assert.Equal(t, int64(1), a.issued.Load(), "nothing is ordered")
			info, err := other.Show(ctx, "web")
			require.NoError(t, err)
			assert.True(t, info.revoked)
		})
	}
}

// TestCertificateManager_RetriesWithTheRecordedReason: the request that finishes
// a pending revocation gives the server the reason of the first one.
// TestCertificateManager_FailedDiscoveryIsNoRefusal: the server refuses to give a
// new client its directory. That says nothing about the certificate, so the
// revocation stays pending and nothing is ordered.
func TestCertificateManager_FailedDiscoveryIsNoRefusal(t *testing.T) {
	ctx := context.Background()
	a := newTestAuthority(t, 24*time.Hour)
	dir := t.TempDir()
	_, err := managerOf(t, commandConfig(a, dir)).Request(ctx, "web")
	require.NoError(t, err)
	serve := a.Config.Handler
	a.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/directory" {
			serve.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:unauthorized","detail":"refused"}`))
	})

	revoking := managerOf(t, commandConfig(a, dir))
	err = revoking.Revoke(ctx, "web", 1)
	require.Error(t, err)
	assert.True(t, isRefusal(err), "the answer has the problem type of a refusal")
	var refused refusedRevocationError
	require.NotErrorAs(t, err, &refused)
	info, err := revoking.Show(ctx, "web")
	require.NoError(t, err)
	assert.True(t, info.revoked, "the revocation is still pending")

	_, err = managerOf(t, commandConfig(a, dir)).Request(ctx, "web")
	var pending pendingRevocationError
	require.ErrorAs(t, err, &pending)
	assert.Equal(t, int64(1), a.issued.Load(), "nothing is ordered")
}

// TestCertificateManager_LostClaimIsSeenBeforeTheOrder: another process takes over
// while the server registers the account. No order is sent.
func TestCertificateManager_LostClaimIsSeenBeforeTheOrder(t *testing.T) {
	ctx := context.Background()
	for name, status := range map[string]int{"registered": 0, "refused": http.StatusForbidden} {
		t.Run(name, func(t *testing.T) {
			a := newTestAuthority(t, 24*time.Hour)
			dir := t.TempDir()
			late, other := managerOf(t, commandConfig(a, dir)), managerOf(t, commandConfig(a, dir))
			var orders atomic.Int64
			var takeOver sync.Once
			serve := a.Config.Handler
			a.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/new-order":
					orders.Add(1)
				case "/new-account":
					takeOver.Do(func() {
						leaseEnds(t, other.config)
						_, release, err := other.claimDeployment(ctx, "web")
						if assert.NoError(t, err) {
							t.Cleanup(release)
						}
					})
					if status != 0 {
						http.Error(w, "refused", status)
						return
					}
				}
				serve.ServeHTTP(w, r)
			})

			_, err := late.Request(ctx, "web")
			var lost deploymentClaimLostError
			require.ErrorAs(t, err, &lost)
			assert.Zero(t, orders.Load(), "no order is sent")
		})
	}
}

// TestCertificateManager_RegistrationOutlivesItsCaller: a request that is given up
// while the server registers the account returns at once, and the next one uses
// the same registration. One that failed is tried again.
func TestCertificateManager_RegistrationOutlivesItsCaller(t *testing.T) {
	a := newTestAuthority(t, 24*time.Hour)
	entered, answer := make(chan struct{}), make(chan struct{})
	var registrations atomic.Int64
	serve := a.Config.Handler
	a.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/new-account" {
			switch registrations.Add(1) {
			case 1:
				http.Error(w, "refused", http.StatusForbidden)
				return
			case 2:
				close(entered)
				<-answer
			}
		}
		serve.ServeHTTP(w, r)
	})
	cm := managerOf(t, commandConfig(a, t.TempDir()))
	_, err := cm.Request(context.Background(), "web")
	require.Error(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-entered
		cancel()
	}()
	_, err = cm.Request(ctx, "web")
	require.ErrorIs(t, err, context.Canceled)

	close(answer)
	_, err = cm.Request(context.Background(), "web")
	require.NoError(t, err)
	assert.Equal(t, int64(2), registrations.Load())
}

// TestCertificateManager_UnfinishedDeploymentChecksItsPaths: the certificate of a
// deployment that did not finish is due for renewal, and one of its paths is not
// safe to deploy to. Nothing is ordered.
func TestCertificateManager_UnfinishedDeploymentChecksItsPaths(t *testing.T) {
	for name, target := range map[string]func(*DeployConfig) string{
		"certificate": func(d *DeployConfig) string { return d.CertPath },
		"key":         func(d *DeployConfig) string { return d.KeyPath },
	} {
		t.Run(name, func(t *testing.T) {
			// The certificate is valid for less than the 30 days before its end
			// from which on it is renewed.
			a := newTestAuthority(t, 24*time.Hour)
			next, _, repaired := failedHook(t, a)
			require.NoError(t, os.WriteFile(repaired, nil, 0o600))
			ro := orchestratorOf(t, next())
			path := target(ro.config.Certificates["web"].Deploy)
			require.NoError(t, os.Rename(path, path+".kept"))
			require.NoError(t, os.Symlink(path+".kept", path))

			results := ro.CheckAndRenew(context.Background())
			require.Len(t, results, 1)
			var failed ErrDeployFailed
			require.ErrorAs(t, results[0].Error, &failed)
			var unsafe unsafeDeployedFileError
			require.ErrorAs(t, results[0].Error, &unsafe)
			assert.Equal(t, int64(1), a.issued.Load(), "nothing is ordered")
		})
	}
}

func TestCertificateManager_RetriesWithTheRecordedReason(t *testing.T) {
	ctx := context.Background()
	a := newTestAuthority(t, 24*time.Hour)
	var reasons []int
	serve := a.Config.Handler
	a.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/revoke-cert" {
			var signed struct {
				Payload string `json:"payload"`
			}
			var asked struct {
				Reason int `json:"reason"`
			}
			body, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.NoError(t, json.Unmarshal(body, &signed))
			payload, err := base64.RawURLEncoding.DecodeString(signed.Payload)
			assert.NoError(t, err)
			assert.NoError(t, json.Unmarshal(payload, &asked))
			reasons = append(reasons, asked.Reason)
			if len(reasons) == 1 {
				panic(http.ErrAbortHandler)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		serve.ServeHTTP(w, r)
	})
	cm := managerOf(t, commandConfig(a, t.TempDir()))
	_, err := cm.Request(ctx, "web")
	require.NoError(t, err)
	require.Error(t, cm.Revoke(ctx, "web", 1))
	require.NoError(t, cm.Revoke(ctx, "web", 4))
	assert.Equal(t, []int{1, 1}, reasons)
}

// TestCertificateManager_LateWriteChangesNothing: a process whose claim went to
// another while it was held up writes neither the record nor a file.
func TestCertificateManager_LateWriteChangesNothing(t *testing.T) {
	ctx := context.Background()

	t.Run("record of an order", func(t *testing.T) {
		a := newTestAuthority(t, 24*time.Hour)
		dir := t.TempDir()
		late, other := managerOf(t, commandConfig(a, dir)), managerOf(t, commandConfig(a, dir))
		replacement := certWithSerial(t, "web.example", 0xb1)
		a.SetCertsFromCSR(func(csr []byte) ([][]byte, error) {
			leaseEnds(t, other.config)
			_, release, err := other.claimDeployment(ctx, "web")
			if assert.NoError(t, err) {
				t.Cleanup(release)
			}
			seedIssued(t, other, "web", nil, replacement)
			return a.certs(csr)
		})

		_, err := late.Request(ctx, "web")
		var lost deploymentClaimLostError
		require.ErrorAs(t, err, &lost)
		var unrecorded unrecordedCertificateError
		require.ErrorAs(t, err, &unrecorded, "the operator learns the serial number")
		info, err := other.Show(ctx, "web")
		require.NoError(t, err)
		assert.Equal(t, replacement.Raw, info.Certificate.Raw)
	})

	t.Run("files and deploy time", func(t *testing.T) {
		dir := t.TempDir()
		late, other := claimingManager(t, dir, time.Minute), claimingManager(t, dir, time.Minute)
		seedIssued(t, late, "web", otherKeyPEM(t), certWithSerial(t, "web.example", 1))
		work, release, err := late.claimDeployment(ctx, "web")
		require.NoError(t, err)
		defer release()
		current, err := late.readIssued(work, "web")
		require.NoError(t, err)

		leaseEnds(t, other.config)
		_, releaseOther, err := other.claimDeployment(ctx, "web")
		require.NoError(t, err)
		defer releaseOther()

		deploy := late.config.Certificates["web"].Deploy
		var lost deploymentClaimLostError
		require.ErrorAs(t, late.deployIssued(work, current, otherKeyPEM(t), deploy), &lost)
		assert.False(t, exists(deploy.CertPath))
		assert.False(t, exists(deploy.KeyPath))
		require.ErrorAs(t, late.updateIssued(work, "write", "web", func(records *issuedCertificateStore) error {
			_, err := records.markDeployed(ctx, current.record, time.Now())
			return err
		}), &lost)
		info, err := other.Show(ctx, "web")
		require.NoError(t, err)
		assert.Nil(t, info.DeployedAt)
	})
}

// TestCertificateManager_NoTakeoverBetweenCheckAndWrite: the holder is held up
// after it found its claim in the store and before it writes. A successor with a
// store handle of its own gets the claim only after that write, so what the
// successor writes stays.
func TestCertificateManager_NoTakeoverBetweenCheckAndWrite(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name  string
		write func(late *certificateManager, work context.Context, current *issued, keyPEM []byte) error
		lost  bool
	}{
		{"record", func(late *certificateManager, work context.Context, current *issued, _ []byte) error {
			return late.updateIssued(work, "write", "web", func(records *issuedCertificateStore) error {
				return records.save(ctx, current.record)
			})
		}, false},
		// The claim is gone when the second file is due.
		{"file", func(late *certificateManager, work context.Context, current *issued, keyPEM []byte) error {
			return late.deployIssued(work, current, keyPEM, late.config.Certificates["web"].Deploy)
		}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			state := watchState(t)
			dir := t.TempDir()
			late, other := claimingManager(t, dir, time.Minute), claimingManager(t, dir, time.Minute)
			deploy := late.config.Certificates["web"].Deploy
			other.config.Certificates["web"].Deploy = deploy
			seedIssued(t, late, "web", nil, certWithSerial(t, "web.example", 1))
			work, release, err := late.claimDeployment(ctx, "web")
			require.NoError(t, err)
			defer release()
			current, err := late.readIssued(work, "web")
			require.NoError(t, err)

			replacement, replacementKey := certWithSerial(t, "web.example", 2), otherKeyPEM(t)
			succeeded := make(chan struct{})
			pause := func() {
				go func() {
					defer close(succeeded)
					leaseEnds(t, other.config)
					work, release, err := other.claimDeployment(ctx, "web")
					if !assert.NoError(t, err) {
						return
					}
					defer release()
					assert.NoError(t, other.updateIssued(work, "write", "web", func(records *issuedCertificateStore) error {
						return records.save(ctx, newIssuedCertificateRecord("web", "acct", []*x509.Certificate{replacement}))
					}))
					current, err := other.readIssued(work, "web")
					if assert.NoError(t, err) {
						assert.NoError(t, other.deployIssued(work, current, replacementKey, deploy))
					}
				}()
				select {
				case <-succeeded:
				case <-time.After(2 * time.Second):
				}
			}
			state.afterClaim.Store(&pause)

			err = tt.write(late, work, current, otherKeyPEM(t))
			if tt.lost {
				var lost deploymentClaimLostError
				require.ErrorAs(t, err, &lost)
			} else {
				require.NoError(t, err)
			}
			<-succeeded
			info, err := other.Show(ctx, "web")
			require.NoError(t, err)
			assert.Equal(t, replacement.Raw, info.Certificate.Raw)
			certPEM, err := os.ReadFile(deploy.CertPath)
			require.NoError(t, err)
			assert.Equal(t, encodeCertPEM(replacement), certPEM)
			keyPEM, err := os.ReadFile(deploy.KeyPath)
			require.NoError(t, err)
			assert.Equal(t, replacementKey, keyPEM)
		})
	}
}

// TestCertificateManager_StoppedHolderDoesNotBlockOthers: a process that was
// stopped while it held the lock on the state costs another one a bounded wait.
func TestCertificateManager_StoppedHolderDoesNotBlockOthers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stopped, other := claimingManager(t, dir, time.Minute), claimingManager(t, dir, 300*time.Millisecond)
	require.NoError(t, stopped.exclusively(ctx, func() error {
		_, _, err := other.claimDeployment(ctx, "web")
		var busy deploymentClaimedError
		require.ErrorAs(t, err, &busy)
		return nil
	}))
	_, release, err := other.claimDeployment(ctx, "web")
	require.NoError(t, err)
	release()
}

// TestCertificateManager_HookRunsWithoutTheLock: while the post hook runs,
// another process can work on the same state.
func TestCertificateManager_HookRunsWithoutTheLock(t *testing.T) {
	ctx := context.Background()
	dir, out := t.TempDir(), t.TempDir()
	cm, other := claimingManager(t, dir, time.Minute), claimingManager(t, dir, time.Minute)
	started, finish := filepath.Join(out, "started"), filepath.Join(out, "finish")
	deploy := cm.config.Certificates["web"].Deploy
	deploy.PostHook = "touch '" + started + "'; while ! test -e '" + finish + "'; do sleep 0.01; done"
	seedIssued(t, cm, "web", otherKeyPEM(t), certWithSerial(t, "web.example", 1))

	deployed := make(chan error, 1)
	go func() { deployed <- cm.Deploy(ctx, "web") }()
	t.Cleanup(func() { _ = os.WriteFile(finish, nil, 0o600) })
	require.Eventually(t, func() bool { return exists(started) }, 20*time.Second, 5*time.Millisecond)
	require.NoError(t, other.exclusively(ctx, func() error { return nil }))
	require.NoError(t, os.WriteFile(finish, nil, 0o600))
	require.NoError(t, <-deployed)
}

// TestDeployer_ChecksBeforeEachStep: the check that fails keeps its own step,
// and every later one, from being taken.
func TestDeployer_ChecksBeforeEachStep(t *testing.T) {
	for steps, want := range [][3]bool{{}, {true}, {true, true}, {true, true, true}} {
		t.Run(strconv.Itoa(steps), func(t *testing.T) {
			dir := t.TempDir()
			hooked := filepath.Join(dir, "hooked")
			cfg := &DeployConfig{
				CertPath: filepath.Join(dir, "cert.pem"),
				KeyPath:  filepath.Join(dir, "key.pem"),
				PostHook: "touch '" + hooked + "'",
			}
			left := steps
			err := NewDeployer(testLogger()).deploy(context.Background(), []byte("cert"), []byte("key"), cfg, func(write func() error) error {
				if left == 0 {
					return deploymentClaimLostError{Name: "web"}
				}
				left--
				return write()
			})
			if steps < 3 {
				var lost deploymentClaimLostError
				require.ErrorAs(t, err, &lost)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, want, [3]bool{exists(cfg.CertPath), exists(cfg.KeyPath), exists(hooked)})
		})
	}
}

// changingClaims is the DAO of the claims with another process that acts right
// after a page or a claim was read or right before a claim is deleted.
type changingClaims struct {
	qrdbsdk.GenericDAO[*deploymentClaim]
	afterPage    func([]*deploymentClaim)
	afterGet     func()
	beforeDelete func(*deploymentClaim)
}

func (c *changingClaims) GetByNaturalKey(ctx context.Context, holder string) (*deploymentClaim, error) {
	found, err := c.GenericDAO.GetByNaturalKey(ctx, holder)
	if err == nil && c.afterGet != nil {
		c.afterGet()
	}
	return found, err
}

func (c *changingClaims) Page(ctx context.Context, query qrdbsdk.PageQuery) (qrdbsdk.PageResult[*deploymentClaim], error) {
	found, err := c.GenericDAO.Page(ctx, query)
	if err == nil && c.afterPage != nil {
		c.afterPage(found.Entities)
	}
	return found, err
}

func (c *changingClaims) DeleteIfMatch(ctx context.Context, claim *deploymentClaim) (bool, error) {
	if c.beforeDelete != nil {
		c.beforeDelete(claim)
	}
	return c.GenericDAO.DeleteIfMatch(ctx, claim)
}

// TestNoOtherClaim_SeesALiveHolder: neither a claim that is deleted during the
// scan nor one that is renewed during it hides a live holder.
func TestNoOtherClaim_SeesALiveHolder(t *testing.T) {
	ctx := context.Background()
	own := &deploymentClaim{Holder: "own", Name: "web"}

	t.Run("a claim before it is deleted", func(t *testing.T) {
		claimsOf(t, stateConfig(t), func(claims qrdbsdk.GenericDAO[*deploymentClaim]) {
			for i := range deploymentClaimPage + 1 {
				require.NoError(t, claims.Save(ctx, &deploymentClaim{
					Holder: strconv.Itoa(i), Name: "other", Expires: time.Now().Add(time.Hour).UTC(),
				}))
			}
			all, err := allClaims(ctx, claims)
			require.NoError(t, err)
			require.Len(t, all, deploymentClaimPage+1)
			// The first claim after the first page.
			live := all[deploymentClaimPage]
			live.Name = "web"
			require.NoError(t, claims.Save(ctx, live))

			deleted := false
			free, err := noOtherClaim(ctx, &changingClaims{GenericDAO: claims, afterPage: func(page []*deploymentClaim) {
				if !deleted {
					deleted = true
					assert.NoError(t, claims.Delete(ctx, page[0]))
				}
			}}, own)
			require.NoError(t, err)
			assert.False(t, free)
		})
	})

	for _, renewed := range []bool{true, false} {
		t.Run("an expired claim, renewed "+strconv.FormatBool(renewed), func(t *testing.T) {
			claimsOf(t, stateConfig(t), func(claims qrdbsdk.GenericDAO[*deploymentClaim]) {
				require.NoError(t, claims.Save(ctx, &deploymentClaim{
					Holder: "slow", Name: "web", Expires: time.Now().Add(-time.Second).UTC(),
				}))
				free, err := noOtherClaim(ctx, &changingClaims{GenericDAO: claims, beforeDelete: func(claim *deploymentClaim) {
					if !renewed {
						assert.NoError(t, claims.Delete(ctx, claim))
						return
					}
					next := *claim
					next.Expires = time.Now().Add(time.Hour).UTC()
					assert.NoError(t, claims.Save(ctx, &next))
				}}, own)
				require.NoError(t, err)
				assert.Equal(t, !renewed, free)
			})
		})
	}
}

// TestRenewClaim_DoesNotTakeALostClaimBack: a holder that was held up past its
// lease does not write its claim again.
func TestRenewClaim_DoesNotTakeALostClaimBack(t *testing.T) {
	ctx := context.Background()
	claimsOf(t, stateConfig(t), func(claims qrdbsdk.GenericDAO[*deploymentClaim]) {
		claim := &deploymentClaim{Holder: "late", Name: "web"}
		held, err := takeClaim(ctx, claims, claim, time.Hour)
		require.NoError(t, err)
		require.True(t, held)
		require.NoError(t, renewClaim(ctx, claims, claim, time.Hour))

		require.NoError(t, claims.Delete(ctx, claim))
		var lost deploymentClaimLostError
		require.ErrorAs(t, renewClaim(ctx, claims, claim, time.Hour), &lost)
		stored, err := loadClaim(ctx, claims, "late")
		require.NoError(t, err)
		assert.Nil(t, stored)
	})
}

// TestRenewClaim_WritesOnlyOverWhatItRead: a claim that another process deleted
// or changed after its holder read it is lost, and the renewal leaves the store
// as it is.
func TestRenewClaim_WritesOnlyOverWhatItRead(t *testing.T) {
	ctx := context.Background()
	for _, deleted := range []bool{true, false} {
		t.Run("deleted "+strconv.FormatBool(deleted), func(t *testing.T) {
			claimsOf(t, stateConfig(t), func(claims qrdbsdk.GenericDAO[*deploymentClaim]) {
				claim := &deploymentClaim{Holder: "late", Name: "web"}
				held, err := takeClaim(ctx, claims, claim, time.Hour)
				require.NoError(t, err)
				require.True(t, held)

				changed := *claim
				changed.Expires = time.Now().Add(time.Minute).UTC()
				var lost deploymentClaimLostError
				require.ErrorAs(t, renewClaim(ctx, &changingClaims{GenericDAO: claims, afterGet: func() {
					if deleted {
						assert.NoError(t, claims.Delete(ctx, claim))
						return
					}
					assert.NoError(t, claims.Save(ctx, &changed))
				}}, claim, time.Hour), &lost)

				stored, err := loadClaim(ctx, claims, "late")
				require.NoError(t, err)
				if deleted {
					assert.Nil(t, stored)
					return
				}
				require.NotNil(t, stored)
				assert.True(t, changed.Expires.Equal(stored.Expires))
			})
		})
	}
}

// cloudBackend is a handle on a store in a cloud. Its CompareAndSwap reads and
// then writes, and only the callers of the same handle wait for each other.
// beforeWrite runs between the two.
type cloudBackend struct {
	xkmsstorage.Backend
	xkmsstorage.CompareAndDeleter
	beforeWrite func()
}

func (b *cloudBackend) CompareAndSwap(ctx context.Context, key string, expected, value []byte) (bool, []byte, error) {
	current, err := b.Get(ctx, key)
	if err != nil || !bytes.Equal(current, expected) {
		return false, current, err
	}
	b.beforeWrite()
	return true, nil, b.Put(ctx, key, value)
}

// inCloud moves the records and the claims of cm to a store in a cloud that dir
// stands for. beforeWrite runs in each guarded write, between its read and its
// write.
func inCloud(t *testing.T, cm *certificateManager, dir string, beforeWrite func()) {
	t.Helper()
	open := openStateBackend
	openStateBackend = func(cfg StorageConfig) (xkmsstorage.Backend, error) {
		if cfg.Backend != "s3" {
			return open(cfg)
		}
		backend, err := open(localState(dir))
		if err != nil {
			return nil, err
		}
		deleter, ok := backend.(xkmsstorage.CompareAndDeleter)
		if !assert.True(t, ok) {
			return nil, errors.Join(errRefusedWrite, backend.Close())
		}
		return &cloudBackend{Backend: backend, CompareAndDeleter: deleter, beforeWrite: beforeWrite}, nil
	}
	t.Cleanup(func() { openStateBackend = open })
	cfg := *cm.config
	cfg.Storage = StorageConfig{Backend: "s3"}
	cm.config = &cfg
}

// TestCertificateManager_CloudClaimIsNotRenewed: a claim in a cloud that another
// process deletes, through a handle of its own, while its holder would renew it
// stays deleted. The holder's work ends within the first lease and says why.
func TestCertificateManager_CloudClaimIsNotRenewed(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cm := claimingManager(t, dir, 3*time.Second)
	var once sync.Once
	var writes atomic.Int64
	other := claimingManager(t, dir, time.Second).config
	deleteClaim := func() { once.Do(func() { leaseEnds(t, other) }) }
	inCloud(t, cm, dir, func() {
		writes.Add(1)
		deleteClaim()
	})

	work, release, err := cm.claimDeployment(ctx, "web")
	require.NoError(t, err)
	t.Cleanup(release)
	require.NoError(t, cm.checkClaim(work, "web"))
	select {
	case <-work.Done():
	case <-time.After(20 * time.Second):
		t.Fatal("the work goes on without a claim")
	}
	assert.Zero(t, writes.Load(), "renewals written")
	deleteClaim()
	claimsOf(t, cm.config, func(claims qrdbsdk.GenericDAO[*deploymentClaim]) {
		all, err := allClaims(ctx, claims)
		require.NoError(t, err)
		assert.Empty(t, all, "the deleted claim is back")
	})
	require.ErrorIs(t, context.Cause(work), errClaimNotRenewable)
	var lost deploymentClaimLostError
	require.ErrorAs(t, cm.checkClaim(work, "web"), &lost)
}

// TestCertificateManager_OrderOutlastsItsCloudClaim: an order that takes longer
// than its claim lasts fails with the reason and records nothing.
func TestCertificateManager_OrderOutlastsItsCloudClaim(t *testing.T) {
	ctx := context.Background()
	a := newTestAuthority(t, 24*time.Hour)
	serve := a.Config.Handler
	a.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/new-order" {
			// The server sees that the client is gone only once it read the body.
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
			return
		}
		serve.ServeHTTP(w, r)
	})
	cm := managerOf(t, commandConfig(a, t.TempDir()))
	cm.lease = 6 * time.Second
	inCloud(t, cm, t.TempDir(), func() {})

	_, err := cm.Request(ctx, "web")
	require.ErrorIs(t, err, errClaimNotRenewable)
	var lost deploymentClaimLostError
	require.ErrorAs(t, err, &lost)
	assert.Zero(t, a.issued.Load())
	record, err := cm.readRecord(ctx, "web")
	require.NoError(t, err)
	assert.Nil(t, record)
}

// pausingManager runs afterShow once, after the first read of a record.
type pausingManager struct {
	*certificateManager
	afterShow func()
}

func (m *pausingManager) Show(ctx context.Context, name string) (*ManagedCertInfo, error) {
	info, err := m.certificateManager.Show(ctx, name)
	if do := m.afterShow; do != nil {
		m.afterShow = nil
		do()
	}
	return info, err
}

// TestRenewalOrchestrator_ReadsAgainUnderTheClaim: a worker that read the state
// before another one finished places no order and runs no hook once it holds the
// claim.
func TestRenewalOrchestrator_ReadsAgainUnderTheClaim(t *testing.T) {
	ctx := context.Background()
	a := newTestAuthority(t, 60*24*time.Hour)
	dir, out := t.TempDir(), t.TempDir()
	hooked := filepath.Join(t.TempDir(), "hooked")
	first := orchestratorOf(t, renewed(deployedInto(commandConfig(a, dir), out, ""), 30))
	cfg := renewed(deployedInto(commandConfig(a, dir), out, "touch '"+hooked+"'"), 30)
	paused := &pausingManager{certificateManager: managerOf(t, cfg), afterShow: func() {
		results := first.CheckAndRenew(ctx)
		require.Len(t, results, 1)
		require.NoError(t, results[0].Error)
	}}

	assert.Empty(t, NewRenewalOrchestrator(cfg, paused, testLogger()).CheckAndRenew(ctx))
	assert.Nil(t, paused.afterShow, "the first worker ran in between")
	assert.Equal(t, int64(1), a.issued.Load())
	assert.False(t, exists(hooked))
}

// TestRenewalOrchestrator_LeavesVerifiedFilesAlone: files that are the recorded
// certificate and its key are not written again to finish their deployment. Only
// the post hook runs. On Windows, where a key file is never used again, a
// replacement is ordered and deployed instead.
func TestRenewalOrchestrator_LeavesVerifiedFilesAlone(t *testing.T) {
	a := newTestAuthority(t, 60*24*time.Hour)
	next, runs, repaired := failedHook(t, a)
	require.NoError(t, os.WriteFile(repaired, nil, 0o600))
	ro := orchestratorOf(t, next())
	deploy := ro.config.Certificates["web"].Deploy
	before, contents := make(map[string]os.FileInfo), make(map[string][]byte)
	for _, path := range []string{deploy.CertPath, deploy.KeyPath} {
		info, err := os.Stat(path)
		require.NoError(t, err)
		before[path] = info
		contents[path], err = os.ReadFile(path)
		require.NoError(t, err)
	}

	results := ro.CheckAndRenew(context.Background())
	require.Len(t, results, 1)
	require.NoError(t, results[0].Error)
	assert.True(t, exists(runs), "the hook ran")
	if runtime.GOOS == "windows" {
		assert.Equal(t, int64(2), a.issued.Load(), "a replacement is ordered")
	} else {
		assert.Equal(t, int64(1), a.issued.Load(), "nothing is ordered")
	}
	for path, was := range before {
		now, err := os.ReadFile(path)
		require.NoError(t, err)
		if runtime.GOOS == "windows" {
			// The identity of a file is read there only when it is compared, and
			// would be that of the new file on both sides.
			assert.False(t, bytes.Equal(contents[path], now), "%s was not replaced", path)
			continue
		}
		assert.True(t, bytes.Equal(contents[path], now), "%s was replaced", path)
		is, err := os.Stat(path)
		require.NoError(t, err)
		assert.True(t, os.SameFile(was, is), "%s was replaced", path)
		assert.Equal(t, was.ModTime(), is.ModTime())
	}
	info, err := ro.certificates.Show(context.Background(), "web")
	require.NoError(t, err)
	assert.NotNil(t, info.DeployedAt)
}

// TestRenewalOrchestrator_FailedInspectionOrdersNothing: a file that could not
// be inspected may be the right one. The check fails, and the next one finishes
// the deployment without an order.
func TestRenewalOrchestrator_FailedInspectionOrdersNothing(t *testing.T) {
	ctx := context.Background()
	for name, of := range map[string]func(*DeployConfig) string{
		"certificate": func(d *DeployConfig) string { return d.CertPath },
		"key":         func(d *DeployConfig) string { return d.KeyPath },
	} {
		t.Run(name, func(t *testing.T) {
			a := newTestAuthority(t, 60*24*time.Hour)
			next, runs, repaired := failedHook(t, a)
			require.NoError(t, os.WriteFile(repaired, nil, 0o600))
			ro := orchestratorOf(t, next())
			// A link to itself cannot be followed, whoever runs the test.
			path := of(ro.config.Certificates["web"].Deploy)
			require.NoError(t, os.Rename(path, path+".kept"))
			require.NoError(t, os.Symlink(path, path))

			results := ro.CheckAndRenew(ctx)
			require.Len(t, results, 1)
			var failed ErrDeployFailed
			require.ErrorAs(t, results[0].Error, &failed)
			assert.False(t, results[0].Renewed)
			assert.False(t, exists(runs), "the hook did not run")
			assert.Equal(t, int64(1), a.issued.Load(), "nothing is ordered")

			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Rename(path+".kept", path))
			results = ro.CheckAndRenew(ctx)
			require.Len(t, results, 1)
			require.NoError(t, results[0].Error)
			assert.True(t, exists(runs))
			assert.Equal(t, int64(1), a.issued.Load())
		})
	}
}

// TestRenewalOrchestrator_UnsafeTargetOrdersNothing: a link at the final path,
// also one to the right file, and a certificate file that others can write are a
// failed deployment. Neither is followed, used or a reason to order.
func TestRenewalOrchestrator_UnsafeTargetOrdersNothing(t *testing.T) {
	link := func(t *testing.T, path string) {
		require.NoError(t, os.Rename(path, path+".kept"))
		require.NoError(t, os.Symlink(path+".kept", path))
	}
	cases := map[string]func(*testing.T, *DeployConfig){
		"certificate is a link": func(t *testing.T, d *DeployConfig) { link(t, d.CertPath) },
		"key is a link":         func(t *testing.T, d *DeployConfig) { link(t, d.KeyPath) },
		"key is a link beside another certificate": func(t *testing.T, d *DeployConfig) {
			link(t, d.KeyPath)
			require.NoError(t, os.WriteFile(d.CertPath, []byte("other"), 0o600))
		},
		"certificate is a directory": func(t *testing.T, d *DeployConfig) {
			require.NoError(t, os.Remove(d.CertPath))
			require.NoError(t, os.Mkdir(d.CertPath, 0o700))
		},
	}
	// The mode of a file says nothing about others on Windows.
	if runtime.GOOS != "windows" {
		for name, mode := range map[string]os.FileMode{"group": 0o664, "others": 0o646} {
			cases["certificate is open to writes of "+name] = func(t *testing.T, d *DeployConfig) {
				require.NoError(t, os.Chmod(d.CertPath, mode))
			}
		}
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			a := newTestAuthority(t, 60*24*time.Hour)
			next, runs, repaired := failedHook(t, a)
			require.NoError(t, os.WriteFile(repaired, nil, 0o600))
			ro := orchestratorOf(t, next())
			spoil(t, ro.config.Certificates["web"].Deploy)

			results := ro.CheckAndRenew(context.Background())
			require.Len(t, results, 1)
			var failed ErrDeployFailed
			require.ErrorAs(t, results[0].Error, &failed)
			var unsafe unsafeDeployedFileError
			require.ErrorAs(t, results[0].Error, &unsafe)
			assert.False(t, exists(runs), "the hook did not run")
			assert.Equal(t, int64(1), a.issued.Load(), "nothing is ordered")
		})
	}
}
