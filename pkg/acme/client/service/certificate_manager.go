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

package service

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"golang.org/x/crypto/acme"

	"github.com/jeremyhahn/go-xkms/internal/dirlock"
	"github.com/jeremyhahn/go-xkms/pkg/acme/client"
	"github.com/jeremyhahn/go-xkms/pkg/acme/client/internal/chainreq"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// Compile-time interface check.
var _ CertificateManager = (*certificateManager)(nil)

// CertificateManager manages the lifecycle of certificates defined in the configuration.
type CertificateManager interface {
	// Request obtains a new certificate from the ACME server for the named spec.
	Request(ctx context.Context, name string) (*CertResult, error)

	// Renew renews the certificate for the named spec by performing a new request.
	Renew(ctx context.Context, name string) (*CertResult, error)

	// Revoke revokes the managed certificate for the named spec with the given reason code.
	Revoke(ctx context.Context, name string, reason int) error

	// Deploy writes the managed certificate and key to the paths configured in the spec.
	// The key is held only by the manager that requested the certificate: any
	// other fails with ErrDeployFailed and writes nothing.
	Deploy(ctx context.Context, name string) error

	// List returns certificate specs, optionally filtered by account name.
	List(accountFilter string) map[string]*CertificateSpec

	// Show returns metadata about a managed certificate, read from the
	// client's state, also when its spec was removed from the configuration.
	// It returns ErrNoIssuedCertificate for a spec with no issued certificate
	// and ErrCertSpecNotFound for a name with neither. Any other error means
	// that the state could not be read, and says nothing about the certificate.
	Show(ctx context.Context, name string) (*ManagedCertInfo, error)
}

// CertResult holds the outcome of a certificate request or renewal.
type CertResult struct {
	Certificate *x509.Certificate
	CertPEM     []byte
	KeyPEM      []byte
}

// ManagedCertInfo holds metadata about an issued certificate. Spec names the
// account the certificate was issued under. When the spec was removed from the
// configuration, it holds only that account and what the certificate says.
// KeyPEM is set only by the manager that requested the certificate.
type ManagedCertInfo struct {
	Name        string
	Spec        *CertificateSpec
	Certificate *x509.Certificate
	CertPEM     []byte
	KeyPEM      []byte
	IssuedAt    time.Time
	ExpiresAt   time.Time
	DeployedAt  *time.Time

	// revoked says that the server has revoked the certificate, or was asked to,
	// and that its record is still there.
	revoked bool
}

// certificateManager is the concrete implementation of CertificateManager. The
// stored record of a certificate is the truth: the manager reads it at each
// use, since another process may have replaced it, and keeps no copy.
type certificateManager struct {
	config   *Config
	accounts AccountManager
	deployer *Deployer
	logger   *slog.Logger
	keys     sync.Map // map[string]*heldKey, by spec name
	lease    time.Duration

	registrationsMu sync.Mutex
	registrations   map[string]*accountRegistration // by account name
}

// accountRegistration is one registration of an account by client. err is set
// before done is closed.
type accountRegistration struct {
	client *client.Client
	done   chan struct{}
	err    error
}

// heldKey is the private key of a certificate this process requested, with the
// certificate it belongs to. A record that names another certificate, one that
// another process has renewed since, has no key here.
type heldKey struct {
	certificate [sha256.Size]byte
	pem         []byte
}

// NewCertificateManager creates a new CertificateManager backed by the given
// configuration, account manager, deployer, and logger.
func NewCertificateManager(
	config *Config,
	accounts AccountManager,
	deployer *Deployer,
	logger *slog.Logger,
) CertificateManager {

	return &certificateManager{
		config:   config,
		accounts: accounts,
		deployer: deployer,
		logger:   logger,
		lease:    deploymentClaimLease,

		registrations: make(map[string]*accountRegistration),
	}
}

// claimKey is the context key of a deployment claim that is held.
type claimKey struct {
	manager *certificateManager
	name    string
}

// claimDeployment claims every change of the record of the spec name, and the
// deployment of its certificate, across processes. It returns the context the
// claimed work runs under, which ends before the claim could pass to another
// process, and the function that gives the claim up. It returns a deploymentClaimedError while another holder lives.
// Work that runs under the claim already needs no second one.
func (cm *certificateManager) claimDeployment(ctx context.Context, name string) (context.Context, func(), error) {
	key := claimKey{manager: cm, name: name}
	if ctx.Value(key) != nil {
		return ctx, func() {}, nil
	}

	claim := &deploymentClaim{Holder: rand.Text(), Name: name}
	for attempt := range deploymentClaimAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(claimPause(rand.Reader, deploymentClaimPause)):
			}
		}
		var ends time.Time
		held := false
		err := withDeploymentClaims(cm.config, func(claims qrdbsdk.GenericDAO[*deploymentClaim]) error {
			return cm.exclusively(ctx, func() (err error) {
				// The work ends a third of the lease early, which leaves room for
				// a write that is slow and for clocks that differ.
				ends = time.Now().Add(cm.lease - cm.lease/3)
				held, err = takeClaim(ctx, claims, claim, cm.lease)
				return err
			})
		})
		if errors.Is(err, errStateLocked) {
			return nil, nil, deploymentClaimedError{Name: name}
		}
		if err != nil {
			return nil, nil, certificateRecordError{Op: "claim", Name: name, Err: err}
		}
		if held {
			work, release := cm.keepClaim(context.WithValue(ctx, key, claim.Holder), claim, ends)
			return work, release, nil
		}
	}
	return nil, nil, deploymentClaimedError{Name: name}
}

// renewHeldClaim extends claim by a lease and returns when the renewal began. It
// writes nothing and returns errClaimNotRenewable for a store that is in no local
// directory: a claim that another process deletes between the read and the write
// would be there again.
func (cm *certificateManager) renewHeldClaim(ctx context.Context, claim *deploymentClaim) (time.Time, error) {
	if _, ok := localStateDir(cm.config.Storage); !ok {
		return time.Time{}, errClaimNotRenewable
	}
	var began time.Time
	err := withDeploymentClaims(cm.config, func(claims qrdbsdk.GenericDAO[*deploymentClaim]) error {
		return cm.exclusively(ctx, func() error {
			began = time.Now()
			return renewClaim(ctx, claims, claim, cm.lease)
		})
	})
	return began, err
}

// keepClaim renews claim until the returned function gives it up. The returned
// context is canceled at ends, which each renewal moves on. Its cause then says
// why. A claim that cannot be renewed is kept until ends.
func (cm *certificateManager) keepClaim(ctx context.Context, claim *deploymentClaim, ends time.Time) (context.Context, func()) {
	work, cancel := context.WithCancelCause(ctx)
	storeCtx := context.WithoutCancel(ctx)
	expiry := time.AfterFunc(time.Until(ends), func() {
		cm.logger.ErrorContext(storeCtx, "the deployment claim could not be renewed, stopping the deployment",
			slog.String("name", claim.Name),
		)
		var cause error = deploymentClaimLostError{Name: claim.Name}
		if _, ok := localStateDir(cm.config.Storage); !ok {
			cause = errors.Join(cause, errClaimNotRenewable)
		}
		cancel(cause)
	})

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(cm.lease / 4)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-work.Done():
				return
			case <-ticker.C:
			}
			renewed, err := cm.renewHeldClaim(storeCtx, claim)
			if errors.Is(err, errClaimNotRenewable) {
				cm.logger.WarnContext(storeCtx, "the deployment claim is not renewed",
					slog.String("name", claim.Name), slog.Time("work_ends", ends), slog.String("error", err.Error()),
				)
				return
			}
			var lost deploymentClaimLostError
			if errors.As(err, &lost) {
				cm.logger.ErrorContext(storeCtx, "the deployment claim is lost, stopping the deployment",
					slog.String("name", claim.Name), slog.String("error", err.Error()),
				)
				cancel(lost)
				return
			}
			if err != nil {
				cm.logger.WarnContext(storeCtx, "renewing the deployment claim failed",
					slog.String("name", claim.Name), slog.String("error", err.Error()),
				)
				continue
			}
			expiry.Reset(time.Until(renewed.Add(cm.lease - cm.lease/3)))
		}
	}()

	return work, func() {
		close(stop)
		<-stopped
		expiry.Stop()
		cancel(nil)
		if err := withDeploymentClaims(cm.config, func(claims qrdbsdk.GenericDAO[*deploymentClaim]) error {
			return claims.Delete(storeCtx, claim)
		}); err != nil {
			cm.logger.WarnContext(storeCtx, "the deployment claim was not deleted and ends with its lease",
				slog.String("name", claim.Name), slog.String("error", err.Error()),
			)
		}
	}
}

// checkClaim returns nil when the work under ctx still holds the claim of the
// spec name, and a deploymentClaimLostError when it does not. Each write asks it
// first, through whileClaimed: a write must not follow after another process took
// over, also when it ignores that ctx has ended. As in claimDeployment, a third
// of the lease has to be left, for a write that is slow.
func (cm *certificateManager) checkClaim(ctx context.Context, name string) error {
	holder, ok := ctx.Value(claimKey{manager: cm, name: name}).(string)
	if !ok {
		return deploymentClaimLostError{Name: name}
	}
	var stored *deploymentClaim
	if err := withDeploymentClaims(cm.config, func(claims qrdbsdk.GenericDAO[*deploymentClaim]) (err error) {
		stored, err = loadClaim(context.WithoutCancel(ctx), claims, holder)
		return err
	}); err != nil {
		return certificateRecordError{Op: "check the claim on", Name: name, Err: err}
	}
	if stored == nil || time.Until(stored.Expires) < cm.lease/3 {
		return deploymentClaimLostError{Name: name}
	}
	return nil
}

// whileClaimed runs write if the work under ctx still holds the claim of the
// spec name, and returns a deploymentClaimLostError if it does not. No other
// process takes the claim over between that check and the end of write. A write
// that is made of several steps is one step for the others. write must be short:
// it does not run a hook and does not wait for a server.
func (cm *certificateManager) whileClaimed(ctx context.Context, name string, write func() error) error {
	return cm.exclusively(context.WithoutCancel(ctx), func() error {
		if err := cm.checkClaim(ctx, name); err != nil {
			return err
		}
		return write()
	})
}

// exclusively runs fn while no other process that keeps its state in the same
// local directory runs one. It waits a third of the lease at most, since a
// process that was stopped inside fn keeps the lock, and then returns
// errStateLocked. fn must not call exclusively again: the lock belongs to the
// open handle, so it would wait for itself.
//
// The lock is on the directory of the store. The engine behind the storage block
// takes no lock there, unlike pkg/storage/file, whose writes would wait for this
// one. A store in a cloud has no directory, and fn runs without a lock: there the
// claim alone keeps others out, with the third of its lease that checkClaim leaves
// for a slow write, and renewHeldClaim refuses to renew it.
func (cm *certificateManager) exclusively(ctx context.Context, fn func() error) error {
	dir, ok := localStateDir(cm.config.Storage)
	if !ok {
		return fn()
	}
	lock, err := dirlock.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()

	wait, cancel := context.WithTimeout(ctx, cm.lease/3)
	defer cancel()
	if err := lock.Lock(wait); err != nil {
		if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			return errStateLocked
		}
		return err
	}
	return fn()
}

// Request obtains a new certificate from the ACME server for the named spec.
func (cm *certificateManager) Request(ctx context.Context, name string) (*CertResult, error) {
	spec, ok := cm.config.Certificates[name]
	if !ok {
		return nil, ErrCertSpecNotFound{Name: name}
	}

	if spec.Key == nil {
		return nil, ErrMissingKeyConfig{Context: name}
	}
	if err := checkCertificateKeyStore(name, spec.Key); err != nil {
		return nil, err
	}

	certKey, err := generateSigner(spec.Key)
	if err != nil {
		return nil, err
	}

	csrDER, err := buildCSR(spec, certKey)
	if err != nil {
		return nil, err
	}

	// The claim covers the order too: a certificate that is recorded and not yet
	// deployed must not look unfinished to others.
	ctx, release, err := cm.claimDeployment(ctx, name)
	if err != nil {
		return nil, err
	}
	defer release()

	acmeClient, err := cm.accounts.Client(ctx, spec.Account)
	if err != nil {
		return nil, err
	}

	challengeType := spec.Challenge
	if challengeType == "" {
		challengeType = "http-01"
	}

	certReq := &client.CertificateRequest{
		AuthzType:     "dns",
		AuthzValue:    spec.Subject.CN,
		ChallengeType: challengeType,
		CSR:           csrDER,
	}
	if challengeType == "http-01" {
		cm.serveHTTP01(certReq)
	}

	keyPEM, err := encodeKeyPEM(certKey)
	if err != nil {
		return nil, err
	}

	// The record this one replaces is read before the order: a state that
	// cannot be read cannot be written either, and must cost no certificate.
	// The store is not held open while the server works on the order.
	previous, err := cm.readRecord(ctx, name)
	if err != nil {
		return nil, err
	}
	if err := cm.settleRevocation(ctx, previous); err != nil {
		return nil, err
	}
	// A deployment that did not finish may have stopped at its paths, and the
	// deployment of a replacement would stop there as well.
	if spec.Deploy != nil && previous != nil && previous.DeployedAt == nil {
		if err := inspectTargets(spec.Deploy); err != nil {
			return nil, ErrDeployFailed{CertName: name, Err: err}
		}
	}
	registrationErr := cm.registerAccount(ctx, spec.Account, acmeClient)
	// The server may have taken long over the revocation and the account. A process
	// that has taken over since orders the replacement itself.
	if err := cm.checkClaim(ctx, name); err != nil {
		return nil, errors.Join(registrationErr, err)
	}
	if registrationErr != nil {
		return nil, registrationErr
	}
	chain, err := chainreq.Request(ctx, acmeClient, certReq)
	if err != nil {
		// Without the cause, the end of the claim reads like a caller that gave up.
		var lost deploymentClaimLostError
		if cause := context.Cause(ctx); errors.As(cause, &lost) {
			return nil, errors.Join(cause, err)
		}
		return nil, err
	}
	cert := chain[0]
	// A caller that gives up now must not lose the certificate it paid for.
	if err := cm.updateIssued(ctx, "write", name, func(records *issuedCertificateStore) error {
		return records.save(context.WithoutCancel(ctx), newIssuedCertificateRecord(name, spec.Account, chain))
	}); err != nil {
		return nil, unrecordedCertificateError{Name: name, Serial: cert.SerialNumber.Text(16), Err: err}
	}
	cm.keys.Store(name, &heldKey{certificate: sha256.Sum256(cert.Raw), pem: keyPEM})

	cm.logger.InfoContext(ctx, "certificate issued",
		slog.String("name", name),
		slog.String("subject", cert.Subject.CommonName),
		slog.Time("expires", cert.NotAfter),
	)

	if spec.Deploy != nil {
		if err := cm.Deploy(ctx, name); err != nil {
			return nil, err
		}
	}

	return &CertResult{
		Certificate: cert,
		CertPEM:     encodeChainPEM(chain),
		KeyPEM:      keyPEM,
	}, nil
}

// registerAccount registers the account name with the server, once for each
// client. An order would do it by itself, but then the claim could not be checked
// between the two. The registration takes no context and may try for long. It goes
// on when ctx ends, and the next request for the account waits for the same one.
func (cm *certificateManager) registerAccount(ctx context.Context, name string, acmeClient *client.Client) error {
	registration := cm.startRegistration(name, acmeClient)
	select {
	case <-registration.done:
		return registration.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// startRegistration returns the registration of the account name by acmeClient
// that runs or has succeeded, and starts one when there is none.
func (cm *certificateManager) startRegistration(name string, acmeClient *client.Client) *accountRegistration {
	cm.registrationsMu.Lock()
	defer cm.registrationsMu.Unlock()
	if current := cm.registrations[name]; current != nil && current.client == acmeClient {
		select {
		case <-current.done:
			if current.err == nil {
				return current
			}
		default:
			return current
		}
	}
	started := &accountRegistration{client: acmeClient, done: make(chan struct{})}
	cm.registrations[name] = started
	go func() {
		defer close(started.done)
		_, started.err = acmeClient.RegisterAccount()
	}()
	return started
}

// checkCertificateKeyStore refuses a key store the client has no backend for,
// by the rule for account keys: a software key never stands in for the store
// the specification names.
func checkCertificateKeyStore(name string, keyCfg *KeyConfig) error {
	if !softwareAccountKeyStores[strings.ToLower(keyCfg.Store)] {
		return ErrInvalidCertSpec{
			Name:   name,
			Reason: fmt.Sprintf("key store %q is not supported for certificate keys (supported: software, file)", keyCfg.Store),
		}
	}
	return nil
}

// readRecord reads the record of name, which is nil when there is none.
func (cm *certificateManager) readRecord(ctx context.Context, name string) (*issuedCertificateRecord, error) {
	records, err := openIssuedCertificates(cm.config)
	if err != nil {
		return nil, certificateRecordError{Op: "read", Name: name, Err: err}
	}
	defer cm.closeRecords(ctx, records)

	record, err := records.load(ctx, name)
	if err != nil {
		return nil, certificateRecordError{Op: "read", Name: name, Err: err}
	}
	return record, nil
}

// closeRecords closes a store nothing was written to, so a failure costs no
// record and is only logged.
func (cm *certificateManager) closeRecords(ctx context.Context, records *issuedCertificateStore) {
	if err := records.close(); err != nil {
		cm.logger.WarnContext(ctx, "closing the client state failed", slog.String("error", err.Error()))
	}
}

// issued is a record as it was read, with its certificates decoded.
type issued struct {
	record *issuedCertificateRecord
	chain  []*x509.Certificate
}

// readIssued reads the record of name. It returns ErrNoIssuedCertificate for a
// spec with no record, ErrCertSpecNotFound for a name in neither place, and a
// certificateRecordError when the record could not be read.
func (cm *certificateManager) readIssued(ctx context.Context, name string) (*issued, error) {
	record, err := cm.readRecord(ctx, name)
	if err != nil {
		return nil, err
	}
	if record == nil {
		if _, ok := cm.config.Certificates[name]; ok {
			return nil, ErrNoIssuedCertificate{Name: name}
		}
		return nil, ErrCertSpecNotFound{Name: name}
	}
	chain, err := record.certificates()
	if err != nil {
		return nil, certificateRecordError{Op: "read", Name: name, Err: err}
	}
	return &issued{record: record, chain: chain}, nil
}

// updateIssued changes the record of name with update, unless the claim that
// ctx carries is lost. The store's guarded writes exclude the callers of one
// open handle only, so the claim is what keeps other processes out.
func (cm *certificateManager) updateIssued(ctx context.Context, op, name string, update func(*issuedCertificateStore) error) error {
	records, err := openIssuedCertificates(cm.config)
	if err == nil {
		err = errors.Join(cm.whileClaimed(ctx, name, func() error { return update(records) }), records.close())
	}
	if err != nil {
		return certificateRecordError{Op: op, Name: name, Err: err}
	}
	return nil
}

// keyFor returns the private key of cert, issued for the spec name, or nil when
// another process requested it.
func (cm *certificateManager) keyFor(name string, cert *x509.Certificate) []byte {
	if val, ok := cm.keys.Load(name); ok {
		if held := val.(*heldKey); held.certificate == sha256.Sum256(cert.Raw) {
			return held.pem
		}
	}
	return nil
}

// dropKey forgets the private key of cert, issued for the spec name. The key of
// another certificate, one that has replaced cert since, stays.
func (cm *certificateManager) dropKey(name string, cert *x509.Certificate) {
	if val, ok := cm.keys.Load(name); ok && val.(*heldKey).certificate == sha256.Sum256(cert.Raw) {
		cm.keys.CompareAndDelete(name, val)
	}
}

// isRevoked reports whether the certificate of current is revoked or may be: a
// revocation that was asked for counts until its outcome is known.
func (i *issued) isRevoked() bool {
	return i.record.RevokedAt != nil || i.record.PendingRevocation != nil
}

// issuedSpec returns the configured spec of name with the account the
// certificate was issued under. For a spec that was removed, it returns what
// the record and the certificate say.
func (cm *certificateManager) issuedSpec(name, account string, cert *x509.Certificate) *CertificateSpec {
	if spec, ok := cm.config.Certificates[name]; ok {
		current := *spec
		current.Account = account
		return &current
	}
	spec := &CertificateSpec{
		Account: account,
		Subject: SubjectConfig{
			CN:           cert.Subject.CommonName,
			Organization: cert.Subject.Organization,
			Country:      cert.Subject.Country,
			Province:     cert.Subject.Province,
			Locality:     cert.Subject.Locality,
		},
		SANs: SANsConfig{DNS: cert.DNSNames, Email: cert.EmailAddresses},
	}
	for _, ip := range cert.IPAddresses {
		spec.SANs.IP = append(spec.SANs.IP, ip.String())
	}
	for _, uri := range cert.URIs {
		spec.SANs.URI = append(spec.SANs.URI, uri.String())
	}
	return spec
}

// serveHTTP01 wires the configured http-01 solver into req, so the server's
// fetch of /.well-known/acme-challenge/<token> (RFC 8555 §8.3) finds the key
// authorization: challenge.http01.webRoot writes the token file for a web
// server that already owns the port; otherwise challenge.http01.host and
// port start the client's own responder for the length of the validation.
// With neither port nor webRoot configured the solver is left to the caller.
func (cm *certificateManager) serveHTTP01(req *client.CertificateRequest) {
	h := cm.config.Challenge.HTTP01
	if h.WebRoot != "" {
		// Setup goes through the same webroot resolution and webroot/token
		// reservation as WriteHTTP01TokenFile, so two requests (or a
		// request and the public write) never own one pair at once. tf is
		// the registration this request's own setup returned, and cleanup
		// acts on that registration only, never on another request's (or
		// the public write's) registration of the same pair. A removal that
		// cannot finish stays registered as pending: this request's next
		// cleanup, a later setup of the same pair, or a retry a later
		// cleanup starts off its own path retries it.
		var (
			mu sync.Mutex
			tf *http01TokenFile
		)
		cleanup := func() {
			if tf != nil && tf.cleanup(cm.logger) {
				tf = nil
			}
		}
		req.ChallengeSetup = func(_, tok, keyAuth string) error {
			mu.Lock()
			defer mu.Unlock()
			cleanup()
			t, err := writeHTTP01TokenFile(h.WebRoot, tok, keyAuth, true, cm.logger)
			tf = t
			return err
		}
		req.ChallengeCleanup = func(string) {
			mu.Lock()
			defer mu.Unlock()
			if tf == nil {
				return
			}
			own := tf
			cleanup()
			retryPendingHTTP01TokenFiles(own.key.webroot, own, cm.logger)
		}
		return
	}
	if h.Port != "" {
		req.HTTP01Addr = net.JoinHostPort(h.Host, h.Port)
	}
}

// Renew renews the certificate for the named spec by performing a new request.
func (cm *certificateManager) Renew(ctx context.Context, name string) (*CertResult, error) {
	if _, ok := cm.config.Certificates[name]; !ok {
		return nil, ErrCertSpecNotFound{Name: name}
	}

	cm.logger.InfoContext(ctx, "renewing certificate", slog.String("name", name))

	result, err := cm.Request(ctx, name)
	if err != nil {
		return nil, err
	}

	cm.logger.InfoContext(ctx, "certificate renewed",
		slog.String("name", name),
		slog.String("subject", result.Certificate.Subject.CommonName),
		slog.Time("expires", result.Certificate.NotAfter),
	)

	return result, nil
}

// Revoke revokes the managed certificate for the named spec with the given reason code.
// Returns ErrCertSpecNotFound when the spec does not exist in the configuration,
// and ErrNoIssuedCertificate when the spec exists but no certificate has been
// issued yet (i.e., Request has not been called successfully). A certificate
// that was revoked but whose record could not be deleted is an error of its own.
// Its record is then marked as revoked. Calling Revoke again deletes a marked
// record and asks no server. A record that could not be marked either still says
// that a revocation was asked for, and is revoked again: the ACME client takes a
// server's alreadyRevoked answer for success, and any other refusal leaves the
// record. The server then gets the reason of the first request, and not the one
// given now. The mark is part of the record of the revoked certificate. When a
// replacement was issued since, Revoke acts on that.
func (cm *certificateManager) Revoke(ctx context.Context, name string, reason int) error {
	// A name without a record needs no claim.
	if _, err := cm.readIssued(ctx, name); err != nil {
		return err
	}
	// From the read of the record to its cleanup, no other process deploys the
	// certificate or replaces the record.
	ctx, release, err := cm.claimDeployment(ctx, name)
	if err != nil {
		return err
	}
	defer release()

	current, err := cm.readIssued(ctx, name)
	if err != nil {
		return err
	}
	cert := current.chain[0]
	if current.record.RevokedAt != nil {
		return cm.forgetRevoked(ctx, current)
	}

	acmeClient, err := cm.accounts.Client(ctx, current.record.Account)
	if err != nil {
		return err
	}

	// Stored before the server is asked: when the process ends or the store
	// fails after the answer, the record still says not to deploy.
	asked := current.record.PendingRevocation != nil
	if asked {
		// The server may have revoked the certificate for that reason already.
		reason = current.record.PendingRevocation.Reason
	} else {
		if err := cm.updateIssued(ctx, "note the revocation in", name, func(records *issuedCertificateStore) error {
			return records.setPending(ctx, current.record, &pendingRevocation{Reason: reason, RequestedAt: time.Now().UTC()})
		}); err != nil {
			return err
		}
	}
	if err := requestRevocation(ctx, acmeClient, cert, reason); err != nil {
		// The server may have taken long to fail. The record then belongs to the
		// process that has taken over, and so does the outcome of the revocation.
		if claimErr := cm.checkClaim(ctx, name); claimErr != nil {
			return errors.Join(err, claimErr)
		}
		// Only a refusal of the first request says that the certificate is
		// still good. Any other failure leaves open what the server did.
		var refused refusedRevocationError
		if !asked && errors.As(err, &refused) {
			err = errors.Join(err, cm.updateIssued(ctx, "take the revocation from", name, func(records *issuedCertificateStore) error {
				return records.setPending(context.WithoutCancel(ctx), current.record, nil)
			}))
		}
		return err
	}

	cm.logger.InfoContext(ctx, "certificate revoked",
		slog.String("name", name),
		slog.String("subject", cert.Subject.CommonName),
		slog.Int("reason", reason),
	)

	return cm.forgetRevoked(ctx, current)
}

// requestRevocation asks the server to revoke cert. The error is a
// refusedRevocationError only when the server refused that request. The ACME
// client reads the server's directory first, and an error of that says nothing
// about the certificate, whatever its problem type.
func requestRevocation(ctx context.Context, acmeClient *client.Client, cert *x509.Certificate, reason int) error {
	// A signed request, the only kind with this content type (RFC 8555, section
	// 6.2), is sent only once the directory is known.
	var signed atomic.Bool
	err := acmeClient.RevokeCertificate(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteHeaderField: func(key string, value []string) {
			if strings.EqualFold(key, "Content-Type") && slices.Contains(value, "application/jose+json") {
				signed.Store(true)
			}
		},
	}), cert, acme.CRLReasonCode(reason))
	if err != nil && signed.Load() && isRefusal(err) {
		return refusedRevocationError{Err: err}
	}
	return err
}

// isRefusal reports whether err is the server's decision not to revoke this
// certificate. Two problem types of RFC 8555, section 6.7, are one:
//
//   - unauthorized: the account may not revoke the certificate (section 7.6).
//   - badRevocationReason: the server does not revoke for the reason given. A
//     later request gives the same reason, so its answer would be the same.
//
// Every other answer leaves open whether the certificate is revoked or will be.
// badNonce, rateLimited and userActionRequired ask for another try,
// accountDoesNotExist and malformed are about the request and not about the
// certificate, and an answer without a type may come from a proxy. alreadyRevoked
// does not get here, since the ACME client takes it for success.
func isRefusal(err error) bool {
	var answer *acme.Error
	if !errors.As(err, &answer) || answer.StatusCode < 400 || answer.StatusCode >= 500 {
		return false
	}
	return answer.ProblemType == client.ErrTypeUnauthorized || answer.ProblemType == client.ErrTypeBadRevocationReason
}

// settleRevocation finishes a revocation of the certificate of name that was
// asked for and has no recorded outcome. An order comes after it, because the new
// record replaces the one that knows of the revocation. A server that refuses the
// revocation has answered, and does not hold up the replacement. A claim that was
// lost meanwhile does: the error is then that one.
func (cm *certificateManager) settleRevocation(ctx context.Context, record *issuedCertificateRecord) error {
	if record == nil || record.PendingRevocation == nil || record.RevokedAt != nil {
		return nil
	}
	err := cm.Revoke(ctx, record.Name, record.PendingRevocation.Reason)
	var lost deploymentClaimLostError
	var kept revokedCertificateRecordError
	var refused refusedRevocationError
	switch {
	case errors.As(err, &lost):
		return err
	case err == nil, errors.As(err, &kept):
		return nil
	case errors.As(err, &refused):
		cm.logger.WarnContext(ctx, "the server refuses to revoke the certificate, replacing it all the same",
			slog.String("name", record.Name), slog.String("error", err.Error()),
		)
		return nil
	}
	return pendingRevocationError{Name: record.Name, Err: err}
}

// forgetRevoked drops the key of the certificate of current, which the server
// has revoked, and deletes its record. A record that cannot be deleted is marked
// as revoked. When that fails too, the pending revocation still keeps every
// process from deploying its certificate. When the claim is lost, the record is
// left to the process that has it, and the error is the deploymentClaimLostError.
func (cm *certificateManager) forgetRevoked(ctx context.Context, current *issued) error {
	// A caller that gives up now must not leave the record behind.
	ctx = context.WithoutCancel(ctx)
	name, cert := current.record.Name, current.chain[0]
	cm.dropKey(name, cert)

	err := cm.updateIssued(ctx, "delete", name, func(records *issuedCertificateStore) error {
		return records.remove(ctx, current.record)
	})
	var lost deploymentClaimLostError
	if err == nil || errors.As(err, &lost) {
		return err
	}
	if current.record.RevokedAt == nil {
		err = errors.Join(err, cm.updateIssued(ctx, "mark", name, func(records *issuedCertificateStore) error {
			return records.markRevoked(ctx, current.record, time.Now())
		}))
		if errors.As(err, &lost) {
			return err
		}
	}
	return revokedCertificateRecordError{Name: name, Serial: cert.SerialNumber.Text(16), Err: err}
}

// Deploy writes the managed certificate and key to the paths configured in the spec.
// Returns ErrCertSpecNotFound when the name has neither a spec nor an issued
// certificate, and ErrNoIssuedCertificate when the spec exists but no
// certificate has been issued yet. Returns ErrDeployFailed, before anything is
// written, when the certificate is revoked or its revocation is pending, when the
// spec has no deploy section, and when another process requested the certificate,
// because the key ended with that process. The first of these is the one reported. It sends nothing to the ACME server.
// It fails as well while another process orders or deploys a certificate for the
// spec.
func (cm *certificateManager) Deploy(ctx context.Context, name string) error {
	if _, err := cm.readIssued(ctx, name); err != nil {
		return err
	}
	ctx, release, err := cm.claimDeployment(ctx, name)
	if err != nil {
		return err
	}
	defer release()

	current, err := cm.readIssued(ctx, name)
	if err != nil {
		return err
	}

	if current.record.RevokedAt != nil {
		return ErrDeployFailed{
			CertName: name,
			Err:      revokedCertificateError{Name: name, Serial: current.chain[0].SerialNumber.Text(16)},
		}
	}
	if current.record.PendingRevocation != nil {
		return ErrDeployFailed{
			CertName: name,
			Err:      pendingRevocationError{Name: name, Err: errRevocationUnsettled},
		}
	}
	spec, ok := cm.config.Certificates[name]
	if !ok || spec.Deploy == nil {
		return ErrDeployFailed{
			CertName: name,
			Err:      ErrNothingToDeploy{Name: name},
		}
	}
	keyPEM := cm.keyFor(name, current.chain[0])
	if keyPEM == nil {
		return ErrDeployFailed{
			CertName: name,
			Err:      keyNotKeptError{Name: name},
		}
	}

	return cm.deployIssued(ctx, current, keyPEM, spec.Deploy)
}

// deployIssued deploys the certificate of current with its private key and
// records the deploy time.
func (cm *certificateManager) deployIssued(ctx context.Context, current *issued, keyPEM []byte, deploy *DeployConfig) error {
	name := current.record.Name
	// The deployed PEM carries the intermediates after the leaf, so a
	// relying party that trusts only the root can still build the path.
	if err := cm.deployer.deploy(ctx, encodeChainPEM(current.chain), keyPEM, deploy, func(write func() error) error {
		return cm.whileClaimed(ctx, name, write)
	}); err != nil {
		return err
	}

	return cm.recordDeployed(ctx, current)
}

// recordDeployed records that the certificate of current is deployed now.
func (cm *certificateManager) recordDeployed(ctx context.Context, current *issued) error {
	name, now := current.record.Name, time.Now()
	recorded := false
	if err := cm.updateIssued(ctx, "write the deploy time to", name, func(records *issuedCertificateStore) (err error) {
		recorded, err = records.markDeployed(ctx, current.record, now)
		return err
	}); err != nil {
		return err
	}
	if !recorded {
		cm.logger.WarnContext(ctx, "the certificate was replaced while it was deployed",
			slog.String("name", name),
		)
	}

	cm.logger.InfoContext(ctx, "certificate deployed",
		slog.String("name", name),
		slog.Time("deployed_at", now),
	)

	return nil
}

// deployFromDisk finishes a deployment that wrote both files and then failed or
// was cut off, when the key ended with its process. It writes neither file: once
// they are found to be the recorded certificate and its key, it runs the post
// hook and records the deploy time. It reports false, and does nothing, when the
// files are missing, are not that pair or hold a key that must be replaced. Files
// that could not be inspected are an error, since they may well be the pair, and so
// are paths that are not safe to deploy to, since a replacement would fail there.
func (cm *certificateManager) deployFromDisk(ctx context.Context, name string) (bool, error) {
	ctx, release, err := cm.claimDeployment(ctx, name)
	if err != nil {
		return false, err
	}
	defer release()

	current, err := cm.readIssued(ctx, name)
	if err != nil {
		return false, err
	}
	spec, ok := cm.config.Certificates[name]
	if !ok || spec.Deploy == nil || current.isRevoked() {
		return false, nil
	}
	onDisk, err := isDeployed(spec.Deploy, current.chain)
	var unusable unusableDeployedFileError
	switch {
	case errors.As(err, &unusable):
		cm.logger.WarnContext(ctx, "the deployed files cannot be used to finish the deployment",
			slog.String("name", name), slog.String("error", err.Error()),
		)
		return false, nil
	case err != nil:
		return false, ErrDeployFailed{CertName: name, Err: err}
	case !onDisk:
		return false, nil
	}
	cm.logger.InfoContext(ctx, "certificate is on disk already, finishing its deployment",
		slog.String("name", name),
	)
	if err := cm.deployer.runHook(ctx, spec.Deploy, func(write func() error) error {
		return cm.whileClaimed(ctx, name, write)
	}); err != nil {
		return true, err
	}
	return true, cm.recordDeployed(ctx, current)
}

// maxDeployedFile is the size up to which a deployed file is read back.
const maxDeployedFile = 1 << 20

// isDeployed reports whether the certificate file of deploy holds chain and the
// key file holds the key of its first certificate. A file that is missing is no
// error. One that a new certificate would replace is an unusableDeployedFileError,
// and a path that is not safe to deploy to is an unsafeDeployedFileError.
func isDeployed(deploy *DeployConfig, chain []*x509.Certificate) (bool, error) {
	// Both paths come first: a certificate that is not the right one must not
	// lead to an order when its key could not be deployed.
	if err := inspectTargets(deploy); err != nil {
		return false, err
	}
	certPEM, err := readDeployedFile(deploy.CertPath, false)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil || !bytes.Equal(certPEM, encodeChainPEM(chain)) {
		return false, err
	}
	keyPEM, err := readDeployedFile(deploy.KeyPath, true)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer secure.Wipe(keyPEM)
	return isKeyOf(keyPEM, chain[0]), nil
}

// inspectTargets returns an unsafeDeployedFileError when a path of deploy is not
// safe to deploy to. A file that is missing is no error.
func inspectTargets(deploy *DeployConfig) error {
	if _, err := inspectDeployedFile(deploy.CertPath, false); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, err := inspectDeployedFile(deploy.KeyPath, true); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// inspectDeployedFile looks at path itself, not at what a symbolic link there
// names, and returns an unsafeDeployedFileError for anything but a regular file.
// A public file must not be open to writes of group or others, who could change
// it after it was compared. A new certificate mends none of that: the deployment
// refuses to replace such a link or device, and the operator has to look at a file
// that others could write. readDeployedFile checks the access to a private file.
// Windows does not show in the mode who has access.
func inspectDeployedFile(path string, private bool) (fs.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err := checkDeployedMode(path, info.Mode(), private); err != nil {
		return nil, err
	}
	return info, nil
}

// checkDeployedMode is the rule of inspectDeployedFile for the mode of a file.
func checkDeployedMode(path string, mode fs.FileMode, private bool) error {
	switch {
	case mode&fs.ModeSymlink != 0:
		return unsafeDeployedFileError{Path: path, Reason: "it is a symbolic link"}
	case !mode.IsRegular():
		return unsafeDeployedFileError{Path: path, Reason: "it is not a regular file"}
	case !private && runtime.GOOS != "windows" && mode.Perm()&0o022 != 0:
		return unsafeDeployedFileError{Path: path, Reason: "group or others can write it"}
	}
	return nil
}

// readDeployedFile reads a regular file of a bounded size that
// inspectDeployedFile accepts. A private file must give no access to group and
// others: a key that others could read is replaced and not deployed again. On
// Windows, where that cannot be checked, a private file is not used.
func readDeployedFile(path string, private bool) ([]byte, error) {
	path = filepath.Clean(path)
	inspected, err := inspectDeployedFile(path, private)
	if err != nil {
		return nil, err
	}
	return readInspectedFile(path, inspected, private)
}

// readInspectedFile reads the file at path that inspected describes. The path may
// name something else by now, so the open handle is checked again.
func readInspectedFile(path string, inspected fs.FileInfo, private bool) ([]byte, error) {
	if private && runtime.GOOS == "windows" {
		return nil, unusableDeployedFileError{Path: path, Reason: "who has access to it cannot be checked on Windows"}
	}
	file, err := openDeployedFile(path)
	if err != nil {
		// A link is refused by the open itself, with an error that differs
		// between systems.
		var unsafe unsafeDeployedFileError
		if _, now := inspectDeployedFile(path, private); errors.As(now, &unsafe) {
			return nil, unsafe
		}
		return nil, err
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if err := checkDeployedMode(path, info.Mode(), private); err != nil {
		return nil, err
	}
	switch {
	case !os.SameFile(inspected, info):
		return nil, unsafeDeployedFileError{Path: path, Reason: "it was replaced while it was read"}
	case info.Size() > maxDeployedFile:
		return nil, unusableDeployedFileError{Path: path, Reason: "it is too large"}
	case private && info.Mode().Perm()&0o077 != 0:
		return nil, unusableDeployedFileError{Path: path, Reason: "it is open to group or others"}
	}
	// One buffer of the file's size: a buffer that grows leaves copies behind.
	content := make([]byte, info.Size())
	if _, err := io.ReadFull(file, content); err != nil {
		secure.Wipe(content)
		return nil, err
	}
	return content, nil
}

// isKeyOf reports whether keyPEM, as encodeKeyPEM writes it, is the private key
// of cert.
func isKeyOf(keyPEM []byte, cert *x509.Certificate) bool {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return false
	}
	defer secure.Wipe(block.Bytes)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return false
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return false
	}
	public, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && public.Equal(cert.PublicKey)
}

// List returns certificate specs, optionally filtered by account name.
// If accountFilter is empty, all specs are returned.
func (cm *certificateManager) List(accountFilter string) map[string]*CertificateSpec {
	if accountFilter == "" {
		return cm.config.Certificates
	}

	filtered := make(map[string]*CertificateSpec)
	for name, spec := range cm.config.Certificates {
		if spec.Account == accountFilter {
			filtered[name] = spec
		}
	}
	return filtered
}

// Show returns metadata about a managed certificate.
func (cm *certificateManager) Show(ctx context.Context, name string) (*ManagedCertInfo, error) {
	current, err := cm.readIssued(ctx, name)
	if err != nil {
		return nil, err
	}
	cert := current.chain[0]
	return &ManagedCertInfo{
		Name:        name,
		Spec:        cm.issuedSpec(name, current.record.Account, cert),
		Certificate: cert,
		CertPEM:     encodeChainPEM(current.chain),
		KeyPEM:      cm.keyFor(name, cert),
		IssuedAt:    current.record.IssuedAt,
		ExpiresAt:   cert.NotAfter,
		DeployedAt:  current.record.DeployedAt,
		revoked:     current.isRevoked(),
	}, nil
}

// buildCSR creates a DER-encoded CSR from a CertificateSpec and signing key.
func buildCSR(spec *CertificateSpec, key crypto.Signer) ([]byte, error) {
	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   spec.Subject.CN,
			Organization: spec.Subject.Organization,
			Country:      spec.Subject.Country,
			Province:     spec.Subject.Province,
			Locality:     spec.Subject.Locality,
		},
		DNSNames:       spec.SANs.DNS,
		EmailAddresses: spec.SANs.Email,
	}

	for _, ipStr := range spec.SANs.IP {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			return nil, ErrCSRCreation{Err: ErrInvalidIP{Value: ipStr}}
		}
		template.IPAddresses = append(template.IPAddresses, ip)
	}

	for _, uriStr := range spec.SANs.URI {
		u, err := url.Parse(uriStr)
		if err != nil {
			return nil, ErrCSRCreation{Err: ErrInvalidURI{Value: uriStr, Err: err}}
		}
		template.URIs = append(template.URIs, u)
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, ErrCSRCreation{Err: err}
	}

	return csrDER, nil
}

// encodeCertPEM encodes an x509 certificate to PEM bytes.
func encodeCertPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
}

// encodeChainPEM encodes a certificate chain to PEM bytes in its order.
func encodeChainPEM(chain []*x509.Certificate) []byte {
	var out []byte
	for _, cert := range chain {
		out = append(out, encodeCertPEM(cert)...)
	}
	return out
}

// encodeKeyPEM encodes a crypto.Signer private key to PKCS8 PEM bytes.
func encodeKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, ErrKeyEncoding{Err: err}
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

// claimPause returns a random wait of at least base and less than three times
// base, so that processes that lost the same claim do not retry in step. When
// random fails, the wait is base alone: the attempts then stay bounded and the
// claim itself is still decided by the store.
func claimPause(random io.Reader, base time.Duration) time.Duration {
	extra, err := rand.Int(random, big.NewInt(int64(2*base)))
	if err != nil {
		return base
	}
	return base + time.Duration(extra.Int64())
}
