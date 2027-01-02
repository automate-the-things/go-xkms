package continuous

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sort"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// NonceSize is the length of the fresh nonce each re-attestation issues.
const NonceSize = 32

// EvidenceSource fetches fresh TPM quote evidence from a device, quoted
// over nonce.
type EvidenceSource interface {
	Collect(ctx context.Context, tenant, deviceID string, nonce []byte) (*appraisal.AppraiseQuoteRequest, error)
}

// Appraiser appraises quote evidence; *appraisal.Appraiser implements it.
type Appraiser interface {
	AppraiseQuote(ctx context.Context, tenant string, req *appraisal.AppraiseQuoteRequest) (*appraisal.AttestationResult, error)
}

// EnrolledKeys names the attestation key the composing product enrolled for
// a device. The engine compares it with the AK certificate of the evidence
// before appraisal, so a verdict is bound to the device it names. It also
// names the reference-value baseline the device is appraised against: the
// baseline comes from this trusted record, never from the evidence.
type EnrolledKeys interface {
	AttestationKey(ctx context.Context, tenant, deviceID string) (crypto.PublicKey, error)
	// ReferenceValues names the tenant's stored reference values the
	// device's evidence must match.
	ReferenceValues(ctx context.Context, tenant, deviceID string) (string, error)
}

// Publisher receives every verdict the engine reaches.
type Publisher interface {
	Publish(ctx context.Context, v Verdict)
}

// Inventory lists the registered tenants and their enrolled devices.
type Inventory interface {
	Tenants(ctx context.Context) ([]string, error)
	Devices(ctx context.Context, tenant string) ([]string, error)
}

// Ticker drives the scheduled passes; time.Ticker is adapted to it.
type Ticker interface {
	C() <-chan time.Time
	Stop()
}

// Verdict is the outcome of one re-attestation of one device.
type Verdict struct {
	Tenant   string `json:"tenant"`
	DeviceID string `json:"device_id"`

	// Result is the verifier's appraisal, nil when no evidence reached it.
	Result *appraisal.AttestationResult `json:"result,omitempty"`

	// Verified is true only when the evidence was collected and passed
	// appraisal.
	Verified bool `json:"verified"`

	// At is when the verdict was reached.
	At time.Time `json:"at"`

	// Cause says why Verified is false; empty when it is true.
	Cause string `json:"cause,omitempty"`
}

// The causes an unverified verdict carries. They are stable and safe to
// show any caller: backend error text never enters a verdict.
const (
	// CauseTimeout: the device did not answer, or the appraisal did not
	// finish, within DeviceTimeout.
	CauseTimeout = "timeout"
	// CauseCollectionFailed: the evidence source failed or returned no
	// evidence.
	CauseCollectionFailed = "collection failed"
	// CauseEnrolledKeyNotFound: no enrolled attestation key could be read
	// for the device.
	CauseEnrolledKeyNotFound = "enrolled key not found"
	// CauseNoAKCertificate: the evidence carries no readable AK certificate.
	CauseNoAKCertificate = "evidence carries no AK certificate"
	// CauseKeyNotEnrolled: the evidence's AK is not the key enrolled for
	// the device.
	CauseKeyNotEnrolled = "the AK is not the key enrolled for the device"
	// CauseAppraisalFailed: the appraiser failed or returned no result.
	CauseAppraisalFailed = "appraisal failed"
	// CauseCryptographicFailure: the evidence failed a cryptographic check.
	CauseCryptographicFailure = "evidence failed appraisal: cryptographic failure"
	// CauseEvidenceAbsent: the appraisal found the evidence absent.
	CauseEvidenceAbsent = "evidence failed appraisal: evidence absent"
	// CauseBaselineNotFound: no trusted reference-value baseline could be
	// read for the device.
	CauseBaselineNotFound = "enrolled baseline not found"
)

// DefaultDeviceTimeout bounds one device's evidence collection and
// appraisal when Config.DeviceTimeout is zero.
const DefaultDeviceTimeout = 30 * time.Second

// defaultDeviceTimeout is the bound NewEngine applies for a zero
// Config.DeviceTimeout; tests shorten it.
var defaultDeviceTimeout = DefaultDeviceTimeout

// Config configures an Engine.
type Config struct {
	// Source fetches evidence. Required.
	Source EvidenceSource
	// Appraiser appraises it. Required.
	Appraiser Appraiser
	// Store keeps the verdicts. Required.
	Store *Store
	// EnrolledKeys names each device's enrolled attestation key. Required.
	EnrolledKeys EnrolledKeys
	// Publishers each receive every verdict. Optional.
	Publishers []Publisher
	// Inventory lists the devices a scheduled pass visits. Required by Run
	// and Pass.
	Inventory Inventory
	// Interval is the time between scheduled passes. Required by Run.
	Interval time.Duration
	// DeviceTimeout bounds one device's evidence collection and appraisal;
	// a device that does not answer in time is an unverified verdict,
	// stored and published under the caller's context. Zero selects
	// DefaultDeviceTimeout, so one stalled device cannot hold a scheduled
	// pass; a negative value is a configuration error.
	DeviceTimeout time.Duration
	// OnPassError receives the joined errors of a scheduled pass that
	// failed for some tenants or devices; Run then waits for the next tick.
	// Optional.
	OnPassError func(error)
	// NewTicker makes the pass ticker; defaults to a time.Ticker.
	NewTicker func(time.Duration) Ticker
	// Now is the clock; defaults to time.Now.
	Now func() time.Time
	// Rand is the nonce source; defaults to crypto/rand.
	Rand io.Reader
	// Logger receives the backend errors behind a verdict's cause; nil
	// selects slog.Default().
	Logger *slog.Logger
}

// Engine re-attests devices on demand (Reattest) and on a schedule (Run).
type Engine struct {
	cfg Config
}

// NewEngine checks cfg and fills its defaults.
func NewEngine(cfg Config) (*Engine, error) {
	switch {
	case cfg.Source == nil:
		return nil, &ConfigError{Field: "Source", Reason: "is required"}
	case cfg.Appraiser == nil:
		return nil, &ConfigError{Field: "Appraiser", Reason: "is required"}
	case cfg.Store == nil:
		return nil, &ConfigError{Field: "Store", Reason: "is required"}
	case cfg.EnrolledKeys == nil:
		return nil, &ConfigError{Field: "EnrolledKeys", Reason: "is required"}
	case cfg.Interval < 0:
		return nil, &ConfigError{Field: "Interval", Reason: "must not be negative"}
	case cfg.DeviceTimeout < 0:
		return nil, &ConfigError{Field: "DeviceTimeout", Reason: "must not be negative"}
	}
	if cfg.DeviceTimeout == 0 {
		cfg.DeviceTimeout = defaultDeviceTimeout
	}
	if cfg.NewTicker == nil {
		cfg.NewTicker = newTimeTicker
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Engine{cfg: cfg}, nil
}

// Reattest re-attests one device now under a fresh nonce, stores the verdict
// and publishes it. Evidence that cannot be collected or appraised is an
// unverified verdict, not an error; the error reports only unusable input, a
// nonce or store failure or, beside the verdict, an unregistered format.
func (e *Engine) Reattest(ctx context.Context, tenant, deviceID string) (Verdict, error) {
	if _, err := devicePrefix(tenant, deviceID); err != nil {
		return Verdict{}, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(e.cfg.Rand, nonce); err != nil {
		return Verdict{}, &ConfigError{Field: "Rand", Reason: "cannot supply a nonce", Cause: err}
	}
	deviceCtx, cancel := ctx, context.CancelFunc(func() {})
	if e.cfg.DeviceTimeout > 0 {
		deviceCtx, cancel = context.WithTimeout(ctx, e.cfg.DeviceTimeout)
	}
	result, cause, refused := e.appraise(deviceCtx, tenant, deviceID, nonce)
	v := Verdict{Tenant: tenant, DeviceID: deviceID, Result: result, Cause: cause}
	// A backend that answers after the deadline answered too late: its
	// result, even a success, is a timeout.
	if errors.Is(deviceCtx.Err(), context.DeadlineExceeded) {
		v.Result, v.Cause = nil, CauseTimeout
	}
	cancel()
	v.Verified = v.Cause == ""
	v.At = e.cfg.Now()
	err := e.cfg.Store.SaveVerdict(ctx, v)
	var storeErr *StoreError
	if err != nil && (!errors.As(err, &storeErr) || !storeErr.Stored) {
		return v, errors.Join(refused, err)
	}
	// A verdict in the history is published, even when only its head
	// update failed, so no subscriber misses a stored verdict.
	for _, p := range e.cfg.Publishers {
		p.Publish(ctx, v)
	}
	return v, errors.Join(refused, err)
}

// appraise collects and appraises evidence, returning the result, the cause
// when the device is not verified, and the appraiser's formatRefusal.
func (e *Engine) appraise(ctx context.Context, tenant, deviceID string, nonce []byte) (*appraisal.AttestationResult, string, error) {
	// Collect gets a copy: a fetcher reusing its input buffer must not
	// change the challenge the quote is checked against.
	req, err := e.cfg.Source.Collect(ctx, tenant, deviceID, append([]byte(nil), nonce...))
	if err != nil {
		e.logFailure(ctx, CauseCollectionFailed, tenant, deviceID, err)
		return nil, CauseCollectionFailed, nil
	}
	if req == nil {
		return nil, CauseCollectionFailed, nil
	}
	if cause := e.bindDevice(ctx, tenant, deviceID, req.AKCertificatePEM); cause != "" {
		return nil, cause, nil
	}
	// The verifier names the baseline, from the device's enrolment record;
	// a device cannot pick another of the tenant's baselines.
	baseline, err := e.cfg.EnrolledKeys.ReferenceValues(ctx, tenant, deviceID)
	if err != nil {
		e.logFailure(ctx, CauseBaselineNotFound, tenant, deviceID, err)
		return nil, CauseBaselineNotFound, nil
	}
	// The verifier issued the nonce; the device does not get to name it.
	issued := *req
	issued.Nonce = nonce
	issued.ReferenceValues = baseline
	result, err := e.cfg.Appraiser.AppraiseQuote(ctx, tenant, &issued)
	if err != nil {
		e.logFailure(ctx, CauseAppraisalFailed, tenant, deviceID, err)
		return nil, CauseAppraisalFailed, formatRefusal(err)
	}
	if result == nil {
		return nil, CauseAppraisalFailed, nil
	}
	switch {
	case result.Verified:
		return result, "", nil
	case result.CryptographicFailure:
		return result, CauseCryptographicFailure, nil
	default:
		return result, CauseEvidenceAbsent, nil
	}
}

// logFailure records the backend error behind a stable cause. The error
// text stays in the log; the verdict carries only the cause.
func (e *Engine) logFailure(ctx context.Context, cause, tenant, deviceID string, err error) {
	e.cfg.Logger.WarnContext(ctx, "Continuous attestation: "+cause,
		"tenant", tenant, "device", deviceID, "error", err)
}

// bindDevice checks that the leaf AK certificate of the evidence carries the
// key enrolled for deviceID. It returns the unverified cause, empty when the
// key matches.
func (e *Engine) bindDevice(ctx context.Context, tenant, deviceID string, akPEM []byte) string {
	enrolled, err := e.cfg.EnrolledKeys.AttestationKey(ctx, tenant, deviceID)
	if err != nil {
		e.logFailure(ctx, CauseEnrolledKeyNotFound, tenant, deviceID, err)
		return CauseEnrolledKeyNotFound
	}
	block, _ := pem.Decode(akPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return CauseNoAKCertificate
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		e.logFailure(ctx, CauseNoAKCertificate, tenant, deviceID, err)
		return CauseNoAKCertificate
	}
	key, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || enrolled == nil || !key.Equal(enrolled) {
		return CauseKeyNotEnrolled
	}
	return ""
}

// Pass re-attests every enrolled device of every registered tenant once. A
// failed tenant lookup or device re-attestation does not stop the pass: the
// rest are still visited and the failures are returned joined.
func (e *Engine) Pass(ctx context.Context) error {
	if e.cfg.Inventory == nil {
		return &ConfigError{Field: "Inventory", Reason: "is required for a scheduled pass"}
	}
	tenants, err := e.cfg.Inventory.Tenants(ctx)
	if err != nil {
		return err
	}
	// The inventory may hand out a slice it keeps; sort a copy.
	tenants = slices.Clone(tenants)
	sort.Strings(tenants)
	var errs []error
	for _, tenant := range tenants {
		devices, err := e.cfg.Inventory.Devices(ctx, tenant)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, deviceID := range devices {
			if err := ctx.Err(); err != nil {
				return errors.Join(append(errs, err)...)
			}
			if _, err := e.Reattest(ctx, tenant, deviceID); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Run makes one Pass per Interval tick until ctx ends and returns ctx's
// error. A failed pass goes to Config.OnPassError and the schedule goes on.
func (e *Engine) Run(ctx context.Context) error {
	if e.cfg.Inventory == nil || e.cfg.Interval <= 0 {
		return &ConfigError{Field: "Inventory and Interval", Reason: "are required by Run"}
	}
	ticker := e.cfg.NewTicker(e.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C():
			if err := e.Pass(ctx); err != nil && ctx.Err() == nil && e.cfg.OnPassError != nil {
				e.cfg.OnPassError(err)
			}
		}
	}
}

type timeTicker struct{ t *time.Ticker }

func newTimeTicker(d time.Duration) Ticker { return timeTicker{t: time.NewTicker(d)} }

func (t timeTicker) C() <-chan time.Time { return t.t.C }

func (t timeTicker) Stop() { t.t.Stop() }
