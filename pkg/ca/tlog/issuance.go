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

package tlog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"sync"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/vlogwire"
)

// IssuanceLogName is the name of the verifiable log the CA writes its
// cert-issued entries to: one log in each tenant, in the database of the
// client IssuanceLog is given.
const IssuanceLogName = "ca-issuance"

// IssuanceLogOriginPrefix begins the origin line of a tenant's issuance
// log checkpoints (C2SP tlog-checkpoint): the prefix and the tenant ID.
const IssuanceLogOriginPrefix = "go-xkms/" + IssuanceLogName + "/"

// IssuanceLogOrigin is the checkpoint origin of tenantID's issuance log.
func IssuanceLogOrigin(tenantID string) string {
	return IssuanceLogOriginPrefix + tenantID
}

var (
	// ErrNoVlogClient refuses an IssuanceLog built without a verifiable-log
	// client.
	ErrNoVlogClient = errors.New("tlog: issuance log needs a verifiable-log client")

	// ErrNoCallContext refuses an IssuanceLog built without the call
	// context that binds each log call to the entry's tenant.
	ErrNoCallContext = errors.New("tlog: issuance log needs a tenant call context")

	// ErrInvalidIssuedEntry refuses an entry that is not a complete
	// cert-issued entry: nil, another kind, or without a non-negative
	// serial.
	ErrInvalidIssuedEntry = errors.New("tlog: invalid cert-issued entry")
)

// VlogClient is the part of go-qrdb's verifiable-log client
// (sdk/go transport.VlogClient, from Client.Vlog) IssuanceLog uses.
type VlogClient interface {
	VlogCreate(ctx context.Context, req *vlogwire.CreateRequest) (*vlogwire.CreateResult, error)
	VlogList(ctx context.Context, req *vlogwire.ListRequest) (*vlogwire.ListResult, error)
	VlogAppend(ctx context.Context, req *vlogwire.AppendRequest) (*vlogwire.AppendResult, error)
}

// CallContext derives the context a log call for tenantID is made under,
// such as the node's service context bound to that tenant. tenantID is the
// entry's tenant, SystemTenant for a tenantless issuance.
type CallContext func(ctx context.Context, tenantID string) (context.Context, error)

// SystemTenant is the tenant whose log holds the entries of tenantless
// issuances (go-qrdb's system tenant).
const SystemTenant = qrdbsdk.SystemTenantID

// IssuanceLog is the CA's transparency log (ca.IssuanceLog) on go-qrdb's
// verifiable log: each AppendIssued appends one cert-issued entry, encoded
// by encodeIssuedEntry, to the log IssuanceLogName of the entry's tenant,
// under the CallContext bound to that tenant, creating the log on first
// use. go-qrdb's logs are per tenant, so no tenant sees another's entries
// (docs/plans/1601.md). go-qrdb keeps the log, its tree and its proofs.
type IssuanceLog struct {
	vlog    VlogClient
	callCtx CallContext

	// mu guards inits; each tenant's log is set up under its own
	// tenantInit, so one tenant's first use never stalls another's appends.
	mu    sync.Mutex
	inits map[string]*tenantInit
}

// tenantInit is one tenant's log set-up: mu serializes its attempts, done
// records that the log exists.
type tenantInit struct {
	mu   sync.Mutex
	done bool
}

// IssuedEntry is the cert-issued entry for one certificate, the entry the
// CA hands its issuance log (ca.IssuanceLog, whose ca.IssuedEntry is this
// type).
type IssuedEntry struct {
	// Kind is KindCertIssued.
	Kind string

	// CertificateSHA256 is the SHA-256 digest of the certificate's DER.
	CertificateSHA256 [sha256.Size]byte

	// Serial is the certificate's serial number.
	Serial *big.Int

	// Profile is the name of the issuance profile, empty when the
	// issuance named none.
	Profile string

	// TenantID is the issuing tenant, empty for a tenantless issuance.
	TenantID string
}

// NewIssuanceLog returns the issuance log over client, whose calls are
// made under callCtx. A nil client or call context is refused: without the
// binding, an entry could reach the wrong tenant's log.
func NewIssuanceLog(client VlogClient, callCtx CallContext) (*IssuanceLog, error) {
	if client == nil {
		return nil, ErrNoVlogClient
	}
	if callCtx == nil {
		return nil, ErrNoCallContext
	}
	return &IssuanceLog{vlog: client, callCtx: callCtx, inits: map[string]*tenantInit{}}, nil
}

// issuedEntryWire is the JSON body of a cert-issued log entry.
type issuedEntryWire struct {
	Kind              string `json:"kind"`
	CertificateSHA256 string `json:"certificate_sha256"`
	Serial            string `json:"serial"`
	Profile           string `json:"profile,omitempty"`
	Tenant            string `json:"tenant,omitempty"`
}

// encodeIssuedEntry is the log entry body of e: a JSON object with the
// kind, the certificate's SHA-256 and the serial in lowercase hex, and the
// profile and tenant when set. It refuses an entry that is not a complete
// cert-issued entry.
func encodeIssuedEntry(e *IssuedEntry) ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil entry", ErrInvalidIssuedEntry)
	}
	if e.Kind != KindCertIssued {
		return nil, fmt.Errorf("%w: kind %q", ErrInvalidIssuedEntry, e.Kind)
	}
	if e.Serial == nil || e.Serial.Sign() < 0 {
		return nil, fmt.Errorf("%w: serial missing or negative", ErrInvalidIssuedEntry)
	}
	return json.Marshal(issuedEntryWire{
		Kind:              e.Kind,
		CertificateSHA256: hex.EncodeToString(e.CertificateSHA256[:]),
		Serial:            e.Serial.Text(16),
		Profile:           e.Profile,
		Tenant:            e.TenantID,
	})
}

// AppendIssued appends e's cert-issued entry. It returns an error, and the
// CA refuses the issuance, when the entry is invalid, the log cannot be
// created or the append is not confirmed.
func (l *IssuanceLog) AppendIssued(ctx context.Context, e *IssuedEntry) error {
	body, err := encodeIssuedEntry(e)
	if err != nil {
		return err
	}
	tenant := qrdbsdk.NormalizeTenantID(e.TenantID)
	if ctx, err = l.callCtx(ctx, tenant); err != nil {
		return fmt.Errorf("tlog: issuance log call context for tenant %q: %w", tenant, err)
	}
	if err := l.ensureLog(ctx, tenant); err != nil {
		return err
	}
	res, err := l.vlog.VlogAppend(ctx, &vlogwire.AppendRequest{Log: IssuanceLogName, Entries: [][]byte{body}})
	if err != nil {
		return fmt.Errorf("tlog: append to %s: %w", IssuanceLogName, err)
	}
	if res == nil || res.Count != 1 {
		return fmt.Errorf("tlog: append to %s not confirmed", IssuanceLogName)
	}
	return nil
}

// ensureLog creates the tenant's log once. A log that exists already, made by an
// earlier start or another node, is used as is; any other failure is
// returned and retried on the next append.
func (l *IssuanceLog) ensureLog(ctx context.Context, tenant string) error {
	l.mu.Lock()
	ti := l.inits[tenant]
	if ti == nil {
		ti = &tenantInit{}
		l.inits[tenant] = ti
	}
	l.mu.Unlock()
	ti.mu.Lock()
	defer ti.mu.Unlock()
	if ti.done {
		return nil
	}
	exists, err := l.logExists(ctx)
	if err != nil {
		return err
	}
	if !exists {
		if _, cerr := l.vlog.VlogCreate(ctx, &vlogwire.CreateRequest{Log: IssuanceLogName, Origin: IssuanceLogOrigin(tenant)}); cerr != nil {
			// Another node may have created it in between.
			if exists, err = l.logExists(ctx); err != nil || !exists {
				return fmt.Errorf("tlog: create %s: %w", IssuanceLogName, cerr)
			}
		}
	}
	ti.done = true
	return nil
}

func (l *IssuanceLog) logExists(ctx context.Context) (bool, error) {
	res, err := l.vlog.VlogList(ctx, &vlogwire.ListRequest{})
	if err != nil {
		return false, fmt.Errorf("tlog: list logs: %w", err)
	}
	if res == nil {
		return false, fmt.Errorf("tlog: list logs: no result")
	}
	return slices.Contains(res.Logs, IssuanceLogName), nil
}
