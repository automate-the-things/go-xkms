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

package appraisal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
)

// resultSegment holds the latest appraisal of each attestation key under a
// tenant's key prefix.
const resultSegment = "/result/"

// maxResultAttempts bounds the conditional-write retries of Record on an
// AtomicResultStore.
const maxResultAttempts = 4

var (
	// ErrResultsConfig is returned by NewResults without a store.
	ErrResultsConfig = errors.New("attestation results: a result store is required")

	// ErrResultContended reports that the latest result of an attestation
	// key changed under every conditional write attempt.
	ErrResultContended = errors.New("attestation results: the latest result kept changing; not recorded")
)

// ResultStore is the key-value store the attestation results are kept in.
type ResultStore interface {
	// Get reads a record; found is false when none is stored.
	Get(ctx context.Context, key string) (value []byte, found bool, err error)
	// Put writes a record.
	Put(ctx context.Context, key string, value []byte) error
	// Scan returns every record whose key starts with prefix.
	Scan(ctx context.Context, prefix string) (map[string][]byte, error)
}

// AtomicResultStore is a ResultStore with conditional writes. Record uses
// them, when the store offers them, so concurrent appraisals of one key
// never replace a newer verdict with an older one.
type AtomicResultStore interface {
	ResultStore
	// PutIfAbsent stores value only when key is absent.
	PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error)
	// CompareAndSwap replaces key's value with next only when it still
	// equals expected.
	CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error)
}

// ResultRecord is the latest appraisal of one attesting key.
type ResultRecord struct {
	// Subject is the hex SHA-256 of the attestation-key certificate (DER).
	Subject string `json:"subject"`
	// Result is the appraisal as the Appraiser returned it.
	Result AttestationResult `json:"result"`
	// QuoteClock is the TPM clock state of the appraised quote; a record
	// is never replaced by the appraisal of an older quote.
	QuoteClock QuoteClock `json:"quote_clock"`
}

// QuoteClock is the part of a quote's TPMS_CLOCK_INFO that orders quotes
// from one TPM. The TPM clock alone is not monotonic: it is saved to NV
// only now and then, so a non-orderly shutdown can wind it back. Each
// TPM reset increments ResetCount and each restart RestartCount, so quotes
// are ordered by (ResetCount, RestartCount, Clock).
type QuoteClock struct {
	ResetCount   uint32 `json:"reset_count,omitempty"`
	RestartCount uint32 `json:"restart_count,omitempty"`
	Clock        uint64 `json:"clock,omitempty"`
}

// Before reports whether c was taken before other on the same TPM.
func (c QuoteClock) Before(other QuoteClock) bool {
	if c.ResetCount != other.ResetCount {
		return c.ResetCount < other.ResetCount
	}
	if c.RestartCount != other.RestartCount {
		return c.RestartCount < other.RestartCount
	}
	return c.Clock < other.Clock
}

// Results are the attestation results the Verifier records: the latest
// appraisal of every attestation key, per tenant. They replace
// go-trusted-platform's attestation store and reporting cache. Moved from
// go-quicbaas pkg/service (AttestationResults).
type Results struct {
	store ResultStore
}

// NewResults returns the attestation results kept in store.
func NewResults(store ResultStore) (*Results, error) {
	if store == nil {
		return nil, ErrResultsConfig
	}
	return &Results{store: store}, nil
}

// AttestationSubject returns the subject an attestation key's results are
// recorded under: the hex SHA-256 of its leaf certificate, given as PEM or
// DER.
func AttestationSubject(akCertificate []byte) string {
	der := akCertificate
	if block, _ := pem.Decode(akCertificate); block != nil {
		der = block.Bytes
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// resultPrefix is the key prefix of tenant's results.
func resultPrefix(tenant string) (string, error) {
	if err := ValidateName(tenant); err != nil {
		return "", err
	}
	return tenant + resultSegment, nil
}

// Latest returns the latest result recorded for the tenant's attestation
// key whose certificate is akCertificate; found is false when none is
// recorded.
func (r *Results) Latest(ctx context.Context, tenant string, akCertificate []byte) (*ResultRecord, bool, error) {
	prefix, err := resultPrefix(tenant)
	if err != nil {
		return nil, false, err
	}
	data, found, err := r.store.Get(ctx, prefix+AttestationSubject(akCertificate))
	if err != nil || !found {
		return nil, false, err
	}
	var record ResultRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, false, fmt.Errorf("attestation results: decode stored record: %w", err)
	}
	return &record, true, nil
}

// List returns the latest result of every attestation key of the tenant,
// ordered by subject. Records that do not decode are left out.
func (r *Results) List(ctx context.Context, tenant string) ([]ResultRecord, error) {
	prefix, err := resultPrefix(tenant)
	if err != nil {
		return nil, err
	}
	records, err := r.store.Scan(ctx, prefix)
	if err != nil {
		return nil, err
	}
	out := make([]ResultRecord, 0, len(records))
	for _, data := range records {
		var record ResultRecord
		if err := json.Unmarshal(data, &record); err != nil {
			continue
		}
		out = append(out, record)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out, nil
}

// Record writes result as the latest of the tenant's attestation key in
// akCertificate, appraised from a quote taken at quoteClock. A stored
// result of a newer quote is kept: a replayed older quote is appraised but
// does not replace it. A result that could not be recorded is an error.
func (r *Results) Record(ctx context.Context, tenant string, akCertificate []byte, result *AttestationResult, quoteClock QuoteClock) error {
	if result == nil {
		return ErrNilRequest
	}
	prefix, err := resultPrefix(tenant)
	if err != nil {
		return err
	}
	subject := AttestationSubject(akCertificate)
	key := prefix + subject
	data, err := json.Marshal(ResultRecord{Subject: subject, Result: *result, QuoteClock: quoteClock})
	if err != nil {
		return err
	}
	atomic, isAtomic := r.store.(AtomicResultStore)
	for range maxResultAttempts {
		existing, found, err := r.store.Get(ctx, key)
		if err != nil {
			return err
		}
		if found {
			var record ResultRecord
			// A record that does not decode carries no clock to order by,
			// so it is replaced.
			if json.Unmarshal(existing, &record) == nil && quoteClock.Before(record.QuoteClock) {
				return nil
			}
		}
		if !isAtomic {
			return r.store.Put(ctx, key, data)
		}
		var stored bool
		if found {
			stored, err = atomic.CompareAndSwap(ctx, key, existing, data)
		} else {
			stored, err = atomic.PutIfAbsent(ctx, key, data)
		}
		if err != nil {
			return err
		}
		if stored {
			return nil
		}
	}
	return ErrResultContended
}
