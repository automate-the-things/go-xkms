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
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

// resultSegment holds the latest appraisal of each attestation key under a
// tenant's key prefix.
const resultSegment = "/result/"

// resultIDSegment holds every appraisal under its own identifier, under a
// tenant's key prefix. It never shares a prefix with resultSegment.
const resultIDSegment = "/result-id/"

// resultsEntityType is the DAO entity type of a stored result record.
const resultsEntityType = "attestation_results"

// maxResultAttempts bounds the conditional-write retries of Record on an
// AtomicResultStore.
const maxResultAttempts = 4

var (
	// ErrResultsConfig is returned by NewResults without a store, a nil
	// *DAOResultStore included.
	ErrResultsConfig = errors.New("attestation results: a result store is required")

	// ErrResultContended reports that the latest result of an attestation
	// key changed under every conditional write attempt.
	ErrResultContended = errors.New("attestation results: the latest result kept changing; not recorded")

	// ErrResultExists reports that a result is already kept under the
	// identifier: a kept result is never replaced.
	ErrResultExists = errors.New("attestation results: a result is already kept under this identifier")

	// ErrResultKeepNotAtomic reports that Keep was given a store without
	// conditional writes: it cannot keep a result without risking that a
	// second Keep of the identifier replaces it.
	ErrResultKeepNotAtomic = errors.New("attestation results: keeping a result needs a store with conditional writes")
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
	if s, ok := store.(*DAOResultStore); store == nil || ok && s == nil {
		return nil, ErrResultsConfig
	}
	return &Results{store: store}, nil
}

// AttestationSubject returns the subject an attestation key's results are
// recorded under: the hex SHA-256 of its leaf certificate's DER. Given DER,
// that is hashed as it is. Given PEM,
// the leaf is the first CERTIFICATE block, the one the appraisal verifies;
// blocks of any other type before it are passed over.
func AttestationSubject(akCertificate []byte) string {
	// A DER certificate is hashed as it is: its extensions may carry PEM
	// text, which is not the certificate the caller named.
	if _, err := x509.ParseCertificate(akCertificate); err == nil {
		return derSubject(akCertificate)
	}
	der := akCertificate
	for rest := akCertificate; ; {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			der = block.Bytes
			break
		}
		rest = next
	}
	return derSubject(der)
}

// derSubject is the subject of the leaf certificate whose DER is der.
func derSubject(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// resultPrefix is the key prefix of tenant's results.
func resultPrefix(tenant string) (string, error) {
	// The empty tenant is the system tenant, as at appraisal.
	tenant = scope.TenantName(tenant)
	if err := ValidateName(tenant); err != nil {
		return "", err
	}
	return tenant + resultSegment, nil
}

// checkResultFormat refuses a result format version that is not the one
// this code reads and writes.
func checkResultFormat(version int) error {
	if version != ResultFormatVersion {
		return fmt.Errorf("%w: %d, want %d", ErrUnsupportedResultFormat, version, ResultFormatVersion)
	}
	return nil
}

// exactMembers returns the members of the JSON object data by their exact
// names, and refuses an object that has another spelling of one of names.
// encoding/json matches a member to a struct field without regard to case,
// and the last match counts, so FORMAT_VERSION could stand in for
// format_version or override it. No writer of this format writes another
// spelling, so an object with one is ErrUnsupportedResultFormat.
func exactMembers(data []byte, names ...string) (map[string]json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, err
	}
	for member := range members {
		for _, name := range names {
			if member != name && strings.EqualFold(member, name) {
				return nil, fmt.Errorf("%w: member %q is not spelled %q", ErrUnsupportedResultFormat, member, name)
			}
		}
	}
	return members, nil
}

// refuseRepeated is an error when the JSON object data has one of names more
// than once. A map of the members holds only one value of a repeated name, so
// the others would go unseen. Data that is not an object has no members.
func refuseRepeated(data []byte, names ...string) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return err
	}
	seen := make(map[string]bool, len(names))
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		name, ok := token.(string)
		if !ok || !slices.Contains(names, name) {
			continue
		}
		if seen[name] {
			return fmt.Errorf("member %q is repeated", name)
		}
		seen[name] = true
	}
	return nil
}

// decodeResult is the one decoder of a stored result. It reads the format
// version before anything else, so a result of another version, 0 included,
// is ErrUnsupportedResultFormat whatever the rest of it looks like, and is
// never read as if it were current. The version counts under its exact
// member name only.
func decodeResult(data []byte) (*AttestationResult, error) {
	members, err := exactMembers(data, "format_version")
	if err != nil {
		return nil, err
	}
	version := 0
	if member, ok := members["format_version"]; ok {
		if err := json.Unmarshal(member, &version); err != nil {
			return nil, err
		}
	}
	if err := checkResultFormat(version); err != nil {
		return nil, err
	}
	var result AttestationResult
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// decodeQuoteClock reads the clock of a stored ResultRecord and nothing else
// of it. The clock is a member of the record, outside the versioned result.
func decodeQuoteClock(data []byte) (QuoteClock, error) {
	members, err := exactMembers(data, "quote_clock")
	if err != nil {
		return QuoteClock{}, err
	}
	return quoteClockMember(data, members)
}

// quoteClockMember reads the clock from the stored ResultRecord data, whose
// members are members. A clock, or a counter of it, that is left out is zero,
// as QuoteClock writes it. One that is an explicit null is not: it cannot be
// read, and neither can a clock with another spelling of a counter. One that
// is repeated cannot be read either, whatever its values are: which of them
// counts would depend on their order.
func quoteClockMember(data []byte, members map[string]json.RawMessage) (QuoteClock, error) {
	stored, ok := members["quote_clock"]
	if !ok {
		return QuoteClock{}, nil
	}
	if err := refuseRepeated(data, "quote_clock"); err != nil {
		return QuoteClock{}, err
	}
	if isNull(stored) {
		return QuoteClock{}, errors.New("quote_clock is null")
	}
	names := []string{"reset_count", "restart_count", "clock"}
	counters, err := exactMembers(stored, names...)
	if err != nil {
		return QuoteClock{}, err
	}
	if err := refuseRepeated(stored, names...); err != nil {
		return QuoteClock{}, fmt.Errorf("quote_clock: %w", err)
	}
	for _, name := range names {
		if isNull(counters[name]) {
			return QuoteClock{}, fmt.Errorf("quote_clock: %s is null", name)
		}
	}
	var clock QuoteClock
	if err := json.Unmarshal(stored, &clock); err != nil {
		return QuoteClock{}, err
	}
	return clock, nil
}

// isNull reports whether member is an explicit JSON null, which
// encoding/json would read as the zero value.
func isNull(member json.RawMessage) bool {
	return bytes.Equal(member, []byte("null"))
}

// decodeRecord decodes a stored ResultRecord. Its result goes through
// decodeResult first: a record of another version is refused as such,
// whatever its subject and its clock look like.
func decodeRecord(data []byte) (*ResultRecord, error) {
	members, err := exactMembers(data, "subject", "result", "quote_clock")
	if err != nil {
		return nil, err
	}
	result, err := decodeResult(members["result"])
	if err != nil {
		return nil, err
	}
	clock, err := quoteClockMember(data, members)
	if err != nil {
		return nil, err
	}
	record := &ResultRecord{Result: *result, QuoteClock: clock}
	if subject, ok := members["subject"]; ok {
		if err := json.Unmarshal(subject, &record.Subject); err != nil {
			return nil, err
		}
	}
	return record, nil
}

// Latest returns the latest result recorded for the tenant's attestation
// key whose certificate is akCertificate; found is false when none is
// recorded. A record of another format version is
// ErrUnsupportedResultFormat.
func (r *Results) Latest(ctx context.Context, tenant string, akCertificate []byte) (*ResultRecord, bool, error) {
	prefix, err := resultPrefix(tenant)
	if err != nil {
		return nil, false, err
	}
	data, found, err := r.store.Get(ctx, prefix+AttestationSubject(akCertificate))
	if err != nil || !found {
		return nil, false, err
	}
	record, err := decodeRecord(data)
	if err != nil {
		return nil, false, fmt.Errorf("attestation results: decode stored record: %w", err)
	}
	return record, true, nil
}

// List returns the latest result of every attestation key of the tenant,
// ordered by subject. Records that do not decode, those of another format
// version among them, are left out.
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
		record, err := decodeRecord(data)
		if err != nil {
			continue
		}
		out = append(out, *record)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out, nil
}

// Record writes result as the latest of the tenant's attestation key in
// akCertificate, appraised from a quote taken at quoteClock. A stored
// result of a newer quote is kept, also one of another format version: a
// replayed older quote is appraised but does not replace it. A result that
// could not be recorded is an error, and one of another format version is
// ErrUnsupportedResultFormat.
func (r *Results) Record(ctx context.Context, tenant string, akCertificate []byte, result *AttestationResult, quoteClock QuoteClock) error {
	return r.recordSubject(ctx, tenant, AttestationSubject(akCertificate), result, quoteClock)
}

// recordSubject is Record for the attestation key whose subject is
// subject. The appraisal records under the subject of the leaf DER it
// verified, so the leaf is never read as PEM a second time.
//
// The clock of the stored record is read apart from its result, so a record
// orders the same whether or not this code can read the result in it: one of
// another format version is replaced by the appraisal of a quote that is not
// older, and kept against an older one. Replacing it whatever its clock says
// would let an older passing appraisal take the place of a newer failing one
// after a format change. Until a quote that is not older is recorded, Latest
// refuses the kept record and List leaves it out. A record whose clock cannot
// be read orders nothing and is replaced.
func (r *Results) recordSubject(ctx context.Context, tenant, subject string, result *AttestationResult, quoteClock QuoteClock) error {
	if result == nil {
		return ErrNilRequest
	}
	if err := checkResultFormat(result.FormatVersion); err != nil {
		return err
	}
	prefix, err := resultPrefix(tenant)
	if err != nil {
		return err
	}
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
			if kept, err := decodeQuoteClock(existing); err == nil && quoteClock.Before(kept) {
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

// resultIDKey is the key tenant's result id is kept under.
func resultIDKey(tenant, id string) (string, error) {
	// The empty tenant is the system tenant, as at appraisal: a result kept
	// for "" is read back with "".
	tenant = scope.TenantName(tenant)
	if err := ValidateName(tenant); err != nil {
		return "", err
	}
	if err := ValidateName(id); err != nil {
		return "", err
	}
	return tenant + resultIDSegment + id, nil
}

// keeps reports whether Keep can keep a result: its store has the
// conditional writes a kept result needs.
func (r *Results) keeps() bool {
	_, ok := r.atomicStore()
	return ok
}

// atomicStore returns the store with its conditional writes, and false when
// it has none: a DAOResultStore always has the methods, but not always a
// datastore client that can serve them.
func (r *Results) atomicStore() (AtomicResultStore, bool) {
	if s, ok := r.store.(*DAOResultStore); ok && s.unguarded {
		return nil, false
	}
	atomic, ok := r.store.(AtomicResultStore)
	return atomic, ok
}

// Keep stores result under its own identifier, result.ID, for the tenant.
// Unlike Record it keeps every result, not the latest per attestation key:
// an audit record or a relying party reads back the exact result a decision
// used. A kept result is never replaced: an identifier already kept is
// ErrResultExists. A result of another format version is
// ErrUnsupportedResultFormat.
func (r *Results) Keep(ctx context.Context, tenant string, result *AttestationResult) error {
	if result == nil {
		return ErrNilRequest
	}
	if err := checkResultFormat(result.FormatVersion); err != nil {
		return err
	}
	key, err := resultIDKey(tenant, result.ID)
	if err != nil {
		return err
	}
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	// Only an atomic insert keeps the promise that a kept result is never
	// replaced: a read then a write lets two Keeps of one identifier both
	// succeed.
	atomic, ok := r.atomicStore()
	if !ok {
		return ErrResultKeepNotAtomic
	}
	stored, err := atomic.PutIfAbsent(ctx, key, data)
	if err != nil {
		return err
	}
	if !stored {
		return ErrResultExists
	}
	return nil
}

// Get returns the tenant's result kept under id; found is false when none
// is kept. A result of another format version is ErrUnsupportedResultFormat.
func (r *Results) Get(ctx context.Context, tenant, id string) (*AttestationResult, bool, error) {
	key, err := resultIDKey(tenant, id)
	if err != nil {
		return nil, false, err
	}
	data, found, err := r.store.Get(ctx, key)
	if err != nil || !found {
		return nil, false, err
	}
	result, err := decodeResult(data)
	if err != nil {
		return nil, false, fmt.Errorf("attestation results: decode kept result: %w", err)
	}
	return result, true, nil
}

// LayerResultID is the identifier a layer result of an appraisal is kept
// under: <appraisal identifier>.<layer>, the signed result's jti.
func LayerResultID(appraisalID, layer string) string {
	return appraisalID + "." + layer
}

// GetLayer returns the tenant's result kept for one layer of the appraisal
// appraisalID, such as the signed vm layer of a vTPM appraisal: a key
// release or an audit record names the appraisal identifier, and reads back
// each layer it signed from it. found is false when no such layer is kept.
//
// A layer is read from the record kept under its own identifier
// (LayerResultID), as a vTPM appraisal keeps its vm layer, or else from the
// record of the whole appraisal, kept under appraisalID, as the Appraiser
// keeps a quote appraisal with its hardware and boot layers. Either way the
// result is that record with Results narrowed to the one layer's signed
// result, the one whose jti is the layer's identifier.
//
// A layer result is one signed token (docs/SPEC.md attestation-results), so
// a record without the token of the layer does not hold the layer, whatever
// name it is kept under. That is no error: an appraisal's own identifier may
// have the form of a layer's, and its record is sound. Such a record says
// nothing of the appraisal asked for either, so the record of the whole
// appraisal is still looked at.
func (r *Results) GetLayer(ctx context.Context, tenant, appraisalID, layer string) (*AttestationResult, bool, error) {
	if err := ValidateName(appraisalID); err != nil {
		return nil, false, err
	}
	if err := ValidateName(layer); err != nil {
		return nil, false, err
	}
	id := LayerResultID(appraisalID, layer)
	// A layer key longer than a stored name was never kept on its own:
	// the layer, if signed, is inside the whole-appraisal record.
	if ValidateName(id) == nil {
		kept, found, err := r.Get(ctx, tenant, id)
		if err != nil {
			return nil, false, err
		}
		if found {
			if out, ok := narrowToLayer(kept, id); ok {
				return out, true, nil
			}
		}
	}
	whole, found, err := r.Get(ctx, tenant, appraisalID)
	if err != nil || !found {
		return nil, false, err
	}
	out, ok := narrowToLayer(whole, id)
	return out, ok, nil
}

// narrowToLayer returns record with Results narrowed to the signed result
// whose jti is id, and false when record holds no such result.
func narrowToLayer(record *AttestationResult, id string) (*AttestationResult, bool) {
	for _, token := range record.Results {
		if signedResultClaims(token) == id {
			out := *record
			out.Results = []string{token}
			return &out, true
		}
	}
	return nil, false
}

// signedResultClaims reads the jti of a signed layer result (a compact JWS)
// without verifying the signature: it only picks a layer out of a record
// this store kept, and the reader verifies the token it is handed. The jti
// counts under its exact member name only: a payload with another spelling
// of it, beside the exact one too, has none, and neither has one that repeats
// it or a token that does not decode.
func signedResultClaims(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	members, err := exactMembers(payload, "jti")
	if err != nil {
		return ""
	}
	if refuseRepeated(payload, "jti") != nil {
		return ""
	}
	id := ""
	if json.Unmarshal(members["jti"], &id) != nil {
		return ""
	}
	return id
}

// resultEntity is the DAO entity of one stored result record.
type resultEntity struct {
	ID    uint64 `json:"id"`
	Key   string `json:"key"`
	Value []byte `json:"value"`
}

// EntityID returns the entity ID.
func (e *resultEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity ID.
func (e *resultEntity) SetEntityID(id uint64) { e.ID = id }

// DAOResultStore is the ResultStore of a composition: result records kept
// through go-qrdb DAOs in the DatabaseName database, next to the
// endorsements and reference values.
type DAOResultStore struct {
	records qrdbsdk.GenericDAO[*resultEntity]

	// unguarded reports that the datastore client lacks a guarded write, so
	// PutIfAbsent or CompareAndSwap would fail on every call.
	unguarded bool
}

// guardedWriteProbeTimeout bounds the questions NewDAOResultStore asks its
// datastore, both together.
const guardedWriteProbeTimeout = 2 * time.Second

// guardedWriteProbeKey is the key the swap of that question names. No record
// is stored under it: every key of a DAO starts with its entity type.
const guardedWriteProbeKey = "/guarded-write-probe"

// NewDAOResultStore opens the result-record DAO on daos. DatabaseName must
// already be ensured on it. It asks the datastore whether its client has the
// guarded writes of an AtomicResultStore, the insert a kept result needs and
// the swap, so NewAppraiser refuses a store over one that lacks either
// (ErrResultKeepNotAtomic). A datastore that does not answer within
// guardedWriteProbeTimeout is not refused.
func NewDAOResultStore(daos *qrdbsdk.DAOFactory) (*DAOResultStore, error) {
	if daos == nil {
		return nil, &ConfigError{Field: "DAOs", Reason: "is required"}
	}
	records, err := dao.New(daos, DatabaseName, resultsEntityType, func() *resultEntity { return &resultEntity{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Key")))
	if err != nil {
		return nil, &ConfigError{Field: "DAOs", Reason: "cannot open the " + resultsEntityType + " DAO", Cause: err}
	}
	return &DAOResultStore{records: records, unguarded: lacksGuardedWrites(daos.KVStoreForPartition(DatabaseName, 0))}, nil
}

// lacksGuardedWrites reports whether store cannot insert a record only where
// none is, or cannot swap one. A store of the SDK has both methods whatever
// its client can do, and nothing but a call tells: it answers that its client
// has none before it looks at the context or the key. So each write is asked
// on a context that has already ended, which reaches no storage in a store
// that honours it, and neither can store anything in one that does not:
//
//   - The swap names a record that is not there, and would replace a value
//     with itself.
//   - The insert names no key, and is asked only of a store that refused the
//     swap for the ended context. A store that runs a call regardless may put
//     a prefix before the key and keep the record; its methods are taken at
//     their word.
//
// Only the answer that the write is unsupported counts. A datastore that
// cannot answer now (sealed, without a leader, blocked) may have both, and
// fails the write itself if not.
func lacksGuardedWrites(store qrdbsdk.KVStore) bool {
	atomic, ok := store.(qrdbsdk.AtomicKVStore)
	if !ok {
		return true
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	probe := []byte("{}")
	err := askWithin(guardedWriteProbeTimeout, func() error {
		_, err := atomic.CompareAndSwap(ended, guardedWriteProbeKey, probe, probe)
		if errors.Is(err, context.Canceled) {
			_, err = atomic.PutIfAbsent(ended, "", probe)
		}
		return err
	})
	return errors.Is(err, qrdbsdk.ErrKVAtomicWriteUnsupported)
}

// askWithin returns the answer of ask, or context.DeadlineExceeded when it
// gives none within limit. An ask that blocks is left behind and ends when
// its store lets go of it, so it must not be able to write.
func askWithin(limit time.Duration, ask func() error) error {
	answer := make(chan error, 1)
	go func() { answer <- ask() }()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case err := <-answer:
		return err
	case <-timer.C:
		return context.DeadlineExceeded
	}
}

// Get reads the record under key.
func (s *DAOResultStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
	stored, err := s.records.GetByNaturalKey(ctx, key)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, &StoreError{Op: "get", Key: key, Err: err}
	}
	return stored.Value, true, nil
}

// Put writes value under key, replacing any record there.
func (s *DAOResultStore) Put(ctx context.Context, key string, value []byte) error {
	if err := s.records.Save(ctx, &resultEntity{Key: key, Value: value}); err != nil {
		return &StoreError{Op: "put", Key: key, Err: err}
	}
	return nil
}

// PutIfAbsent stores value under key only when no record is there,
// reporting whether this call stored it. The check and the write are one
// guarded store operation.
func (s *DAOResultStore) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	stored, err := s.records.SaveIfAbsent(ctx, &resultEntity{Key: key, Value: value})
	if err != nil {
		return false, &StoreError{Op: "put-if-absent", Key: key, Err: err}
	}
	return stored, nil
}

// CompareAndSwap replaces the record under key with next only while it
// still holds expected, reporting whether this call replaced it. The
// comparison and the write are one guarded store operation.
func (s *DAOResultStore) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	current, err := s.records.GetByNaturalKey(ctx, key)
	if qrdbsdk.IsDAONotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, &StoreError{Op: "compare-and-swap", Key: key, Err: err}
	}
	if !bytes.Equal(current.Value, expected) {
		return false, nil
	}
	swapped, err := s.records.CompareAndSwap(ctx, current, &resultEntity{ID: current.ID, Key: key, Value: next})
	if err != nil {
		return false, &StoreError{Op: "compare-and-swap", Key: key, Err: err}
	}
	return swapped, nil
}

// Scan returns every record whose key starts with prefix.
func (s *DAOResultStore) Scan(ctx context.Context, prefix string) (map[string][]byte, error) {
	out := make(map[string][]byte)
	query := qrdbsdk.PageQuery{Page: 1, PageSize: listPageSize}
	err := s.records.ForEachPage(ctx, query, func(page qrdbsdk.PageResult[*resultEntity]) error {
		for _, e := range page.Entities {
			if strings.HasPrefix(e.Key, prefix) {
				out[e.Key] = e.Value
			}
		}
		return nil
	})
	if err != nil {
		return nil, &StoreError{Op: "scan", Key: prefix, Err: err}
	}
	return out, nil
}
