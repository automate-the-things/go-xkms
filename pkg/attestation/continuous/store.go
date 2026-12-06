package continuous

import (
	"context"
	"errors"
	"fmt"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

const (
	// verdictFeature scopes verdict keys per tenant.
	verdictFeature = "attestation-verdicts"

	// verdictEntityType is the verdict DAO's entity type in
	// appraisal.DatabaseName.
	verdictEntityType = "attestation_verdicts"

	// maxDeviceIDLen bounds a device ID.
	maxDeviceIDLen = 253
)

// StoreConfig configures a Store.
type StoreConfig struct {
	// DAOs is the qrdb DAO factory the store persists through;
	// appraisal.DatabaseName must already be ensured on it. Required.
	DAOs *qrdbsdk.DAOFactory
}

// Store persists verdicts per tenant and device.
type Store struct {
	// records holds every verdict and each device's head. SaveVerdict
	// claims a sequence with SaveIfAbsent and advances the head by
	// CompareAndSwap, so stores in any number of processes over one
	// datastore keep every verdict without a lock of their own.
	records verdictRecords
}

// verdictRecords is the narrow DAO seam the store reads and writes
// through: every read is one record by its natural key, so a read's cost
// is bounded by the number of keys it names, never by a device's history.
type verdictRecords interface {
	SaveIfAbsent(ctx context.Context, e *verdictEntity) (bool, error)
	CompareAndSwap(ctx context.Context, expected, next *verdictEntity) (bool, error)
	GetByNaturalKey(ctx context.Context, key string) (*verdictEntity, error)
}

type verdictEntity struct {
	ID  uint64 `json:"id"`
	Key string `json:"key"`
	// Device is the tenant-scoped device prefix; indexed so a read
	// selects one device's verdicts without a collection scan.
	Device  string  `json:"device" index:"true"`
	Verdict Verdict `json:"verdict"`
	// Seq is the verdict's 1-based position in the device's history; on
	// the device's head record it is the sequence of the newest appraisal
	// (latest At), and Verdict holds a copy of that verdict.
	Seq uint64 `json:"seq"`
	// Count is the number of verdicts appended for the device, apart from
	// which one is newest; set on the head record only.
	Count uint64 `json:"count,omitempty"`
}

// headKey is the natural key of a device's head record, which carries the
// device's verdict count and latest sequence.
func headKey(prefix string) string { return prefix + "head" }

// verdictKey is the natural key of a device's seq-th verdict.
func verdictKey(prefix string, seq uint64) string { return fmt.Sprintf("%sv%020d", prefix, seq) }

// isNotFound reports whether err is the DAO's "no entity under this key".
func isNotFound(err error) bool {
	var byValue qrdbsdk.DAONotFoundError
	var byPointer *qrdbsdk.DAONotFoundError
	return errors.As(err, &byValue) || errors.As(err, &byPointer) || qrdbsdk.IsNotFound(err)
}

// EntityID returns the entity ID.
func (e *verdictEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity ID.
func (e *verdictEntity) SetEntityID(id uint64) { e.ID = id }

// NewStore opens the verdict collection on cfg.DAOs.
func NewStore(cfg StoreConfig) (*Store, error) {
	if cfg.DAOs == nil {
		return nil, &ConfigError{Field: "DAOs", Reason: "is required"}
	}
	newEntity := func() *verdictEntity { return &verdictEntity{} }
	records, err := dao.New(cfg.DAOs, appraisal.DatabaseName, verdictEntityType, newEntity,
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Key")))
	if err != nil {
		return nil, &ConfigError{Field: "DAOs", Reason: "cannot open the verdict DAO", Cause: err}
	}
	return &Store{records: records}, nil
}

// SaveVerdict stores v under its tenant and device. Every verdict is kept;
// none replaces an earlier one.
func (s *Store) SaveVerdict(ctx context.Context, v Verdict) error {
	if v.At.IsZero() {
		return &InputError{Field: "verdict time", Cause: errors.New("is zero")}
	}
	prefix, err := devicePrefix(v.Tenant, v.DeviceID)
	if err != nil {
		return err
	}
	head, found, err := s.readHead(ctx, prefix)
	if err != nil {
		return err
	}
	if !found {
		// The head exists before the device's first record, so a reader
		// that finds no head knows the device has no verdicts, and one
		// that finds it folds in any record its update missed.
		if _, err := s.records.SaveIfAbsent(ctx, head); err != nil {
			return &StoreError{Op: "save", Key: headKey(prefix), Err: err}
		}
	}
	stored, err := s.claimSequence(ctx, prefix, head.Count+1, v)
	if err != nil {
		return err
	}
	if err := s.advanceHead(ctx, prefix, stored.Seq, stored); err != nil {
		// The record is written and every read folds it in past the head,
		// so the verdict is part of the history: Stored says so.
		return &StoreError{Op: "advance head", Key: headKey(prefix), Err: err, Stored: true}
	}
	return nil
}

// maxSequenceAttempts bounds the retries of the head's compare-and-swap; each
// lost attempt means another writer moved the head.
const maxSequenceAttempts = 64

// maxClaimAttempts bounds the probe for a free verdict sequence; each lost
// claim means another writer stored a verdict on the device during this save,
// so a save fails only after that many verdicts by other writers land first.
const maxClaimAttempts = 1024

// claimSequence stores v under a free sequence from seq on and returns
// it, re-reading the head after each lost claim. The verdict write
// is the claim: SaveIfAbsent stores it only
// when no verdict holds the sequence, so two stores over one datastore
// never overwrite each other's verdict. The verdict is written before the
// head that names it, so a reader never follows the head to a missing
// verdict; a claim whose head write was lost is skipped by the next probe.
func (s *Store) claimSequence(ctx context.Context, prefix string, seq uint64, v Verdict) (*verdictEntity, error) {
	for range maxClaimAttempts {
		key := verdictKey(prefix, seq)
		record := &verdictEntity{Key: key, Device: prefix, Verdict: v, Seq: seq}
		stored, err := s.records.SaveIfAbsent(ctx, record)
		if err != nil {
			return nil, &StoreError{Op: "save", Key: key, Err: err}
		}
		if stored {
			return record, nil
		}
		// seq is taken: by a writer whose head update is still to come or
		// failed. Advance the head over the stored run past it, so a failed
		// head update never blocks later saves, then probe after the head.
		head, err := s.reconcileHead(ctx, prefix, seq)
		if err != nil {
			return nil, err
		}
		seq = max(seq+1, head.Count+1)
	}
	return nil, &StoreError{Op: "save", Key: verdictKey(prefix, seq),
		Err: fmt.Errorf("no free verdict sequence in %d attempts", maxClaimAttempts)}
}

// reconcileHead advances the device's head over the stored run that starts
// at the occupied sequence seq and returns the head read afterwards. Every
// sequence below a stored one is stored too, since each writer claims the
// first free sequence after the head, so the run keeps verdict order.
func (s *Store) reconcileHead(ctx context.Context, prefix string, seq uint64) (*verdictEntity, error) {
	key := headKey(prefix)
	for range maxSequenceAttempts {
		old, found, err := s.readHead(ctx, prefix)
		if err != nil {
			return nil, err
		}
		if old.Count >= seq {
			return old, nil
		}
		next, _, err := s.fold(ctx, prefix, old, 0, nil)
		if err != nil {
			return nil, err
		}
		swapped, err := s.swapHead(ctx, old, next, found)
		if err != nil {
			return nil, &StoreError{Op: "save", Key: key, Err: err}
		}
		if swapped {
			return next, nil
		}
	}
	return nil, &StoreError{Op: "save", Key: key,
		Err: fmt.Errorf("head not advanced in %d attempts", maxSequenceAttempts)}
}

// fold returns head advanced over the records stored past it: through
// sequence upto, or, when upto is zero, every record up to the first gap.
// known, when not nil, is a record the caller holds and is used instead of
// reading it. The returned verdicts are those of the folded records in
// sequence order. fold writes nothing; readers use it to see verdicts whose
// head update failed.
func (s *Store) fold(ctx context.Context, prefix string, head *verdictEntity, upto uint64, known *verdictEntity) (*verdictEntity, []Verdict, error) {
	next := *head
	var folded []Verdict
	for seq := head.Count + 1; upto == 0 || seq <= upto; seq++ {
		record := known
		if record == nil || record.Seq != seq {
			key := verdictKey(prefix, seq)
			var err error
			record, err = s.records.GetByNaturalKey(ctx, key)
			if err != nil {
				if upto == 0 && isNotFound(err) {
					break
				}
				return nil, nil, &StoreError{Op: "read", Key: key, Err: err}
			}
		}
		folded = append(folded, record.Verdict)
		next.Count = seq
		// The latest verdict is the newest appraisal, not the last write:
		// a slow writer may store an older appraisal after a newer one. On
		// a tie the later sequence wins.
		if next.Seq == 0 || !record.Verdict.At.Before(next.Verdict.At) {
			next.Seq, next.Verdict = seq, record.Verdict
		}
	}
	return &next, folded, nil
}

// swapHead replaces old with next, or creates next when no head was found.
func (s *Store) swapHead(ctx context.Context, old, next *verdictEntity, found bool) (bool, error) {
	if found {
		return s.records.CompareAndSwap(ctx, old, next)
	}
	return s.records.SaveIfAbsent(ctx, next)
}

// advanceHead moves the device's head to seq unless it is already at or
// past it, by compare-and-swap, so the head never goes backwards and every
// sequence at or below it names a stored verdict.
func (s *Store) advanceHead(ctx context.Context, prefix string, seq uint64, known *verdictEntity) error {
	key := headKey(prefix)
	for range maxSequenceAttempts {
		old, found, err := s.readHead(ctx, prefix)
		if err != nil {
			return err
		}
		if old.Count >= seq {
			return nil
		}
		next, _, err := s.fold(ctx, prefix, old, seq, known)
		if err != nil {
			return err
		}
		swapped, err := s.swapHead(ctx, old, next, found)
		if err != nil {
			return &StoreError{Op: "save", Key: key, Err: err}
		}
		if swapped {
			return nil
		}
	}
	return &StoreError{Op: "save", Key: key,
		Err: fmt.Errorf("head not advanced in %d attempts", maxSequenceAttempts)}
}

// readHead returns the device's head record and whether it is stored; an
// absent head is a zero-count record under the head key.
func (s *Store) readHead(ctx context.Context, prefix string) (*verdictEntity, bool, error) {
	key := headKey(prefix)
	head, err := s.records.GetByNaturalKey(ctx, key)
	if err != nil {
		if isNotFound(err) {
			return &verdictEntity{Key: key}, false, nil
		}
		return nil, false, &StoreError{Op: "read", Key: key, Err: err}
	}
	return head, true, nil
}

// readRange reads the verdicts with sequences first..last inclusive, one
// record per sequence, in sequence (save) order.
func (s *Store) readRange(ctx context.Context, prefix string, first, last uint64) ([]Verdict, error) {
	verdicts := make([]Verdict, 0, last-first+1)
	for seq := first; seq <= last; seq++ {
		key := verdictKey(prefix, seq)
		e, err := s.records.GetByNaturalKey(ctx, key)
		if err != nil {
			return nil, &StoreError{Op: "read", Key: key, Err: err}
		}
		verdicts = append(verdicts, e.Verdict)
	}
	return verdicts, nil
}

// ListVerdicts returns the device's whole history in save order, which is
// oldest first: each verdict is saved as it is made. It reads one record per
// verdict; a caller serving a request pages with ListVerdictsPage instead.
func (s *Store) ListVerdicts(ctx context.Context, tenant, deviceID string) ([]Verdict, error) {
	prefix, err := devicePrefix(tenant, deviceID)
	if err != nil {
		return nil, err
	}
	// Every key read is under this tenant's device prefix; no other
	// tenant's or device's history is read.
	head, found, err := s.readHead(ctx, prefix)
	if err != nil {
		return nil, err
	}
	if !found {
		return []Verdict{}, nil
	}
	verdicts := []Verdict{}
	if head.Count > 0 {
		if verdicts, err = s.readRange(ctx, prefix, 1, head.Count); err != nil {
			return nil, err
		}
	}
	// Records whose head update failed are part of the history.
	_, folded, err := s.fold(ctx, prefix, head, 0, nil)
	if err != nil {
		return nil, err
	}
	return append(verdicts, folded...), nil
}

// DefaultVerdictPageSize is the page size of a history request that names
// none; MaxVerdictPageSize caps the page a request may ask for, so one
// response stays well inside a transport's default 4 MiB message limit
// however long a device's history grows.
const (
	DefaultVerdictPageSize = 100
	MaxVerdictPageSize     = 500
)

// VerdictPage is one page of a device's verdicts, oldest first, with the
// number of verdicts in the whole history.
type VerdictPage struct {
	Verdicts []Verdict
	Total    int
}

// ListVerdictsPage returns at most limit of the device's verdicts, oldest
// first, starting at offset. A zero limit means DefaultVerdictPageSize and
// a limit above MaxVerdictPageSize is capped to it; a negative offset or
// limit is an *InputError. An offset past the end returns an empty page.
func (s *Store) ListVerdictsPage(ctx context.Context, tenant, deviceID string, offset, limit int) (VerdictPage, error) {
	if offset < 0 {
		return VerdictPage{}, &InputError{Field: "offset", Cause: errors.New("is negative")}
	}
	if limit < 0 {
		return VerdictPage{}, &InputError{Field: "limit", Cause: errors.New("is negative")}
	}
	if limit == 0 {
		limit = DefaultVerdictPageSize
	}
	limit = min(limit, MaxVerdictPageSize)
	prefix, err := devicePrefix(tenant, deviceID)
	if err != nil {
		return VerdictPage{}, err
	}
	head, found, err := s.readHead(ctx, prefix)
	if err != nil {
		return VerdictPage{}, err
	}
	page := VerdictPage{Verdicts: []Verdict{}}
	if !found {
		return page, nil
	}
	first := uint64(offset) + 1
	last := uint64(offset) + uint64(limit)
	// Only a page that reaches the head's end looks past it, for records
	// whose head update failed; an earlier page reads its records only.
	var folded []Verdict
	total := head.Count
	if last >= head.Count {
		next, extra, err := s.fold(ctx, prefix, head, 0, nil)
		if err != nil {
			return VerdictPage{}, err
		}
		folded, total = extra, next.Count
	}
	page.Total = int(total)
	if first > total {
		return page, nil
	}
	last = min(last, total)
	if first <= head.Count {
		if page.Verdicts, err = s.readRange(ctx, prefix, first, min(last, head.Count)); err != nil {
			return VerdictPage{}, err
		}
	}
	if last > head.Count {
		from := max(first, head.Count+1) - head.Count - 1
		page.Verdicts = append(page.Verdicts, folded[from:last-head.Count]...)
	}
	return page, nil
}

// LatestVerdict returns the device's newest verdict, or a
// *VerdictNotFoundError when it has none.
func (s *Store) LatestVerdict(ctx context.Context, tenant, deviceID string) (*Verdict, error) {
	prefix, err := devicePrefix(tenant, deviceID)
	if err != nil {
		return nil, err
	}
	head, found, err := s.readHead(ctx, prefix)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, &VerdictNotFoundError{Tenant: tenant, DeviceID: deviceID}
	}
	// The head holds a copy of its newest verdict; fold in any record
	// whose head update failed.
	next, _, err := s.fold(ctx, prefix, head, 0, nil)
	if err != nil {
		return nil, err
	}
	if next.Seq == 0 {
		return nil, &VerdictNotFoundError{Tenant: tenant, DeviceID: deviceID}
	}
	latest := next.Verdict
	return &latest, nil
}

// devicePrefix returns the key prefix of one device's verdicts.
func devicePrefix(tenant, deviceID string) (string, error) {
	if err := validateDeviceID(deviceID); err != nil {
		return "", err
	}
	if tenant == "" {
		return "", &InputError{Field: "tenant", Cause: errors.New("is empty")}
	}
	prefix, err := scope.SharedPrefix(tenant, verdictFeature)
	if err != nil {
		return "", &InputError{Field: "tenant", Cause: err}
	}
	return prefix + deviceID + "/", nil
}

// validateDeviceID accepts a non-empty printable ID without a slash.
func validateDeviceID(deviceID string) error {
	if deviceID == "" || len(deviceID) > maxDeviceIDLen {
		return &InputError{Field: "device ID", Cause: fmt.Errorf("length must be 1 to %d", maxDeviceIDLen)}
	}
	for _, r := range deviceID {
		if r == '/' || r < 0x21 || r == 0x7f {
			return &InputError{Field: "device ID", Cause: fmt.Errorf("character %q is not allowed", r)}
		}
	}
	return nil
}
