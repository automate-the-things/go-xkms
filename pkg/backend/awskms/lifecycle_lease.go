//go:build awskms

package awskms

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// A key's alias and metadata are shared by every node that points at the
// same KMS account and key store. The process-wide CN mutex serializes only
// the Backends of one process; the lifecycle lease below serializes the
// nodes. It is a record in the shared KeyStorage, taken with PutIfAbsent and
// released with CompareAndDelete on the exact value written, so a release
// never removes another holder's lease. A lease names its expiry: a node that
// stopped while holding one blocks the CN only until then, and a holder
// checks that the lease is still its own before each alias or metadata
// removal, so one paused past its expiry refuses instead of removing what the
// next holder created.

const lifecycleLeasePrefix = "awskms/lifecycle/"

var (
	defaultLifecycleLeaseTTL  = 2 * time.Minute
	defaultLifecycleLeaseWait = time.Minute
	lifecycleLeasePoll        = 20 * time.Millisecond
)

// errLifecycleBusy is returned when another node holds a CN's lifecycle
// lease for longer than the backend waits for it.
var errLifecycleBusy = errors.New("awskms: key lifecycle is held by another node")

// errLifecycleLeaseLost is returned when a lifecycle lease expired and was
// taken over before the holder's next alias or metadata change.
var errLifecycleLeaseLost = errors.New("awskms: key lifecycle lease lost")

type lifecycleLeaseRecord struct {
	Holder  string `json:"holder"`
	Expires int64  `json:"expires_unix_nano"`
}

// cnLockTable is a set of per-CN mutexes. One table is shared by every
// Backend in a process (cnLocks).
type cnLockTable struct {
	mu sync.Mutex
	m  map[string]*cnLock
}

func newCNLockTable() *cnLockTable { return &cnLockTable{m: map[string]*cnLock{}} }

func (t *cnLockTable) lock(cn string) func() {
	t.mu.Lock()
	l, ok := t.m[cn]
	if !ok {
		l = &cnLock{}
		t.m[cn] = l
	}
	l.refs++
	t.mu.Unlock()

	l.Lock()
	return func() {
		l.Unlock()
		t.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(t.m, cn)
		}
		t.mu.Unlock()
	}
}

// lifecycleLease is a held CN lifecycle lock: the process mutex and, when
// the key store can run guarded writes, the shared lease record.
type lifecycleLease struct {
	store   storage.Backend
	deleter storage.CompareAndDeleter
	key     string
	value   []byte
	ttl     time.Duration
	local   func()
}

// lockLifecycle takes cn's lifecycle lock for this process and, through the
// shared key store, for every node using it. A key store without guarded
// writes cannot hold a cross-node lease; such a store is local to one
// process, so the process mutex alone serializes it.
func (b *Backend) lockLifecycle(ctx context.Context, cn string) (*lifecycleLease, error) {
	table := b.localLocks
	if table == nil {
		table = cnLocks
	}
	l := &lifecycleLease{local: table.lock(cn)}
	store := b.config.KeyStorage
	deleter, ok := store.(storage.CompareAndDeleter)
	if store == nil || !ok || !storage.GuardedWritesUsable(store) {
		return l, nil
	}
	l.store, l.deleter, l.key = store, deleter, lifecycleLeasePrefix+cn

	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		l.local()
		return nil, fmt.Errorf("awskms: lifecycle lease for %q: %w", cn, err)
	}
	holder := hex.EncodeToString(token)
	ttl := b.leaseTTL
	if ttl <= 0 {
		ttl = defaultLifecycleLeaseTTL
	}
	l.ttl = ttl
	wait := b.leaseWait
	if wait <= 0 {
		wait = defaultLifecycleLeaseWait
	}
	deadline := time.Now().Add(wait)
	for {
		value, err := json.Marshal(lifecycleLeaseRecord{Holder: holder, Expires: time.Now().Add(ttl).UnixNano()})
		if err != nil {
			l.local()
			return nil, err
		}
		stored, err := store.PutIfAbsent(ctx, l.key, value)
		if err != nil {
			l.local()
			return nil, fmt.Errorf("awskms: lifecycle lease for %q: %w", cn, err)
		}
		if stored {
			l.value = value
			return l, nil
		}
		held, err := store.Get(ctx, l.key)
		if errors.Is(err, storage.ErrNotFound) {
			continue
		}
		if err != nil {
			l.local()
			return nil, fmt.Errorf("awskms: lifecycle lease for %q: %w", cn, err)
		}
		var rec lifecycleLeaseRecord
		if json.Unmarshal(held, &rec) != nil || time.Now().UnixNano() > rec.Expires {
			// An unreadable or expired lease belongs to a holder that
			// stopped: release exactly that value and claim again.
			if _, err := deleter.CompareAndDelete(ctx, l.key, held); err != nil {
				l.local()
				return nil, fmt.Errorf("awskms: lifecycle lease for %q: %w", cn, err)
			}
			continue
		}
		if time.Now().After(deadline) {
			l.local()
			return nil, fmt.Errorf("%w: %q", errLifecycleBusy, cn)
		}
		select {
		case <-ctx.Done():
			l.local()
			return nil, ctx.Err()
		case <-time.After(lifecycleLeasePoll):
		}
	}
}

// check reports errLifecycleLeaseLost unless the shared lease still holds
// the value this holder wrote and has not expired.
func (l *lifecycleLease) check(ctx context.Context) error {
	if l.store == nil {
		return nil
	}
	held, err := l.store.Get(ctx, l.key)
	if errors.Is(err, storage.ErrNotFound) || (err == nil && !bytes.Equal(held, l.value)) {
		return errLifecycleLeaseLost
	}
	if err != nil {
		return fmt.Errorf("awskms: lifecycle lease: %w", err)
	}
	var rec lifecycleLeaseRecord
	if json.Unmarshal(held, &rec) != nil || time.Now().UnixNano() > rec.Expires {
		return errLifecycleLeaseLost
	}
	return nil
}

// hold runs fn, a mutation only the lease holder may make, with the lease
// renewed for its whole duration. A check before an unconditional KMS call
// is not enough: a holder that stalls inside the call past the TTL would let
// another node reclaim the lease and replace the key, and the stalled call
// would then act on the replacement. The lease is renewed before fn starts
// and every third of the TTL while it runs; when a renewal fails, fn's
// context is cancelled and hold reports errLifecycleLeaseLost (or the
// storage error) even if fn returned nil.
func (l *lifecycleLease) hold(ctx context.Context, fn func(context.Context) error) error {
	if l.store == nil {
		return fn(ctx)
	}
	swapper, ok := l.store.(storage.CompareAndSwapper)
	if !ok {
		if err := l.check(ctx); err != nil {
			return err
		}
		return fn(ctx)
	}
	if err := l.renew(ctx, swapper); err != nil {
		return err
	}

	fnCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop, done := make(chan struct{}), make(chan struct{})
	var lost error
	go func() {
		defer close(done)
		ticker := time.NewTicker(l.ttl / 3)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if err := l.renew(ctx, swapper); err != nil {
					lost = err
					cancel()
					return
				}
			}
		}
	}()
	err := fn(fnCtx)
	close(stop)
	<-done
	if lost != nil {
		return lost
	}
	return err
}

// renew extends the lease by its TTL, provided the stored record is still
// exactly this holder's and has not expired.
func (l *lifecycleLease) renew(ctx context.Context, swapper storage.CompareAndSwapper) error {
	var rec lifecycleLeaseRecord
	if json.Unmarshal(l.value, &rec) != nil || time.Now().UnixNano() > rec.Expires {
		return errLifecycleLeaseLost
	}
	value, err := json.Marshal(lifecycleLeaseRecord{Holder: rec.Holder, Expires: time.Now().Add(l.ttl).UnixNano()})
	if err != nil {
		return err
	}
	swapped, _, err := swapper.CompareAndSwap(ctx, l.key, l.value, value)
	if err != nil {
		return fmt.Errorf("awskms: lifecycle lease: %w", err)
	}
	if !swapped {
		return errLifecycleLeaseLost
	}
	l.value = value
	return nil
}

// unlock releases the shared lease (only the value this holder wrote) and
// then the process mutex.
func (l *lifecycleLease) unlock(ctx context.Context) {
	if l.store != nil && l.value != nil {
		_, _ = l.deleter.CompareAndDelete(ctx, l.key, l.value)
	}
	l.local()
}

// removeMetadata deletes cn's metadata only while it still holds observed,
// the record this Delete resolved the key from; a replacement's record is
// kept. Without guarded writes it falls back to a plain delete under the
// process lock.
func (b *Backend) removeMetadata(ctx context.Context, cn string, observed []byte) error {
	store := b.config.KeyStorage
	if deleter, ok := store.(storage.CompareAndDeleter); ok && storage.GuardedWritesUsable(store) {
		if _, err := deleter.CompareAndDelete(ctx, storage.KeyPath(cn), observed); err != nil {
			return err
		}
		return nil
	}
	if err := storage.DeleteKey(ctx, store, cn); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return err
	}
	return nil
}
