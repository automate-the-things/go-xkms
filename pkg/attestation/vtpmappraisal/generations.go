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

package vtpmappraisal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"unicode/utf8"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

const (
	// generationsFeature is the pkg/scope feature segment a tenant's
	// generation records are keyed under.
	generationsFeature = "vtpm-generations"

	// generationsEntityType is the records' DAO entity type in
	// appraisal.DatabaseName.
	generationsEntityType = "vtpm_generations"

	// generationFormatVersion is the stored form this code writes, and the
	// only one it reads.
	generationFormatVersion = 1
)

// generationEntity is the stored form of one VM's generation.
type generationEntity struct {
	ID            uint64 `json:"id"`
	FormatVersion int    `json:"format_version"`
	// Key names the whole VMRef (generationKey).
	Key        string `json:"key"`
	Generation uint64 `json:"generation"`

	// stored is the JSON the record was read from, nil on one made here.
	stored []byte
}

// UnmarshalJSON reads the record and keeps the JSON it was read from.
func (e *generationEntity) UnmarshalJSON(data []byte) error {
	type fields generationEntity
	var f fields
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	*e = generationEntity(f)
	e.stored = bytes.Clone(data)
	return nil
}

// MarshalJSON returns a record that was read as it was stored. The DAO's
// conditional writes compare these bytes with the store's, so a record of
// another format version, whose fields this code does not know, still
// matches itself. A record that was read is never changed and saved.
func (e *generationEntity) MarshalJSON() ([]byte, error) {
	if e.stored != nil {
		return e.stored, nil
	}
	type fields generationEntity
	return json.Marshal((*fields)(e))
}

// EntityID returns the entity ID.
func (e *generationEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity ID.
func (e *generationEntity) SetEntityID(id uint64) { e.ID = id }

// GenerationRecords keeps the vTPM state generation of each VM in the
// Verifier's database: the vTPM's host writes it at a start and the
// Appraiser, on any member of the cluster, reads it as its
// GenerationSource. A recorded generation never goes down.
//
// It does not authenticate its caller. The VMRef handed to Record and Forget
// must come from the host's own TPM and tenant, never from a request.
type GenerationRecords struct {
	records qrdbsdk.GenericDAO[*generationEntity]
}

var _ GenerationSource = (*GenerationRecords)(nil)

// NewGenerationRecords opens the generation records on daos.
// appraisal.DatabaseName must already be ensured on it.
func NewGenerationRecords(daos *qrdbsdk.DAOFactory) (*GenerationRecords, error) {
	records, err := dao.New(daos, appraisal.DatabaseName, generationsEntityType,
		func() *generationEntity { return &generationEntity{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Key")))
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %w", ErrGenerationStore, generationsEntityType, err)
	}
	return &GenerationRecords{records: records}, nil
}

// Record keeps generation as vm's. The generation already recorded is
// accepted again; a lower one is ErrGenerationRollback, and zero, which
// means unknown, is ErrGenerationInvalid. Every write is conditional on the
// record it was judged against, so of concurrent calls, in any number of
// processes, the highest generation stays. A write that loses to another
// one is judged again for as long as ctx is live; when ctx ends first, the
// error is ErrGenerationStore with ctx's error, and nothing was written.
func (r *GenerationRecords) Record(ctx context.Context, vm VMRef, generation uint64) error {
	key, err := generationKey(vm)
	if err != nil {
		return err
	}
	if generation == 0 {
		return fmt.Errorf("%w: generation 0 of VM %q", ErrGenerationInvalid, vm.VMID)
	}
	for {
		current, err := r.read(ctx, key)
		if err != nil {
			return err
		}
		next := &generationEntity{FormatVersion: generationFormatVersion, Key: key, Generation: generation}
		var written bool
		switch {
		case current == nil:
			written, err = r.records.SaveIfAbsent(ctx, next)
		case generation < current.Generation:
			return fmt.Errorf("%w: generation %d of VM %q, recorded %d", ErrGenerationRollback, generation, vm.VMID, current.Generation)
		case generation == current.Generation:
			return nil
		default:
			next.ID = current.ID
			written, err = r.records.CompareAndSwap(ctx, current, next)
		}
		if err != nil {
			return fmt.Errorf("%w: write %q: %w", ErrGenerationStore, key, err)
		}
		if written {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: write %q: the record changed in every attempt: %w", ErrGenerationStore, key, err)
		}
	}
}

// Generation returns the generation recorded for exactly vm; found is false
// when it has none. A record that cannot be read is an error, never absent.
func (r *GenerationRecords) Generation(ctx context.Context, vm VMRef) (generation uint64, found bool, err error) {
	key, err := generationKey(vm)
	if err != nil {
		return 0, false, err
	}
	current, err := r.read(ctx, key)
	if err != nil || current == nil {
		return 0, false, err
	}
	return current.Generation, true, nil
}

// Forget removes vm's record, whatever its format version. Whatever deletes
// a vTPM's state calls it, so a VM made again under the same ID can start at
// generation 1. A VM without a record is no error, also when another call
// removes it first. Only the record Forget read is removed: one that changed
// since, as when the VM was forgotten and started again in between, stays,
// and the error is ErrGenerationStore.
func (r *GenerationRecords) Forget(ctx context.Context, vm VMRef) error {
	key, err := generationKey(vm)
	if err != nil {
		return err
	}
	current, err := r.records.GetByNaturalKey(ctx, key)
	if qrdbsdk.IsDAONotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: read %q: %w", ErrGenerationStore, key, err)
	}
	deleted, err := r.records.DeleteIfMatch(ctx, current)
	if err != nil {
		return fmt.Errorf("%w: delete %q: %w", ErrGenerationStore, key, err)
	}
	if deleted {
		return nil
	}
	_, err = r.records.GetByNaturalKey(ctx, key)
	if qrdbsdk.IsDAONotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: read %q: %w", ErrGenerationStore, key, err)
	}
	return fmt.Errorf("%w: delete %q: the record changed after it was read", ErrGenerationStore, key)
}

// read returns the record under key, or nil when there is none.
func (r *GenerationRecords) read(ctx context.Context, key string) (*generationEntity, error) {
	current, err := r.records.GetByNaturalKey(ctx, key)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read %q: %w", ErrGenerationStore, key, err)
	}
	if current.FormatVersion != generationFormatVersion {
		return nil, fmt.Errorf("%w: %q has format version %d, want %d", ErrGenerationRecordFormat, key, current.FormatVersion, generationFormatVersion)
	}
	if current.Generation == 0 {
		return nil, fmt.Errorf("%w: %q holds no generation", ErrGenerationRecordFormat, key)
	}
	return current, nil
}

// generationKey is the natural key of vm's record:
// "{tenant}/vtpm-generations/shared/{host EK digest, hex}/{VM ID}". The
// digest has one length and the VM ID is last, so no two VMRefs share a key.
// A tenant or VM ID that is not UTF-8 is refused, since JSON would store it
// changed. An incomplete VMRef is refused: an empty tenant in particular is not read
// as the system tenant, which VMRef names in full.
func generationKey(vm VMRef) (string, error) {
	switch {
	case vm.Tenant == "":
		return "", fmt.Errorf("%w: the VM names no tenant", ErrGenerationInvalid)
	case !utf8.ValidString(vm.Tenant):
		return "", fmt.Errorf("%w: tenant %q", ErrGenerationInvalid, vm.Tenant)
	case vm.HostEKDigest == [sha256.Size]byte{}:
		return "", fmt.Errorf("%w: the VM names no host EK", ErrGenerationInvalid)
	case vm.VMID == "" || !utf8.ValidString(vm.VMID):
		return "", fmt.Errorf("%w: VM ID %q", ErrGenerationInvalid, vm.VMID)
	}
	prefix, err := scope.SharedPrefix(vm.Tenant, generationsFeature)
	if err != nil {
		return "", fmt.Errorf("%w: tenant: %w", ErrGenerationInvalid, err)
	}
	return prefix + hex.EncodeToString(vm.HostEKDigest[:]) + "/" + vm.VMID, nil
}
