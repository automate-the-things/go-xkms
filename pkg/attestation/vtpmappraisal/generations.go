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
	"context"
	"crypto/sha256"
	"encoding/hex"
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

	// maxGenerationAttempts bounds the compare-and-swap retries of one
	// Record; each lost attempt means another writer changed the record.
	maxGenerationAttempts = 64
)

// generationEntity is the stored form of one VM's generation.
type generationEntity struct {
	ID            uint64 `json:"id"`
	FormatVersion int    `json:"format_version"`
	// Key names the whole VMRef (generationKey).
	Key        string `json:"key"`
	Generation uint64 `json:"generation"`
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
// processes, the highest generation stays.
func (r *GenerationRecords) Record(ctx context.Context, vm VMRef, generation uint64) error {
	key, err := generationKey(vm)
	if err != nil {
		return err
	}
	if generation == 0 {
		return fmt.Errorf("%w: generation 0 of VM %q", ErrGenerationInvalid, vm.VMID)
	}
	for range maxGenerationAttempts {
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
	}
	return fmt.Errorf("%w: write %q: the record changed in each of %d attempts", ErrGenerationStore, key, maxGenerationAttempts)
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
// generation 1. A VM without a record is no error.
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
	if err := r.records.Delete(ctx, current); err != nil {
		return fmt.Errorf("%w: delete %q: %w", ErrGenerationStore, key, err)
	}
	return nil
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
// An incomplete VMRef is refused: an empty tenant in particular is not read
// as the system tenant, which VMRef names in full.
func generationKey(vm VMRef) (string, error) {
	switch {
	case vm.Tenant == "":
		return "", fmt.Errorf("%w: the VM names no tenant", ErrGenerationInvalid)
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
