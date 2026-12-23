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

// Package ca implements replicated CRL artifact persistence (go-xkms#275).
//
// Revocation STATE (serial, reason, revokedAt) already replicates through
// ca.revocationStore -- see recordRevocation / listRevocationBlobs in
// ca_extensions.go. This file persists the signed CRL BYTES derived from
// that state as a sibling artifact in the same store, so any instance in a
// qrdb/Raft cluster can serve a CRL without holding the CA signing key: only
// the instance that revoked or that first observes a stale artifact signs a
// new one, and the DER it produces replicates to every other instance like
// any other row.
//
// There is deliberately no leader election and no background scheduler
// here (owner ruling, go-xkms#275, option A): CRL refresh happens (1) right
// after a successful revocation, best-effort, and (2) lazily on read when
// the persisted artifact is missing or its NextUpdate has passed. Both are
// correct on a single node and require no cluster awareness the CA layer
// does not already have.
package ca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// crlKeyPrefix is the storage key prefix for persisted CRL artifacts, a
// sibling of revocationKeyPrefix in the same store: revocation STATE lives
// under "revocations/<serial>.json", the signed CRL BYTES derived from that
// state live under "crl/<issuer-ski-hex>". Both go through ca.revocationStore,
// so the artifact replicates the same way the state that produced it does.
const crlKeyPrefix = "crl/"

// maxCRLNumberAttempts bounds how many times generateAndPersistCRL re-reads
// the stored CRL number and re-signs after losing the guarded write to
// another instance (#2579). Each loss means a peer published a newer CRL,
// so the bound is reached only under sustained contention; the caller then
// gets an error, never an unguarded overwrite.
const maxCRLNumberAttempts = 16

// errCRLNumberContended reports that every guarded CRL write lost to a
// concurrent writer within maxCRLNumberAttempts.
var errCRLNumberContended = errors.New("ca: crl number contended by concurrent writers")

// crlKey returns the storage key for the CRL published by the issuing
// certificate identified by ski (its SubjectKeyId). Keying by SKI rather
// than subject CN survives a CA renaming its subject, and disambiguates a
// root CRL from an intermediate CRL when a CA instance has both.
//
// Every CA certificate has a SubjectKeyId: crypto/x509.CreateCertificate
// populates it automatically for a CA template, and CreateRevocationList
// requires the issuer to have one set.
func crlKey(ski []byte) string {
	return crlKeyPrefix + hex.EncodeToString(ski)
}

// persistedCRL is the on-disk form of a published CRL artifact.
type persistedCRL struct {
	DER        []byte    `json:"der"`
	Number     string    `json:"number"`
	ThisUpdate time.Time `json:"this_update"`
	NextUpdate time.Time `json:"next_update"`
}

// Clock reports the current time. It is the seam that lets a test control
// CRL staleness detection (regenerate-on-read past NextUpdate) instead of
// waiting out a real validity window.
type Clock func() time.Time

// now returns ca.clock() when a clock has been injected (tests), or
// time.Now() in production.
func (ca *CA) now() time.Time {
	if ca.clock != nil {
		return ca.clock()
	}
	return time.Now()
}

// putCRLBlob persists a signed CRL artifact to the datastore-backed
// revocation store, the sole persistence medium for the CRL artifact, with a
// guarded write (#2579): prev is the stored artifact bytes the record's
// number was derived from, or nil when no artifact existed.
//
//   - prev == nil: PutIfAbsent, so a first CRL never replaces one a peer
//     published after this instance read "not found".
//   - prev != nil: CompareAndSwap against prev, so the artifact is replaced
//     only when no peer published a CRL since it was read.
//
// stored is false when a concurrent writer won: the caller re-reads the
// stored number and regenerates; it never overwrites. A store without
// storage.CompareAndSwapper cannot guard a replacement and is refused with
// storage.ErrCompareAndSwapUnsupported rather than falling back to Put.
func (ca *CA) putCRLBlob(ctx context.Context, ski []byte, rec *persistedCRL, prev []byte) (bool, error) {
	buf, err := json.Marshal(rec)
	if err != nil {
		return false, &errs.Detail{Err: ErrStorageError, Detail: fmt.Sprintf("marshal crl: %v", err)}
	}
	key := crlKey(ski)
	if prev == nil {
		stored, err := ca.revocationStore.PutIfAbsent(ctx, key, buf)
		if err != nil {
			return false, &errs.Joined{Lead: ErrStorageError, Detail: "persist crl " + key, Cause: err}
		}
		return stored, nil
	}
	cas, ok := ca.revocationStore.(storage.CompareAndSwapper)
	if !ok {
		return false, &errs.Joined{Lead: ErrStorageError, Detail: "replace crl " + key, Cause: storage.ErrCompareAndSwapUnsupported}
	}
	swapped, _, err := cas.CompareAndSwap(ctx, key, prev, buf)
	if err != nil {
		return false, &errs.Joined{Lead: ErrStorageError, Detail: "replace crl " + key, Cause: err}
	}
	return swapped, nil
}

// getCRLBlob reads the persisted CRL artifact for the issuer identified by
// ski from the datastore-backed revocation store. Returns ErrCRLNotFound
// when no artifact has been published yet for that issuer.
func (ca *CA) getCRLBlob(ctx context.Context, ski []byte) (*persistedCRL, error) {
	rec, _, err := ca.readCRLBlob(ctx, ski)
	return rec, err
}

// readCRLBlob is getCRLBlob that also returns the stored bytes, the guard a
// later putCRLBlob compares against.
func (ca *CA) readCRLBlob(ctx context.Context, ski []byte) (*persistedCRL, []byte, error) {
	data, err := ca.revocationStore.Get(ctx, crlKey(ski))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil, ErrCRLNotFound
		}
		return nil, nil, &errs.Joined{Lead: ErrStorageError, Detail: "get crl", Cause: err}
	}

	var rec persistedCRL
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, nil, &errs.Detail{Err: ErrStorageError, Detail: fmt.Sprintf("unmarshal crl: %v", err)}
	}
	return &rec, data, nil
}

// nextCRLNumber returns the next monotonically increasing CRL number for
// the issuer identified by ski, per RFC 5280 Section 5.2.3, and the stored
// artifact bytes it was derived from (nil when none exists), which
// putCRLBlob uses as the guard of its write. It is derived from the
// previously persisted artifact's Number rather than wall-clock time, so it
// strictly increases even when refresh-on-revoke regenerates a CRL more
// than once inside the same clock tick (or under an injected test clock
// that does not advance between calls). Uniqueness across instances
// sharing the store comes from the guarded write, not from this read.
//
// Only a definite "no artifact yet" (ErrCRLNotFound) starts the sequence at
// 1. A store fault or an unreadable previous number fails with
// ErrStorageError: restarting at 1 would publish a CRL whose number goes
// backwards, which relying parties that track CRL numbers reject or, worse,
// treat as older than the CRL it replaces.
func (ca *CA) nextCRLNumber(ctx context.Context, ski []byte) (*big.Int, []byte, error) {
	prev, raw, err := ca.readCRLBlob(ctx, ski)
	if err != nil {
		if errors.Is(err, ErrCRLNotFound) {
			// No CRL stored: the sequence starts at the current Unix
			// time, not at 1. A deployment whose data was wiped would
			// otherwise publish numbers its clients already saw, and a
			// client holding a CRL with a higher number ignores the new
			// one as older (RFC 5280 section 5.2.3).
			return big.NewInt(time.Now().Unix()), nil, nil
		}
		return nil, nil, err
	}
	n, ok := new(big.Int).SetString(prev.Number, 10)
	if !ok || n.Sign() < 0 {
		return nil, nil, &errs.Detail{Err: ErrStorageError, Detail: fmt.Sprintf("persisted crl %s has invalid number %q", crlKey(ski), prev.Number)}
	}
	return n.Add(n, big.NewInt(1)), raw, nil
}

// generateAndPersistCRL builds a fresh CRL from the full revocation set in
// the replicated revocation store (merged into the in-memory map first, so
// revocations recorded by other cluster instances are included), signs it,
// persists the DER as the replicated artifact, warms certStore's in-memory
// cache, and returns the DER. It is the shared implementation behind
// GenerateCRL (the explicit, always-regenerate force-refresh verb), CRL
// (regenerates only when the persisted artifact is missing or stale), and
// the refresh-on-revoke hook in recordRevocation.
//
// CRL numbers stay unique and increasing across every instance sharing the
// store (#2579, RFC 5280 section 5.2.3): the artifact is written with a
// guarded write (putCRLBlob) against the artifact the number was derived
// from. An instance that loses the write to a peer re-reads the stored
// number and the revocation set and signs again; it never overwrites. After
// maxCRLNumberAttempts losses it fails with errCRLNumberContended. The
// signing key stays in its backend: only the number allocation is guarded.
//
// Callers are responsible for the ErrNotInitialized guard; this method
// assumes the CA is initialized and an issuing certificate is available.
func (ca *CA) generateAndPersistCRL(ctx context.Context) ([]byte, error) {
	ca.crlMu.Lock()
	defer ca.crlMu.Unlock()

	ca.mu.RLock()
	issuingCert := ca.getIssuingCertificate()
	ca.mu.RUnlock()

	if issuingCert == nil {
		return nil, ErrCRLGenerationFailed
	}

	signer, err := ca.getSigner(ctx)
	if err != nil {
		return nil, &errs.Detail{Err: ErrCRLGenerationFailed, Detail: fmt.Sprintf("%v", err)}
	}

	for attempt := 0; attempt < maxCRLNumberAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, &errs.Joined{Lead: ErrCRLGenerationFailed, Cause: err}
		}
		crlDER, stored, err := ca.signAndPersistCRL(ctx, issuingCert, signer)
		if err != nil {
			return nil, err
		}
		if !stored {
			continue
		}

		// Warm the in-memory cache so subsequent reads on this instance are
		// fast; best-effort, since the artifact persisted above is
		// authoritative and a warm-cache failure does not affect correctness.
		if crl, parseErr := x509.ParseRevocationList(crlDER); parseErr == nil {
			if err := ca.certStore.StoreCRL(crl); err != nil {
				slog.Warn("ca: failed to warm crl cache", "err", err)
			}
		}
		return crlDER, nil
	}
	return nil, &errs.Joined{
		Lead:   ErrCRLGenerationFailed,
		Detail: fmt.Sprintf("%s after %d attempts", crlKey(issuingCert.SubjectKeyId), maxCRLNumberAttempts),
		Cause:  errCRLNumberContended,
	}
}

// signAndPersistCRL is one attempt of generateAndPersistCRL: it reads the
// stored CRL number and the revocation set, signs the next CRL, and writes
// it guarded by the artifact it read. stored is false, with no error, when
// a concurrent writer published first; the caller then tries again.
func (ca *CA) signAndPersistCRL(ctx context.Context, issuingCert *x509.Certificate, signer crypto.Signer) ([]byte, bool, error) {
	// Read the previous number BEFORE the revocation set: a peer that
	// publishes in between changes the stored artifact, so this attempt's
	// guarded write loses and the next attempt reads its revocations too.
	number, prev, err := ca.nextCRLNumber(ctx, issuingCert.SubjectKeyId)
	if err != nil {
		return nil, false, &errs.Joined{Lead: ErrCRLGenerationFailed, Cause: err}
	}

	// Merge the store's full revocation list into the in-memory map before
	// building. The persisted CRL artifact is shared by every instance, so
	// a CRL built from this instance's map alone would drop revocations
	// recorded elsewhere in the cluster and overwrite the artifact without
	// them. A listing error or corrupt record aborts generation: an
	// incomplete CRL must never be published.
	if err := ca.loadPersistedRevocations(ctx); err != nil {
		return nil, false, &errs.Joined{Lead: ErrCRLGenerationFailed, Cause: err}
	}

	// Build revoked certificates list.
	ca.revocationsMutex.RLock()
	revokedEntries := make([]x509.RevocationListEntry, 0, len(ca.revocations))
	for _, info := range ca.revocations {
		revokedEntries = append(revokedEntries, x509.RevocationListEntry{
			SerialNumber:   info.SerialNumber,
			RevocationTime: info.RevocationTime,
			ReasonCode:     info.Reason,
		})
	}
	ca.revocationsMutex.RUnlock()

	// Determine CRL validity from issuing identity.
	crlValidityDays := DefaultCRLValidityDays
	if issuingIdentity := ca.config.IssuingIdentity(); issuingIdentity != nil {
		crlValidityDays = issuingIdentity.GetCRLValidityDays()
	}

	generatedAt := ca.now()
	template := &x509.RevocationList{
		Number:                    number,
		ThisUpdate:                generatedAt,
		NextUpdate:                generatedAt.AddDate(0, 0, crlValidityDays),
		RevokedCertificateEntries: revokedEntries,
		SignatureAlgorithm:        determineSignatureAlgorithm(signer.Public()),
	}

	crlDER, err := x509.CreateRevocationList(rand.Reader, template, issuingCert, signer)
	if err != nil {
		return nil, false, &errs.Detail{Err: ErrCRLGenerationFailed, Detail: fmt.Sprintf("%v", err)}
	}

	rec := &persistedCRL{
		DER:        crlDER,
		Number:     number.String(),
		ThisUpdate: template.ThisUpdate,
		NextUpdate: template.NextUpdate,
	}

	// CA_CRL_GENERATED is SeveritySecurity (docs/audit-log/engineering.md):
	// the audit record is written before the CRL artifact is persisted, so a
	// failed write refuses the refresh rather than publish an unaudited CRL.
	if auditErr := ca.emitAudit(ctx, auditActionCACRLGenerate, auditResourceCRL, issuingCert.Subject.CommonName); auditErr != nil {
		return nil, false, auditErr
	}

	stored, err := ca.putCRLBlob(ctx, issuingCert.SubjectKeyId, rec, prev)
	if err != nil {
		return nil, false, &errs.Joined{Lead: ErrCRLGenerationFailed, Cause: err}
	}
	return crlDER, stored, nil
}

// CRL returns the current CRL DER for the CA's issuing certificate. It
// regenerates and persists a new CRL first when none has been published yet
// or when the published artifact's NextUpdate has passed; otherwise it
// returns the persisted DER without performing a signing operation.
//
// certStore's in-memory CRL cache (StoreCRL/GetCRL) is checked first as a
// fast path -- it is warmed by every call on this instance that
// (re)generates a CRL. The persisted artifact in ca.revocationStore is the
// source of truth every instance reads from.
//
// Any instance may serve this call; there is no leader election and no
// background scheduler (go-xkms#275, option A). Staleness is detected and
// repaired on read.
//
// Returns ErrNotInitialized if the CA has not been initialized.
// Returns ErrCRLGenerationFailed if regeneration is required and fails.
//
// Thread-safe: Yes
func (ca *CA) CRL(ctx context.Context) ([]byte, error) {
	// A replica that started while signatures were pending activates here
	// once another node completed the import (#3413); it never provisions.
	if err := ca.resumeAwaiting(ctx, false); err != nil {
		return nil, err
	}

	ca.mu.RLock()
	issuingCert := ca.getIssuingCertificate()
	ca.mu.RUnlock()

	if issuingCert == nil {
		return nil, ErrCRLGenerationFailed
	}

	if ca.certStore != nil {
		if cached, err := ca.certStore.GetCRL(issuingCert.Subject.CommonName); err == nil &&
			cached != nil && !ca.now().After(cached.NextUpdate) {
			return cached.Raw, nil
		}
	}

	rec, err := ca.getCRLBlob(ctx, issuingCert.SubjectKeyId)
	if err != nil {
		if !errors.Is(err, ErrCRLNotFound) {
			return nil, err
		}
		return ca.generateAndPersistCRL(ctx)
	}
	if ca.now().After(rec.NextUpdate) {
		return ca.generateAndPersistCRL(ctx)
	}

	return rec.DER, nil
}
