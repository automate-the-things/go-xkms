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

// Issued-key references across nodes.
//
// A key the CA holds can back several certificates: every issuance with the
// same key attributes reuses it, and a bound CSR can certify it for another
// subject. Each such certificate carries an issued-key record, and
// RevokeCert(DeleteKeys) deletes the key only when no other record keeps it
// live. The per-name issuance lock serializes that within one process; the
// shared revocation store serializes it across nodes:
//
//   - Issuance writes its record, marked pending, before it publishes the
//     certificate, then reads the key's cleanup claims. A claim stops the
//     issuance (ErrKeyCleanupPending): its record is removed and nothing is
//     published.
//   - Cleanup posts its claim before it scans the records. With the
//     issuance's write-then-read, at least one of the two sees the other:
//     either the scan finds the issuance's record and keeps the key, or the
//     issuance finds the claim and stops.
//   - After publication the issuance commits its record by writing
//     "published" to the serial's commit marker with PutIfAbsent. Cleanup
//     resolves a pending record it finds through the same marker: a record
//     older than issuedKeyPendingGrace with no marker is abandoned, which
//     the cleanup records by writing "abandoned" with PutIfAbsent. Exactly
//     one of the two writes lands, so an abandoned issuance that resumes
//     finds "abandoned", withdraws its certificate and fails, and a
//     committed one is never treated as abandoned.

package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	// issuedKeyCommitPrefix holds one commit marker per pending record.
	issuedKeyCommitPrefix = "issued-key-commit/"

	// keyCleanupPrefix holds the claims of running key cleanups, one
	// directory per key.
	keyCleanupPrefix = "issued-key-cleanup/"

	issuedKeyPublished = "published"
	issuedKeyAbandoned = "abandoned"
)

// issuedKeyPendingGrace is how long a pending record without a commit marker
// counts as an issuance still in flight. A cleanup that finds a younger one
// keeps the key and reports ErrKeyCleanupInconclusive.
var issuedKeyPendingGrace = 10 * time.Minute

func issuedKeyCommitKey(serial *big.Int) string {
	return issuedKeyCommitPrefix + serial.Text(10)
}

func keyCleanupClaimDir(keyID string) string {
	sum := sha256.Sum256([]byte(keyID))
	return keyCleanupPrefix + hex.EncodeToString(sum[:]) + "/"
}

func keyCleanupClaimKey(keyID string, serial *big.Int) string {
	return keyCleanupClaimDir(keyID) + serial.Text(10)
}

// canonicalKeyID names the stored key the record refers to: the key ID the
// CA's keystore stores, looks up and deletes it under (KeyAttributes.ID).
// The caller-supplied Backend is not part of it: the CA holds one resolved
// keystore, so an empty Backend and the default backend's name name the same
// key.
func (rec *persistedIssuedKey) canonicalKeyID() string {
	attrs := &types.KeyAttributes{
		CN:           rec.CN,
		TenantID:     rec.TenantID,
		Partition:    types.Partition(rec.Partition),
		StoreType:    types.StoreType(rec.StoreType),
		KeyType:      rec.KeyType,
		KeyAlgorithm: rec.KeyAlgorithm,
	}
	return attrs.ID()
}

// reserveIssuedKey writes serial's pending issued-key record for attrs and
// then refuses the issuance if a cleanup of the key is running. A refused
// issuance's record is removed again.
func (ca *CA) reserveIssuedKey(ctx context.Context, serial *big.Int, attrs *types.KeyAttributes, bound bool) error {
	if err := ca.writeIssuedKeyRecord(ctx, serial, attrs, true, bound); err != nil {
		return err
	}
	rec := persistedIssuedKey{
		CN: attrs.CN, TenantID: attrs.TenantID, Partition: string(attrs.Partition),
		StoreType: string(attrs.StoreType), KeyType: attrs.KeyType, KeyAlgorithm: attrs.KeyAlgorithm,
	}
	claims, err := ca.revocationStore.List(ctx, keyCleanupClaimDir(rec.canonicalKeyID()))
	var refusal error
	switch {
	case err != nil:
		refusal = &errs.Wrapped{Msg: "ca: read key cleanup claims", Err: err}
	case len(claims) > 0:
		refusal = &errs.Detail{Err: ErrKeyCleanupPending, Detail: fmt.Sprintf("key %q", attrs.CN)}
	default:
		return nil
	}
	return errors.Join(refusal, ca.deleteIssuedKeyRecord(ctx, serial))
}

// commitIssuedKey marks serial's pending record published. It fails with
// ErrKeyCleanupPending when a cleanup has already declared the issuance
// abandoned: the caller withdraws the certificate it published.
func (ca *CA) commitIssuedKey(ctx context.Context, serial *big.Int) error {
	key := issuedKeyCommitKey(serial)
	stored, err := ca.revocationStore.PutIfAbsent(ctx, key, []byte(issuedKeyPublished))
	if err != nil {
		return &errs.Wrapped{Msg: "ca: commit issued key", Err: err}
	}
	if stored {
		return nil
	}
	v, err := ca.revocationStore.Get(ctx, key)
	if err != nil {
		return &errs.Wrapped{Msg: "ca: read issued key commit", Err: err}
	}
	if string(v) == issuedKeyPublished {
		return nil
	}
	return &errs.Detail{Err: ErrKeyCleanupPending, Detail: "issuance of serial " + serial.Text(10) + " was declared abandoned"}
}

// withdrawIssuance undoes a publication whose commit failed: the
// certificate is deleted while the store still holds it, and its record is
// removed.
func (ca *CA) withdrawIssuance(ctx context.Context, cert *x509.Certificate, published bool, cause error) error {
	out := []error{cause}
	if published {
		if err := ca.deleteRevokedCertificate(cert, certstore.CertificateKey(cert)); err != nil {
			out = append(out, err)
		}
	}
	out = append(out, ca.deleteIssuedKeyRecord(context.WithoutCancel(ctx), cert.SerialNumber))
	return errors.Join(out...)
}

// resolvePendingIssuance reports whether the pending record rec of serial
// belongs to a published certificate. A record younger than
// issuedKeyPendingGrace without a marker is an issuance in flight, which
// the cleanup cannot decide: ErrKeyCleanupInconclusive. An older one is
// declared abandoned, unless its issuance commits first.
func (ca *CA) resolvePendingIssuance(ctx context.Context, serial *big.Int, rec *persistedIssuedKey) (bool, error) {
	key := issuedKeyCommitKey(serial)
	v, err := ca.revocationStore.Get(ctx, key)
	switch {
	case err == nil:
		return string(v) == issuedKeyPublished, nil
	case !errors.Is(err, storage.ErrNotFound):
		return false, &errs.Wrapped{Msg: "ca: read issued key commit of " + rec.Serial, Err: err}
	}
	if time.Since(rec.RecordedAt) < issuedKeyPendingGrace {
		return false, &errs.Detail{Err: ErrKeyCleanupInconclusive, Detail: "issuance of serial " + rec.Serial + " is in flight"}
	}
	stored, err := ca.revocationStore.PutIfAbsent(ctx, key, []byte(issuedKeyAbandoned))
	if err != nil {
		return false, &errs.Wrapped{Msg: "ca: declare issuance of " + rec.Serial + " abandoned", Err: err}
	}
	if !stored {
		v, err := ca.revocationStore.Get(ctx, key)
		if err != nil {
			return false, &errs.Wrapped{Msg: "ca: read issued key commit of " + rec.Serial, Err: err}
		}
		return string(v) == issuedKeyPublished, nil
	}
	if err := ca.revocationStore.Delete(ctx, issuedKeyStorageKey(serial)); err != nil && !errors.Is(err, storage.ErrNotFound) {
		slog.Warn("ca: revoke delete-keys: abandoned issued-key record not removed", "serial", rec.Serial, "err", err)
	}
	return false, nil
}

// cleanupOutstanding reports whether a retried RevokeCert(DeleteKeys) of
// an already revoked cert should resume its cleanup: the revocation was
// recorded with DeleteKeys and the same reason, and the certificate's
// issued-key record or the certificate itself is still stored. The
// original revocation record, with its reason and time, is left as it is.
func (ca *CA) cleanupOutstanding(ctx context.Context, cert *x509.Certificate, reason int) (bool, error) {
	data, err := ca.getRevocationBlob(ctx, cert.SerialNumber)
	if err != nil {
		return false, err
	}
	var rec persistedRevocation
	if err := json.Unmarshal(data, &rec); err != nil || rec.Serial != cert.SerialNumber.Text(10) {
		return false, &errs.Detail{Err: ErrRevocationRecordCorrupt, Detail: "serial " + cert.SerialNumber.Text(10)}
	}
	if !rec.DeletedKeys || rec.Reason != reason {
		return false, nil
	}
	if ok, err := ca.revocationStore.Exists(ctx, issuedKeyStorageKey(cert.SerialNumber)); err != nil || ok {
		return ok, err
	}
	if ca.certStore == nil {
		return false, nil
	}
	stored, err := ca.certStore.GetCertificate(certstore.CertificateKey(cert))
	switch {
	case err == nil:
		return stored != nil && stored.Equal(cert), nil
	case errors.Is(err, certstore.ErrCertNotFound):
		return false, nil
	default:
		return false, err
	}
}
