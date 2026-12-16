package endorsement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// DatabaseName is the go-qrdb database that holds endorsement approvals.
const DatabaseName = "acme_endorsement"

// approvalEntityType is the go-qrdb entity type of a stored approval.
const approvalEntityType = "acme_endorsement_approvals"

// maxTakeAttempts bounds Take's load-then-delete retries when a concurrent
// writer changes the approval between the two.
const maxTakeAttempts = 16

// errTakeConflict reports that Take's retries ran out while concurrent
// writers kept changing the approval.
var errTakeConflict = errors.New("endorsement: approval kept changing during take")

// approvalRecord is the stored form of an Approval.
type approvalRecord struct {
	ID uint64 `json:"id"`

	// Key is the natural key: the hex EK digest, "/", then the tenant.
	Key string `json:"key"`

	// EKSHA256 is the approved EK's SHA-256, hex encoded.
	EKSHA256 string `json:"ek_sha256"`
	// MAC is the approved device's hardware address, raw bytes.
	MAC []byte `json:"mac"`
	// Nonce is the approved request's nonce.
	Nonce []byte `json:"nonce"`
	// Principal is the endorsing admin's principal ID.
	Principal string `json:"principal"`
	// Tenant is the endorsing admin's tenant.
	Tenant string `json:"tenant"`
	// ApprovedAtUnixNano is ApprovedAt in nanoseconds since the Unix epoch.
	ApprovedAtUnixNano int64 `json:"approved_at_unix_nano"`
	// Basis is the approval's basis name ("tofu"); empty is endorsed, so a
	// record stored before the basis existed reads as endorsed.
	Basis string `json:"basis,omitempty"`
}

// EntityID returns the record's ID.
func (r *approvalRecord) EntityID() uint64 { return r.ID }

// SetEntityID sets the record's ID.
func (r *approvalRecord) SetEntityID(id uint64) { r.ID = id }

// approvalKey is the natural key of the approval of ekSHA256 in tenant. The
// digest is fixed-length hex, so the key is unambiguous whatever the tenant.
func approvalKey(tenant string, ekSHA256 [sha256.Size]byte) string {
	return hex.EncodeToString(ekSHA256[:]) + "/" + tenant
}

func recordOf(a Approval) *approvalRecord {
	r := &approvalRecord{
		Key:                approvalKey(a.Tenant, a.EKSHA256),
		EKSHA256:           hex.EncodeToString(a.EKSHA256[:]),
		MAC:                append([]byte(nil), a.MAC...),
		Nonce:              append([]byte(nil), a.Nonce...),
		Principal:          a.Principal,
		Tenant:             a.Tenant,
		ApprovedAtUnixNano: a.ApprovedAt.UnixNano(),
	}
	if a.Basis != BasisEndorsed {
		r.Basis = a.Basis.String()
	}
	return r
}

func (r *approvalRecord) approval() (*Approval, error) {
	raw, err := hex.DecodeString(r.EKSHA256)
	if err != nil || len(raw) != sha256.Size {
		return nil, &StoreError{Op: "decode", Key: r.Key, Err: ErrInvalidEK}
	}
	basis, err := ParseBasis(r.Basis)
	if err != nil {
		return nil, &StoreError{Op: "decode", Key: r.Key, Err: err}
	}
	a := &Approval{
		MAC:        append(net.HardwareAddr(nil), r.MAC...),
		Nonce:      append([]byte(nil), r.Nonce...),
		Principal:  r.Principal,
		Tenant:     r.Tenant,
		ApprovedAt: time.Unix(0, r.ApprovedAtUnixNano).UTC(),
		Basis:      basis,
	}
	copy(a.EKSHA256[:], raw)
	return a, nil
}

// StoreError reports a go-qrdb failure of an ApprovalStore operation.
type StoreError struct {
	Op  string
	Key string
	Err error
}

func (e *StoreError) Error() string {
	return "endorsement: approval store " + e.Op + " " + e.Key + ": " + e.Err.Error()
}

// Unwrap returns the underlying error.
func (e *StoreError) Unwrap() error { return e.Err }

// ApprovalStore keeps admin approvals on a go-qrdb DAO, one per tenant and
// EK digest. An approval is consumed once: Take removes it.
type ApprovalStore struct {
	dao qrdbsdk.GenericDAO[*approvalRecord]
}

// NewApprovalStore returns an ApprovalStore over daos.
func NewApprovalStore(daos *qrdbsdk.DAOFactory) (*ApprovalStore, error) {
	d, err := dao.New(daos, DatabaseName, approvalEntityType,
		func() *approvalRecord { return &approvalRecord{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Key")))
	if err != nil {
		return nil, err
	}
	return &ApprovalStore{dao: d}, nil
}

// Put stores a. It refuses an approval with an empty tenant or principal or
// a zero EK digest, and returns ErrApprovalExists when the tenant already
// holds an approval for the EK.
func (s *ApprovalStore) Put(ctx context.Context, a Approval) error {
	switch {
	case a.Tenant == "":
		return ErrEmptyTenant
	case a.Principal == "":
		return ErrEmptyPrincipal
	case a.EKSHA256 == [sha256.Size]byte{}:
		return ErrInvalidEK
	case !a.Basis.valid():
		return fmt.Errorf("%w: %v", ErrUnknownBasis, a.Basis)
	}
	r := recordOf(a)
	stored, err := s.dao.SaveIfAbsent(ctx, r)
	if err != nil {
		return &StoreError{Op: "put", Key: r.Key, Err: err}
	}
	if !stored {
		return ErrApprovalExists
	}
	return nil
}

// ApprovalFor returns the approval of the EK whose SHA-256 is ekSHA256 in
// tenant, or ErrNoApproval when there is none.
func (s *ApprovalStore) ApprovalFor(ctx context.Context, tenant string, ekSHA256 [sha256.Size]byte) (*Approval, error) {
	r, err := s.load(ctx, approvalKey(tenant, ekSHA256))
	if err != nil {
		return nil, err
	}
	return r.approval()
}

// Take removes and returns the approval of the EK whose SHA-256 is ekSHA256
// in tenant. Of concurrent callers exactly one gets it; the others, and any
// later caller, get ErrNoApproval.
func (s *ApprovalStore) Take(ctx context.Context, tenant string, ekSHA256 [sha256.Size]byte) (*Approval, error) {
	key := approvalKey(tenant, ekSHA256)
	for range maxTakeAttempts {
		r, err := s.load(ctx, key)
		if err != nil {
			return nil, err
		}
		deleted, err := s.dao.DeleteIfMatch(ctx, r)
		if err != nil {
			return nil, &StoreError{Op: "take", Key: key, Err: err}
		}
		if deleted {
			return r.approval()
		}
	}
	return nil, &StoreError{Op: "take", Key: key, Err: errTakeConflict}
}

// TakeApproval is Take; it is the name the ACME finalize handler's
// approval source uses.
func (s *ApprovalStore) TakeApproval(ctx context.Context, tenant string, ekSHA256 [sha256.Size]byte) (*Approval, error) {
	return s.Take(ctx, tenant, ekSHA256)
}

// load returns the record under key, or ErrNoApproval when there is none.
func (s *ApprovalStore) load(ctx context.Context, key string) (*approvalRecord, error) {
	r, err := s.dao.GetByNaturalKey(ctx, key)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, ErrNoApproval
	}
	if err != nil {
		return nil, &StoreError{Op: "get", Key: key, Err: err}
	}
	if r == nil {
		return nil, ErrNoApproval
	}
	return r, nil
}
