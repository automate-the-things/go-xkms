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

// Package policystore persists the cryptographic agility policies of
// contract §4 (docs/crypto-agility/engineering.md): one operator policy for
// the cluster and one policy per tenant, in a go-qrdb DAO, each written by
// compare-and-swap on its revision.
//
// A tenant policy can only narrow the operator's. PutTenant refuses one that
// names something the operator's policy does not allow (Within); an operator
// that narrows later is not refused for the tenants it narrows, because
// cryptoagility.Allowed applies both policies at use.
package policystore

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	// DatabaseName is the go-qrdb database the policies live in. A
	// composition root opens it on the datastore before calling New.
	DatabaseName = "cryptopolicy"

	// entityType is the DAO entity type of a policy record.
	entityType = "crypto_policies"

	// operatorName is the record name of the operator policy.
	operatorName = "operator"

	// tenantPrefix prefixes the record name of a tenant policy.
	tenantPrefix = "tenant/"
)

var (
	// ErrNilDAOFactory is returned by New without a DAO factory.
	ErrNilDAOFactory = errors.New("policystore: nil DAO factory")

	// ErrNilPolicy is returned for a write without a policy.
	ErrNilPolicy = errors.New("policystore: nil policy")

	// ErrInvalidTenant is returned for an empty tenant or one containing
	// a slash.
	ErrInvalidTenant = errors.New("policystore: invalid tenant")

	// ErrRevisionConflict is returned for a write whose revision is not
	// the stored one: another writer got there first.
	ErrRevisionConflict = errors.New("policystore: revision conflict")

	// ErrWiderThanOperator is returned for a tenant policy naming a name
	// the operator policy does not allow (contract §4).
	ErrWiderThanOperator = errors.New("policystore: tenant policy is wider than the operator policy")
)

// Record is a stored policy and its revision. Revision 0 means nothing is
// stored, and the policy is then empty: it limits nothing.
type Record struct {
	Revision uint64               `json:"revision"`
	Policy   cryptoagility.Policy `json:"policy"`
}

// Entity is the DAO entity of one policy record. Name, "operator" or
// "tenant/{id}", is its natural key.
type Entity struct {
	ID   uint64 `json:"id"`
	Name string `json:"name"`
	Record
	// Pending is a tenant write staged until its operator fence passes;
	// readers never see it, only Record.
	Pending *Record `json:"pending,omitempty"`
}

// EntityID returns the entity's unique identifier.
func (e *Entity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *Entity) SetEntityID(id uint64) { e.ID = id }

func newEntity() *Entity { return &Entity{} }

// Store persists the operator policy and the tenant policies.
type Store struct {
	records qrdbsdk.GenericDAO[*Entity]
	// beforeTenantCommit, when set (tests), runs between PutTenant's
	// operator check and its commit.
	beforeTenantCommit func()
	// beforeTenantFence, when set (tests), runs between PutTenant's
	// staging of the new policy and its operator fence.
	beforeTenantFence func()
	// afterTenantFence, when set (tests), runs between PutTenant's operator
	// fence and its commit.
	afterTenantFence func()
}

// New opens the store over the DatabaseName database daos serves.
func New(daos *qrdbsdk.DAOFactory) (*Store, error) {
	if daos == nil {
		return nil, ErrNilDAOFactory
	}
	records, err := dao.New(daos, DatabaseName, entityType, newEntity,
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
	if err != nil {
		return nil, fmt.Errorf("policystore: open: %w", err)
	}
	return &Store{records: records}, nil
}

// Operator returns the operator policy.
func (s *Store) Operator(ctx context.Context) (*Record, error) {
	rec, _, err := s.load(ctx, operatorName)
	return rec, err
}

// Tenant returns the policy of a tenant.
func (s *Store) Tenant(ctx context.Context, tenant string) (*Record, error) {
	name, err := tenantName(tenant)
	if err != nil {
		return nil, err
	}
	rec, _, err := s.load(ctx, name)
	return rec, err
}

// PutOperator replaces the operator policy stored at revision (0 when none
// is) and returns the new record. The new policy is staged first, and every
// tenant write staged by then is dropped before it commits
// (abortStagedTenants), so no tenant write commits after the operator
// policy it was checked against is replaced.
//
// While a write is staged, readers see the policy it replaces and every
// PutTenant fails with ErrRevisionConflict. A PutOperator interrupted
// after staging (a crash between stage and commit) leaves its write staged
// until the next PutOperator: rewriting the operator policy at its
// committed revision replaces the staged write, and tenant writes succeed
// again. A staged write is not cleared by readers or tenant writers, which
// cannot tell an interrupted write from one still in flight.
func (s *Store) PutOperator(ctx context.Context, revision uint64, p *cryptoagility.Policy) (*Record, error) {
	if err := validate(p); err != nil {
		return nil, err
	}
	staged, next, err := s.stage(ctx, operatorName, revision, p)
	if err != nil {
		return nil, err
	}
	if err := s.abortStagedTenants(ctx); err != nil {
		// The staged policy was never visible; the next write replaces it.
		_, _ = s.records.CompareAndSwap(ctx, staged, &Entity{ID: staged.ID, Name: operatorName, Record: staged.Record})
		return nil, err
	}
	committed := &Entity{ID: staged.ID, Name: operatorName, Record: *next}
	swapped, err := s.records.CompareAndSwap(ctx, staged, committed)
	if err != nil {
		return nil, fmt.Errorf("policystore: put %s: %w", operatorName, err)
	}
	if !swapped {
		return nil, fmt.Errorf("%w: %s changed during the write", ErrRevisionConflict, operatorName)
	}
	return next, nil
}

// abortStagedTenants drops every tenant write staged when an operator
// write is staged, so none commits after the operator policy it was
// fenced on is replaced: its commit compares against the staged entity
// and fails. A tenant write staged later fails its fence on the staged
// operator policy; one that committed first preceded the operator write.
func (s *Store) abortStagedTenants(ctx context.Context) error {
	return s.records.ForEachPage(ctx, qrdbsdk.PageQuery{PageSize: 1000}, func(page qrdbsdk.PageResult[*Entity]) error {
		for _, e := range page.Entities {
			if e.Pending == nil || !strings.HasPrefix(e.Name, tenantPrefix) {
				continue
			}
			// A swap that loses found the write committed or staged
			// again; either is ordered as above.
			if _, err := s.records.CompareAndSwap(ctx, e, &Entity{ID: e.ID, Name: e.Name, Record: e.Record}); err != nil {
				return fmt.Errorf("policystore: put %s: %w", operatorName, err)
			}
		}
		return nil
	})
}

// PutTenant replaces a tenant's policy stored at revision (0 when none is)
// and returns the new record. A policy wider than the operator's is refused
// with ErrWiderThanOperator.
//
// The write is fenced on the operator revision it was checked against: the
// new policy is staged where no reader sees it, the operator revision is
// read again, and only then is it committed. When the operator policy moved
// the staged policy is dropped and the write fails with ErrRevisionConflict,
// so no reader ever sees a tenant policy judged only against an operator
// policy since replaced, even when the write is cut short.
func (s *Store) PutTenant(ctx context.Context, tenant string, revision uint64, p *cryptoagility.Policy) (*Record, error) {
	name, err := tenantName(tenant)
	if err != nil {
		return nil, err
	}
	if err := validate(p); err != nil {
		return nil, err
	}
	operator, err := s.Operator(ctx)
	if err != nil {
		return nil, err
	}
	if err := Within(p, &operator.Policy); err != nil {
		return nil, err
	}
	if s.beforeTenantCommit != nil {
		s.beforeTenantCommit()
	}
	staged, next, err := s.stage(ctx, name, revision, p)
	if err != nil {
		return nil, err
	}
	if s.beforeTenantFence != nil {
		s.beforeTenantFence()
	}
	fence, fenced, ferr := s.load(ctx, operatorName)
	if ferr == nil && fence.Revision == operator.Revision && (fenced == nil || fenced.Pending == nil) {
		if s.afterTenantFence != nil {
			s.afterTenantFence()
		}
		committed := &Entity{ID: staged.ID, Name: name, Record: *next}
		swapped, err := s.records.CompareAndSwap(ctx, staged, committed)
		if err != nil {
			return nil, fmt.Errorf("policystore: put %s: %w", name, err)
		}
		if !swapped {
			return nil, fmt.Errorf("%w: %s changed during the write", ErrRevisionConflict, name)
		}
		return next, nil
	}
	// The staged policy was never visible; dropping it is tidying only,
	// and the next write replaces it if this fails.
	_, _ = s.records.CompareAndSwap(ctx, staged, &Entity{ID: staged.ID, Name: name, Record: staged.Record})
	if ferr != nil {
		return nil, ferr
	}
	if fence.Revision == operator.Revision && fenced != nil && fenced.Pending != nil {
		return nil, fmt.Errorf("%w: an operator policy write is staged over revision %d during the write of %s; "+
			"retry once it commits, or rewrite the operator policy at revision %d if that write was interrupted",
			ErrRevisionConflict, fence.Revision, name, fence.Revision)
	}
	return nil, fmt.Errorf("%w: the operator policy moved from revision %d to %d during the write of %s",
		ErrRevisionConflict, operator.Revision, fence.Revision, name)
}

// stage stores p as the pending successor of the record name holds at
// revision, leaving the record readers see as it was, and returns the
// staged entity and the record a commit would store.
func (s *Store) stage(ctx context.Context, name string, revision uint64, p *cryptoagility.Policy) (*Entity, *Record, error) {
	current, entity, err := s.load(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	if current.Revision != revision {
		return nil, nil, fmt.Errorf("%w: %s is at revision %d, not %d", ErrRevisionConflict, name, current.Revision, revision)
	}
	next := Record{Revision: revision + 1, Policy: *p}
	staged := &Entity{Name: name, Record: *current, Pending: &next}
	var swapped bool
	if entity == nil {
		swapped, err = s.records.SaveIfAbsent(ctx, staged)
	} else {
		staged.ID = entity.ID
		swapped, err = s.records.CompareAndSwap(ctx, entity, staged)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("policystore: put %s: %w", name, err)
	}
	if !swapped {
		return nil, nil, fmt.Errorf("%w: %s changed during the write", ErrRevisionConflict, name)
	}
	return staged, &next, nil
}

// Within reports whether a tenant policy stays inside an operator policy
// (contract §4): every name on the tenant policy's allow-list for a use must
// be one the operator policy permits for what the tenant policy permits it
// for. That is new use, which the operator policy must then allow, unless
// the tenant policy itself retires the name: then it is verification up to
// the retirement's deadline, which the operator policy must permit as long
// (retiredWithin). A use whose allow-list is empty names nothing, and a
// minimum strength or a required class only narrows, so neither can widen.
// A nil policy limits nothing: a nil tenant policy is within any operator
// policy, and any tenant policy is within a nil one.
//
// A name the use's own signer never produces for new use (Allowed drops
// it with no policy at all: RSA-PSS for a service-account token) can sit
// on a tenant allow-list only to keep tokens or documents signed with it
// verifiable, as the token signer's FetchKeys requires for a historical
// version recorded as PS256. It widens nothing for new use, so the
// signer's filter does not judge it; it is within the operator policy
// unless that policy keeps it from verification: an operator allow-list
// of the use that leaves it out, or a retirement of it with no grace
// period (verifiableWithin).
func Within(tenant, operator *cryptoagility.Policy) error {
	if tenant == nil {
		return nil
	}
	for _, up := range tenant.Uses {
		for _, name := range up.Allowed {
			if retired, within := retiredWithin(operator, up, name); retired {
				if !within {
					return fmt.Errorf("%w: use %s: %s", ErrWiderThanOperator, up.Use, name)
				}
				continue
			}
			one := cryptoagility.NewSet(name)
			allowed, err := cryptoagility.Allowed(up.Use, one, operator, nil, nil)
			if err != nil {
				return err
			}
			if allowed.Contains(name) {
				continue
			}
			producible, err := cryptoagility.Allowed(up.Use, one, nil, nil, nil)
			if err != nil {
				return err
			}
			if producible.Contains(name) || !verifiableWithin(operator, up.Use, name) {
				return fmt.Errorf("%w: use %s: %s", ErrWiderThanOperator, up.Use, name)
			}
		}
	}
	return nil
}

// retiredWithin reports whether the tenant use policy up retires name, and if
// so whether what up still permits of it is within the operator policy. A
// retired name is out of new use, so only its verification is compared: up
// permits it until the retirement's VerifyUntil, and the operator policy
// must permit it at that time too (cryptoagility.PermitVerify), so a
// deadline later than the operator's is wider. A retirement whose grace
// period is over, or that has none, permits nothing and is within any
// operator policy. Each retirement of a name retired twice is judged.
func retiredWithin(operator *cryptoagility.Policy, up cryptoagility.UsePolicy, name cryptoagility.Name) (retired, within bool) {
	now := time.Now()
	for _, r := range up.Retired {
		if r.Name != name {
			continue
		}
		retired = true
		if now.Before(r.VerifyUntil) && cryptoagility.PermitVerify(up.Use, name, operator, nil, r.VerifyUntil) != nil {
			return true, false
		}
	}
	return retired, true
}

// verifiableWithin reports whether the operator policy leaves name, which
// the use's signer never produces, verifiable for the use now, by the
// rules the token signer's FetchKeys applies to a published version: a
// retirement of name keeps it so only while its grace period
// (Retirement.VerifyUntil) is still ahead, and otherwise an allow-list of
// the use must name it. Either way the use's required class and minimum
// strength and hash output must admit it, as they admit the RS256 the API
// server verifies the version as (same digest and modulus, both
// classical). A nil policy, or one that does not list the use, limits
// nothing.
func verifiableWithin(operator *cryptoagility.Policy, use cryptoagility.Use, name cryptoagility.Name) bool {
	if operator == nil {
		return true
	}
	now := time.Now()
	for _, up := range operator.Uses {
		if up.Use != use {
			continue
		}
		if i := slices.IndexFunc(up.Retired, func(r cryptoagility.Retirement) bool { return r.Name == name }); i >= 0 {
			if !now.Before(up.Retired[i].VerifyUntil) {
				return false
			}
		} else if len(up.Allowed) > 0 && !slices.Contains(up.Allowed, name) {
			return false
		}
		if !meetsMinimums(up, name) {
			return false
		}
	}
	return true
}

// meetsMinimums reports whether the use policy's required class, minimum
// strength and minimum hash output admit name, the strength rated
// as every check that names no key rates it (keylessStrength). A name the use's kinds do not rate meets none of them.
func meetsMinimums(up cryptoagility.UsePolicy, name cryptoagility.Name) bool {
	kind, err := up.Use.KindOf(name)
	if err != nil {
		return false
	}
	if up.RequiredClass != cryptoagility.ClassNone {
		class, err := cryptoagility.ClassOf(kind, name)
		if err != nil || class != up.RequiredClass {
			return false
		}
	}
	if up.MinStrength > 0 {
		bits, err := keylessStrength(kind, name)
		if err != nil || bits < up.MinStrength {
			return false
		}
	}
	if up.MinHashOutput > 0 {
		if bits, ok := cryptoagility.HashOutput(kind, name); ok && bits < up.MinHashOutput {
			return false
		}
	}
	return true
}

// keylessStrength rates name for a check that names no key, as
// cryptoagility.Allowed rates it with no key: an RSA signature name at
// the strength the largest supported modulus (types.RSAKeySize4096)
// reaches under its digest, not at the smallest modulus Strength assumes;
// any other name at its Strength. The modulus of the key a name is later
// published under is held to the policy then.
func keylessStrength(kind cryptoagility.Kind, name cryptoagility.Name) (int, error) {
	bits, err := cryptoagility.Strength(kind, name)
	if err != nil || kind != cryptoagility.KindSignature || !rsaSignatures[types.SignatureAlgorithmName(name).ToX509()] {
		return bits, err
	}
	largest, err := (&cryptoagility.Key{Algorithm: cryptoagility.Name(types.AlgorithmRSA), Bits: types.RSAKeySize4096}).Strength()
	if err != nil {
		return 0, err
	}
	if out, ok := cryptoagility.HashOutput(kind, name); ok {
		return min(largest, out/2), nil
	}
	return largest, nil
}

// rsaSignatures are the X.509 signature algorithms over an RSA key.
var rsaSignatures = map[x509.SignatureAlgorithm]bool{
	x509.MD2WithRSA: true, x509.MD5WithRSA: true, x509.SHA1WithRSA: true,
	x509.SHA256WithRSA: true, x509.SHA384WithRSA: true, x509.SHA512WithRSA: true,
	x509.SHA256WithRSAPSS: true, x509.SHA384WithRSAPSS: true, x509.SHA512WithRSAPSS: true,
}

// validate checks a policy for a write.
func validate(p *cryptoagility.Policy) error {
	if p == nil {
		return ErrNilPolicy
	}
	return p.Validate()
}

// load reads a record by name: the empty record when none is stored.
func (s *Store) load(ctx context.Context, name string) (*Record, *Entity, error) {
	stored, err := s.records.GetByNaturalKey(ctx, name)
	if qrdbsdk.IsDAONotFound(err) {
		return &Record{}, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("policystore: get %s: %w", name, err)
	}
	return &stored.Record, stored, nil
}

// tenantName returns the record name of a tenant's policy.
func tenantName(tenant string) (string, error) {
	if tenant == "" || strings.Contains(tenant, "/") {
		return "", fmt.Errorf("%w: %q", ErrInvalidTenant, tenant)
	}
	return tenantPrefix + tenant, nil
}
