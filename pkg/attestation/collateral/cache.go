// Package collateral holds each tenant's confidential-VM vendor collateral:
// AMD's ASK and ASVK certificates and AMD's revocation lists, and Intel's
// PCK and root revocation lists, TDX TCB info and TD Quoting Enclave
// identity.
//
// Appraisal reads the cache and never the network: a View has no route to
// a Fetcher. The host fills the cache with Put, or with Refresh, which is
// the only caller of the Fetcher. Collateral that is missing, expired, not
// yet valid or not signed by the vendor is never a pass: every such check
// wraps ErrCollateralUnavailable.
package collateral

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
)

var (
	// ErrCollateralUnavailable reports collateral the cache does not hold
	// for the tenant, or holds expired, not yet valid, or under a signature
	// that does not verify.
	ErrCollateralUnavailable = errors.New("collateral: collateral unavailable")

	// ErrRevoked reports a certificate a current vendor list revokes.
	ErrRevoked = errors.New("collateral: certificate revoked")

	// ErrTCBStatus reports a platform or Quoting Enclave whose TCB the
	// vendor's document marks Revoked, or that matches none of its levels.
	ErrTCBStatus = errors.New("collateral: TCB revoked or not covered")

	// ErrMalformed reports collateral that Put cannot parse.
	ErrMalformed = errors.New("collateral: malformed collateral")
)

// Signed is a signed Intel document (TCB info or QE identity) as Intel's
// PCS serves it, with its signer's certificate chain, signer first.
type Signed struct {
	Document    []byte
	IssuerChain [][]byte
}

// Bundle is collateral for one tenant, DER for certificates and lists.
type Bundle struct {
	// Certificates are AMD intermediates (ASK, ASVK) and roots, so a caller
	// may send only the VCEK or VLEK.
	Certificates [][]byte
	// RevocationLists are AMD's and Intel's lists.
	RevocationLists [][]byte
	// TCBInfo are Intel TDX TCB info documents, one per FMSPC.
	TCBInfo []Signed
	// QEIdentity are Intel TD Quoting Enclave identity documents.
	QEIdentity []Signed
}

// Fetcher fetches a tenant's collateral from the vendors. The host supplies
// it; only Refresh calls it, never an appraisal.
type Fetcher interface {
	Fetch(ctx context.Context, tenant string) (Bundle, error)
}

// Cache holds collateral per tenant. It is safe for concurrent use.
type Cache struct {
	fetcher Fetcher

	mu      sync.RWMutex
	tenants map[string]*entries
}

// entries is one tenant's parsed collateral.
type entries struct {
	certs      []*x509.Certificate
	crls       map[string]*x509.RevocationList // by the issuer's raw subject
	tcbInfo    map[string]*signedDoc[tcbInfo]  // by upper-case FMSPC hex
	qeIdentity map[string]*signedDoc[qeIdentity]
}

// NewCache returns an empty cache. fetcher may be nil, when the host fills
// the cache only with Put.
func NewCache(fetcher Fetcher) *Cache {
	return &Cache{fetcher: fetcher, tenants: make(map[string]*entries)}
}

// Put parses b and adds it to tenant's collateral. A list or document
// replaces an older one of the same issuer, FMSPC or enclave, never a
// newer one. A bundle with any malformed item is refused whole, leaving
// the tenant's collateral as it was. The cache keeps its own copy of b's
// bytes, so the caller may reuse its buffers.
func (c *Cache) Put(tenant string, b Bundle) error {
	if tenant == "" {
		return fmt.Errorf("%w: no tenant", ErrMalformed)
	}
	parsed, err := parseBundle(b)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.tenants[tenant]
	if e == nil {
		e = &entries{
			crls:       make(map[string]*x509.RevocationList),
			tcbInfo:    make(map[string]*signedDoc[tcbInfo]),
			qeIdentity: make(map[string]*signedDoc[qeIdentity]),
		}
		c.tenants[tenant] = e
	}
	e.merge(parsed)
	return nil
}

// Refresh fetches tenant's collateral with the cache's Fetcher and puts it.
func (c *Cache) Refresh(ctx context.Context, tenant string) error {
	if c.fetcher == nil {
		return errors.New("collateral: the cache has no fetcher")
	}
	b, err := c.fetcher.Fetch(ctx, tenant)
	if err != nil {
		return fmt.Errorf("collateral: fetch for tenant %q: %w", tenant, err)
	}
	return c.Put(tenant, b)
}

// Tenant returns the read-only view of tenant's collateral that appraisal
// uses. The view reads the cache at each call, so a later Put is seen; it
// never fetches.
func (c *Cache) Tenant(tenant string) *View {
	return &View{cache: c, tenant: tenant}
}

// parsed is a Bundle after parsing.
type parsed struct {
	certs      []*x509.Certificate
	crls       []*x509.RevocationList
	tcbInfo    []*signedDoc[tcbInfo]
	qeIdentity []*signedDoc[qeIdentity]
}

// parseBundle parses copies of b's bytes: the x509 parsers return values
// that share memory with their input.
func parseBundle(b Bundle) (*parsed, error) {
	p := &parsed{}
	for i, der := range b.Certificates {
		cert, err := x509.ParseCertificate(bytes.Clone(der))
		if err != nil {
			return nil, fmt.Errorf("%w: certificate %d: %w", ErrMalformed, i, err)
		}
		p.certs = append(p.certs, cert)
	}
	for i, der := range b.RevocationLists {
		crl, err := x509.ParseRevocationList(bytes.Clone(der))
		if err != nil {
			return nil, fmt.Errorf("%w: revocation list %d: %w", ErrMalformed, i, err)
		}
		p.crls = append(p.crls, crl)
	}
	for i, s := range b.TCBInfo {
		d, err := parseSigned(s, "tcbInfo", parseTCBInfo)
		if err != nil {
			return nil, fmt.Errorf("%w: TCB info %d: %w", ErrMalformed, i, err)
		}
		p.tcbInfo = append(p.tcbInfo, d)
	}
	for i, s := range b.QEIdentity {
		d, err := parseSigned(s, "enclaveIdentity", parseQEIdentity)
		if err != nil {
			return nil, fmt.Errorf("%w: QE identity %d: %w", ErrMalformed, i, err)
		}
		p.qeIdentity = append(p.qeIdentity, d)
	}
	return p, nil
}

func (e *entries) merge(p *parsed) {
	for _, cert := range p.certs {
		known := false
		for _, have := range e.certs {
			if have.Equal(cert) {
				known = true
				break
			}
		}
		if !known {
			e.certs = append(e.certs, cert)
		}
	}
	for _, crl := range p.crls {
		key := string(crl.RawIssuer)
		if have, ok := e.crls[key]; !ok || crl.ThisUpdate.After(have.ThisUpdate) {
			e.crls[key] = crl
		}
	}
	for _, d := range p.tcbInfo {
		key := d.body.FMSPC
		if have, ok := e.tcbInfo[key]; !ok || d.issueDate.After(have.issueDate) {
			e.tcbInfo[key] = d
		}
	}
	for _, d := range p.qeIdentity {
		key := d.body.ID
		if have, ok := e.qeIdentity[key]; !ok || d.issueDate.After(have.issueDate) {
			e.qeIdentity[key] = d
		}
	}
}

// View is one tenant's collateral, read-only. Its checks take the time to
// judge validity at, so a caller's clock decides expiry.
type View struct {
	cache  *Cache
	tenant string
}

// Snapshot returns a view of the tenant's collateral as the cache holds it
// now. No later Put reaches it, so several checks through it, and the
// certificates it returns, belong to one state of the cache.
func (v *View) Snapshot() *View {
	if v == nil || v.cache == nil {
		return v
	}
	own := NewCache(nil)
	_ = v.read(func(e *entries) error {
		if e != nil {
			// Put replaces an entry and never changes one, so copies of the
			// containers are enough.
			own.tenants[v.tenant] = &entries{
				certs:      slices.Clone(e.certs),
				crls:       maps.Clone(e.crls),
				tcbInfo:    maps.Clone(e.tcbInfo),
				qeIdentity: maps.Clone(e.qeIdentity),
			}
		}
		return nil
	})
	return own.Tenant(v.tenant)
}

// read runs f under the cache's read lock with the tenant's entries, nil
// when the cache holds none for the tenant.
func (v *View) read(f func(e *entries) error) error {
	if v == nil || v.cache == nil {
		return fmt.Errorf("%w: no collateral cache", ErrCollateralUnavailable)
	}
	v.cache.mu.RLock()
	defer v.cache.mu.RUnlock()
	return f(v.cache.tenants[v.tenant])
}

// Certificates returns copies of the tenant's cached AMD certificates, so a
// caller that changes one does not change the cache.
func (v *View) Certificates() []*x509.Certificate {
	var out []*x509.Certificate
	_ = v.read(func(e *entries) error {
		if e != nil {
			out = copyCerts(e.certs)
		}
		return nil
	})
	return out
}

// copyCerts parses each certificate again from a copy of its DER, which
// shares nothing with the original, its public key included. That DER parsed
// at Put and never leaves the cache, so an error here is a defect. The
// certificate is then left out, so a chain that needs it does not verify,
// and the error is logged.
func copyCerts(certs []*x509.Certificate) []*x509.Certificate {
	out := make([]*x509.Certificate, 0, len(certs))
	for _, cert := range certs {
		own, err := x509.ParseCertificate(bytes.Clone(cert.Raw))
		if err != nil {
			slog.Error("collateral: a cached certificate no longer parses", "subject", cert.Subject.String(), "error", err)
			continue
		}
		out = append(out, own)
	}
	return out
}

// crlFor returns the cached list issuer issued, or nil.
func (e *entries) crlFor(issuer *x509.Certificate) *x509.RevocationList {
	if e == nil {
		return nil
	}
	return e.crls[string(issuer.RawSubject)]
}
