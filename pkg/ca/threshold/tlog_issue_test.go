package threshold

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	pkica "github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var errIssuanceLogDown = errors.New("issuance log down")

// issuanceGate records entries; an entry of the issuance log first waits for
// release, then fails while down is set.
type issuanceGate struct {
	tlogAppender
	entered chan struct{}
	release chan struct{}
	down    bool
}

func newIssuanceGate() *issuanceGate {
	return &issuanceGate{entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (g *issuanceGate) Append(ctx context.Context, log string, entry []byte) error {
	if log == tlog.LogIssuance {
		g.entered <- struct{}{}
		<-g.release
		if g.down {
			return errIssuanceLogDown
		}
	}
	return g.tlogAppender.Append(ctx, log, entry)
}

type issued struct {
	cert *x509.Certificate
	err  error
}

// requireNotReturnedBeforeLogged runs issue over g and checks that it does
// not return while its cert-issued entry is being appended, that the entry
// names the certificate with the given labels, and that an issuance whose
// entry the log refuses, after it took the ceremony's, returns nothing.
func requireNotReturnedBeforeLogged(t *testing.T, g *issuanceGate, profile, tenant string, issue func() (*x509.Certificate, error)) {
	t.Helper()
	done := make(chan issued, 1)
	go func() {
		cert, err := issue()
		done <- issued{cert, err}
	}()
	select {
	case <-g.entered:
	case got := <-done:
		t.Fatalf("the issuance returned (error %v) with no cert-issued entry appended", got.err)
	}
	select {
	case <-done:
		t.Fatal("the certificate was returned before its entry was in the log")
	default:
	}
	close(g.release)
	got := <-done
	require.NoError(t, got.err)
	sum := sha256.Sum256(got.cert.Raw)
	require.Equal(t, tlog.LogIssuance, g.logs[len(g.logs)-1])
	require.Equal(t, map[string]any{
		"kind":    tlog.KindCertIssued,
		"sha256":  hex.EncodeToString(sum[:]),
		"serial":  got.cert.SerialNumber.Text(16),
		"profile": profile,
		"tenant":  tenant,
	}, g.last(t))

	entries := len(g.entries)
	g.down = true
	cert, err := issue()
	require.ErrorIs(t, err, ErrCeremonyLog)
	require.ErrorIs(t, err, errIssuanceLogDown)
	require.Nil(t, cert, "a certificate whose entry is not in the log is discarded")
	require.Len(t, g.entries, entries+1)
	require.Equal(t, "issue", g.last(t)["ceremony"], "only the ceremony's entry was taken")
}

func TestThresholdIssue_NotReturnedBeforeLogged(t *testing.T) {
	ctx := context.Background()
	g := newIssuanceGate()
	log, err := NewTransparencyLog(g)
	require.NoError(t, err)
	a, shares, err := NewAuthority(ctx, types.FrostAlgorithmEd25519,
		CustodyRule{Threshold: 2, Holders: []string{"alice", "bob"}}, log)
	require.NoError(t, err)
	leaf, pub := leafTemplate(31)
	requireNotReturnedBeforeLogged(t, g, "server", "acme", func() (*x509.Certificate, error) {
		return a.IssueCertificate(ctx, leaf, rootTemplate(), pub, pick(shares, "alice", "bob"),
			WithProfile("server"), WithTenant("acme"))
	})
}

func TestWholeKeyIssue_NotReturnedBeforeLogged(t *testing.T) {
	ctx := context.Background()
	g := newIssuanceGate()
	log, err := NewTransparencyLog(g)
	require.NoError(t, err)
	signers, pubs := holderKeys(t, "ann", "bob")
	a, err := NewWholeKeyAuthority(ctx, caKeys(t)["ecdsa-p384"],
		CustodyRule{Threshold: 2, Holders: []string{"ann", "bob"}}, pubs, log)
	require.NoError(t, err)
	leaf, pub := leafTemplate(31)
	labels := []IssueOption{WithProfile("server"), WithTenant("acme")}
	p, err := a.ProposeIssue(leaf, rootTemplate(), pub, labels...)
	require.NoError(t, err)
	requireNotReturnedBeforeLogged(t, g, "server", "acme", func() (*x509.Certificate, error) {
		return a.IssueCertificate(ctx, leaf, rootTemplate(), pub, approve(t, p, signers, "ann", "bob"), labels...)
	})
}

// TestWholeKeyIssue_ApprovalCoversTheLabels checks that a certificate is
// issued only under the profile and tenant the quorum approved.
func TestWholeKeyIssue_ApprovalCoversTheLabels(t *testing.T) {
	ctx := context.Background()
	a, signers, log := newWholeCA(t, caKeys(t)["ecdsa-p384"], 2, "ann", "bob")
	leaf, pub := leafTemplate(7)
	p, err := a.ProposeIssue(leaf, rootTemplate(), pub, WithProfile("server"), WithTenant("acme"))
	require.NoError(t, err)
	approvals := approve(t, p, signers, "ann", "bob")
	for name, opts := range map[string][]IssueOption{
		"other profile":           {WithProfile("client"), WithTenant("acme")},
		"other tenant":            {WithProfile("server"), WithTenant("globex")},
		"no labels":               nil,
		"text moved between both": {WithProfile("serveracme"), WithTenant("")},
	} {
		t.Run(name, func(t *testing.T) {
			cert, err := a.IssueCertificate(ctx, leaf, rootTemplate(), pub, approvals, opts...)
			require.ErrorIs(t, err, ErrApprovalRefused)
			require.Nil(t, cert)
		})
	}
	require.Equal(t, []CeremonyKind{CeremonyKeygen}, log.kinds())

	_, err = a.IssueCertificate(ctx, leaf, rootTemplate(), pub, approvals, WithProfile("server"), WithTenant("acme"))
	require.NoError(t, err)
	require.Equal(t, "server", log.last().Profile)
	require.Equal(t, "acme", log.last().Tenant)
}

// TestThresholdIssue_ProfileWithoutALabel checks the profile recorded when
// the caller names none: the CA profile for a CA certificate, else none.
func TestThresholdIssue_ProfileWithoutALabel(t *testing.T) {
	ctx := context.Background()
	rec := &tlogAppender{}
	log, err := NewTransparencyLog(rec)
	require.NoError(t, err)
	a, shares, err := NewAuthority(ctx, types.FrostAlgorithmEd25519,
		CustodyRule{Threshold: 2, Holders: []string{"alice", "bob"}}, log)
	require.NoError(t, err)
	issue := func(tmpl, parent *x509.Certificate, pub crypto.PublicKey) map[string]any {
		_, err := a.IssueCertificate(ctx, tmpl, parent, pub, pick(shares, "alice", "bob"), nil)
		require.NoError(t, err)
		return rec.last(t)
	}
	caPub, err := a.PublicKey()
	require.NoError(t, err)
	require.Equal(t, pkica.ProfileNameCA, issue(rootTemplate(), nil, caPub)["profile"])
	leaf, pub := leafTemplate(9)
	m := issue(leaf, rootTemplate(), pub)
	require.Equal(t, tlog.KindCertIssued, m["kind"])
	require.NotContains(t, m, "profile")
	require.NotContains(t, m, "tenant")
}
