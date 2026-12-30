package threshold

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// tlogAppender records entries; err makes Append fail.
type tlogAppender struct {
	logs    []string
	entries []string
	err     error
}

func (a *tlogAppender) Append(_ context.Context, log string, entry []byte) error {
	if a.err != nil {
		return a.err
	}
	a.logs = append(a.logs, log)
	a.entries = append(a.entries, string(entry))
	return nil
}

func (a *tlogAppender) last(t *testing.T) map[string]any {
	t.Helper()
	require.NotEmpty(t, a.entries)
	return a.at(t, len(a.entries)-1)
}

// at decodes the i-th entry.
func (a *tlogAppender) at(t *testing.T, i int) map[string]any {
	t.Helper()
	require.Greater(t, len(a.entries), i)
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(a.entries[i]), &m))
	return m
}

// TestTransparencyLog_RecordsCeremonies runs a key's ceremonies over the
// transparency log: each one leaves one ca-ceremony entry, the issuance's
// names the certificate, and no entry names a share holder.
func TestTransparencyLog_RecordsCeremonies(t *testing.T) {
	ctx := context.Background()
	rec := &tlogAppender{}
	log, err := NewTransparencyLog(rec)
	require.NoError(t, err)
	holders := []string{"alice", "bob", "carol"}
	a, shares, err := NewAuthority(ctx, types.FrostAlgorithmEd25519, CustodyRule{Threshold: 2, Holders: holders}, log)
	require.NoError(t, err)
	m := rec.last(t)
	require.Equal(t, "ca-ceremony", m["kind"])
	require.Equal(t, "keygen", m["ceremony"])
	require.Equal(t, a.KeyID(), m["key_id"])
	require.Equal(t, string(types.FrostAlgorithmEd25519), m["suite"])
	require.EqualValues(t, 2, m["threshold"])
	require.EqualValues(t, 3, m["holders"])

	pub, err := a.PublicKey()
	require.NoError(t, err)
	tmpl := rootTemplate()
	tmpl.SerialNumber = big.NewInt(31)
	cert, err := a.IssueCertificate(ctx, tmpl, nil, pub, pick(shares, "alice", "carol"))
	require.NoError(t, err)
	sum := sha256.Sum256(cert.Raw)
	require.Len(t, rec.entries, 3, "the ceremony and the certificate it issued")
	m = rec.at(t, 1)
	require.Equal(t, "issue", m["ceremony"])
	require.Equal(t, hex.EncodeToString(sum[:]), m["sha256"])
	require.Equal(t, "1f", m["serial"], "the serial is hex, in the form a cert-issued entry uses")
	require.EqualValues(t, 2, m["participants"])

	// check reads the last entry, the count-th of the log.
	check := func(count int, ceremony string, threshold, holders, participants, removed int) map[string]any {
		t.Helper()
		require.Len(t, rec.entries, count, "one entry per ceremony, and one for the certificate")
		m := rec.last(t)
		require.Equal(t, "ca-ceremony", m["kind"])
		require.Equal(t, ceremony, m["ceremony"])
		require.Equal(t, a.KeyID(), m["key_id"])
		require.EqualValues(t, threshold, m["threshold"], "threshold")
		require.EqualValues(t, holders, m["holders"], "holders")
		require.EqualValues(t, participants, m["participants"], "participants")
		require.EqualValues(t, removed, m["removed"], "removed")
		return m
	}
	msg := []byte("a message")
	_, err = a.Sign(ctx, msg, pick(shares, "bob", "carol"))
	require.NoError(t, err)
	m = check(4, "sign", 2, 3, 2, 0)
	sum = sha256.Sum256(msg)
	require.Equal(t, hex.EncodeToString(sum[:]), m["sha256"])

	shares, err = a.Refresh(ctx, pick(shares, holders...))
	require.NoError(t, err)
	check(5, "refresh", 2, 3, 3, 0)

	// carol leaves, dave and erin join, and the threshold rises.
	next := CustodyRule{Threshold: 3, Holders: []string{"alice", "bob", "dave", "erin"}}
	_, err = a.Reshare(ctx, next, pick(shares, "alice", "carol"))
	require.NoError(t, err)
	check(6, "reshare", 3, 4, 2, 1)

	require.Equal(t, []string{
		tlog.LogCeremony, tlog.LogCeremony, tlog.LogIssuance, tlog.LogCeremony, tlog.LogCeremony, tlog.LogCeremony,
	}, rec.logs)
	for _, e := range rec.entries {
		for _, h := range append(holders, "dave", "erin") {
			require.NotContains(t, e, h, "a permanent entry names no holder")
		}
	}
}

// TestTransparencyLog_AppendFailureFailsTheCeremony checks that a ceremony
// whose entry the log refuses hands out nothing.
func TestTransparencyLog_AppendFailureFailsTheCeremony(t *testing.T) {
	down := errors.New("log unavailable")
	log, err := NewTransparencyLog(&tlogAppender{err: down})
	require.NoError(t, err)
	a, shares, err := NewAuthority(context.Background(), types.FrostAlgorithmEd25519,
		CustodyRule{Threshold: 2, Holders: []string{"alice", "bob"}}, log)
	require.ErrorIs(t, err, ErrCeremonyLog)
	require.ErrorIs(t, err, down)
	require.Nil(t, a)
	require.Nil(t, shares)
}

type noVlog struct{}

func (noVlog) Vlog() transport.VlogClient { return nil }

// refusedLogKey is a log key whose type is refused with err.
type refusedLogKey struct{ err error }

func (k refusedLogKey) KeyType(context.Context) (qrdbsdk.HeadSignatureType, error) {
	var none qrdbsdk.HeadSignatureType
	return none, k.err
}

// TestTransparencyLog_UnsupportedLogKeyFailsTheCeremony checks that a CA key
// that cannot sign the log's heads, for which the node appender skips an
// entry, fails the ceremony.
func TestTransparencyLog_UnsupportedLogKeyFailsTheCeremony(t *testing.T) {
	node := tlog.NewNodeAppender(noVlog{}, tlog.NodeAppenderConfig{
		Tenant: "system", Keys: refusedLogKey{&tlog.UnsupportedKeyError{CA: "log-ca", Key: "RSA-2048"}},
	})
	log, err := NewTransparencyLog(node)
	require.NoError(t, err)
	_, shares, err := NewAuthority(context.Background(), types.FrostAlgorithmEd25519,
		CustodyRule{Threshold: 2, Holders: []string{"alice", "bob"}}, log)
	require.ErrorIs(t, err, ErrCeremonyLog)
	require.True(t, tlog.IsUnsupportedKey(err), "the error names the key: %v", err)
	require.Nil(t, shares)
}

// TestNewTransparencyLog_RefusesNilAppender checks that no log is not taken
// for a log that skips.
func TestNewTransparencyLog_RefusesNilAppender(t *testing.T) {
	log, err := NewTransparencyLog(nil)
	require.ErrorIs(t, err, ErrCeremonyLog)
	require.Nil(t, log)
}

// TestTransparencyLog_RefusesMalformedSerial checks that a record whose
// serial cannot be written as hex is refused, not logged without it.
func TestTransparencyLog_RefusesMalformedSerial(t *testing.T) {
	rec := &tlogAppender{}
	log, err := NewTransparencyLog(rec)
	require.NoError(t, err)
	err = log.Append(context.Background(), Record{Kind: CeremonyIssue, KeyID: "k1", Serial: "0x1f"})
	require.ErrorContains(t, err, `serial "0x1f"`)
	require.Empty(t, rec.entries)
}

// TestTransparencyLog_WholeKeyRecord checks that a whole-key authority's
// record names its key algorithm and no suite.
func TestTransparencyLog_WholeKeyRecord(t *testing.T) {
	rec := &tlogAppender{}
	log, err := NewTransparencyLog(rec)
	require.NoError(t, err)
	_, pubs := holderKeys(t, "ann", "bob")
	a, err := NewWholeKeyAuthority(context.Background(), caKeys(t)["ecdsa-p384"],
		CustodyRule{Threshold: 2, Holders: []string{"ann", "bob"}}, pubs, log)
	require.NoError(t, err)
	m := rec.last(t)
	require.Equal(t, "keygen", m["ceremony"])
	require.Equal(t, a.Algorithm(), m["algorithm"])
	require.NotContains(t, m, "suite")
}
