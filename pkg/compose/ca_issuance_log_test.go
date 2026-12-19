package compose

import (
	"context"
	"crypto/sha256"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// composeIssuanceLog records the cert-issued entries it is given.
type composeIssuanceLog struct {
	mu      sync.Mutex
	entries []ca.IssuedEntry
}

func (l *composeIssuanceLog) AppendIssued(_ context.Context, entry *ca.IssuedEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, *entry)
	return nil
}

// BuildCA carries the caller's transparency log policy to the CA (#2661):
// with neither a log nor the opt-out the CA refuses to issue its own root,
// a log receives the root's entry, and only an explicit opt-out issues
// unlogged.
func TestBuildCA_IssuanceLogPolicy(t *testing.T) {
	params := func(t *testing.T) CAParams {
		return CAParams{
			Config:          hostdeps.NewCAConfig("Issuance Log Root"),
			DAOs:            testutil.NewMemoryDAOFactory(),
			Storage:         memoryStorage(t),
			BackendForStore: backendForStore(hostdeps.NewService(t)),
		}
	}

	t.Run("neither refuses", func(t *testing.T) {
		_, err := BuildCA(context.Background(), params(t))
		require.ErrorIs(t, err, ca.ErrIssuanceLogRequired)
	})

	t.Run("log", func(t *testing.T) {
		log := &composeIssuanceLog{}
		p := params(t)
		p.IssuanceLog = log
		trustedCA, err := BuildCA(context.Background(), p)
		require.NoError(t, err)
		root, err := trustedCA.CACertificate()
		require.NoError(t, err)

		log.mu.Lock()
		defer log.mu.Unlock()
		require.NotEmpty(t, log.entries)
		assert.Equal(t, sha256.Sum256(root.Raw), log.entries[0].CertificateSHA256)
	})

	t.Run("opt-out", func(t *testing.T) {
		p := params(t)
		p.UnloggedIssuance = true
		_, err := BuildCA(context.Background(), p)
		require.NoError(t, err)
	})
}

// A host composing through Build can give its CA a transparency log
// (Deps.CAIssuanceLog), not only the opt-out.
func TestBuild_CAIssuanceLog(t *testing.T) {
	log := &composeIssuanceLog{}
	st, err := Build(context.Background(), Deps{
		Service:       hostdeps.NewService(t),
		DAOs:          testutil.NewMemoryDAOFactory(),
		Storage:       memoryStorage(t),
		CA:            hostdeps.NewCAConfig("Composed Logged Root"),
		CAIssuanceLog: log,
	})
	require.NoError(t, err)
	require.NotNil(t, st.CA, "%v", st.Disabled)
	root, err := st.CA.CACertificate()
	require.NoError(t, err)

	log.mu.Lock()
	defer log.mu.Unlock()
	require.NotEmpty(t, log.entries)
	assert.Equal(t, sha256.Sum256(root.Raw), log.entries[0].CertificateSHA256)
}
