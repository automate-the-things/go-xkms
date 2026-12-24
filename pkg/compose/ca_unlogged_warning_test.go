package compose

import (
	"context"
	"log/slog"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// warningRecorder is a slog.Handler that keeps the message of every record
// at Warn level or above.
type warningRecorder struct {
	mu       sync.Mutex
	messages []string
}

func (h *warningRecorder) Enabled(context.Context, slog.Level) bool { return true }

func (h *warningRecorder) Handle(_ context.Context, r slog.Record) error {
	if r.Level >= slog.LevelWarn {
		h.mu.Lock()
		h.messages = append(h.messages, r.Message)
		h.mu.Unlock()
	}
	return nil
}

func (h *warningRecorder) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *warningRecorder) WithGroup(string) slog.Handler      { return h }

func (h *warningRecorder) count(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, m := range h.messages {
		if m == msg {
			n++
		}
	}
	return n
}

// A CA built with the opt-out says on the caller's logger that it issues
// without a log entry; one built with a log says nothing of the kind.
func TestBuildCA_UnloggedIssuanceWarns(t *testing.T) {
	params := func(t *testing.T, rec *warningRecorder) CAParams {
		return CAParams{
			Config:          hostdeps.NewCAConfig("Unlogged Warning Root"),
			DAOs:            testutil.NewMemoryDAOFactory(),
			Storage:         memoryStorage(t),
			BackendForStore: backendForStore(hostdeps.NewService(t)),
			Logger:          slog.New(rec),
		}
	}

	t.Run("opt-out warns", func(t *testing.T) {
		rec := &warningRecorder{}
		p := params(t, rec)
		p.UnloggedIssuance = true
		_, err := BuildCA(context.Background(), p)
		require.NoError(t, err)
		assert.Equal(t, 1, rec.count(unloggedIssuanceWarning))
	})

	t.Run("log is quiet", func(t *testing.T) {
		rec := &warningRecorder{}
		p := params(t, rec)
		p.IssuanceLog = &composeIssuanceLog{}
		_, err := BuildCA(context.Background(), p)
		require.NoError(t, err)
		assert.Zero(t, rec.count(unloggedIssuanceWarning))
	})
}

// A host composing through Build with the opt-out, as an apimodule host
// without WithCAIssuanceLog does, gets the warning on its logger.
func TestBuild_CAUnloggedIssuanceWarns(t *testing.T) {
	rec := &warningRecorder{}
	st, err := Build(context.Background(), Deps{
		Service:            hostdeps.NewService(t),
		DAOs:               testutil.NewMemoryDAOFactory(),
		Storage:            memoryStorage(t),
		CA:                 hostdeps.NewCAConfig("Composed Unlogged Root"),
		CAUnloggedIssuance: true,
		Logger:             slog.New(rec),
	})
	require.NoError(t, err)
	require.NotNil(t, st.CA, "%v", st.Disabled)
	assert.Equal(t, 1, rec.count(unloggedIssuanceWarning))
}
