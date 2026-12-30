package clusterca

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The pre-staged bootstrap CA takes the unlogged opt-out, so staging it
// warns on the provisioner's logger that it issues without a log entry.
func TestStageBootstrapCA_WarnsUnloggedIssuance(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	p, err := New(firstNodeOptions(t, t.TempDir(), softwareBackends(t)), logger)
	require.NoError(t, err)

	_, err = p.stageBootstrapCA(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(buf.String(),
		"certificates are issued without a transparency log entry"), buf.String())
	assert.Contains(t, buf.String(), "spec_row=transparency-log")
}
