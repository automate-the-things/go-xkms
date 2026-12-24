package vtpm

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNewManager_NamesEveryExistingTenantIDThatCollides checks the startup
// collision check: a state directory left by a tenant whose ID is now
// refused is named in an error log, and the Manager's own entries and
// ordinary tenants are not -- including a tenant whose ID is a name the old
// layout used for the Manager's records or named instances, whose state
// directory may be the tenant's own.
func TestNewManager_NamesEveryExistingTenantIDThatCollides(t *testing.T) {
	stateDir := t.TempDir()
	for _, name := range []string{"acme", "a:b", "_generations", "_instance-vm1", instancesDir, generationsDir} {
		require.NoError(t, os.Mkdir(filepath.Join(stateDir, name), 0o700))
	}
	var logs bytes.Buffer
	m, err := NewManager(Config{
		StateDir: stateDir,
		RunDir:   t.TempDir(),
		Binary:   writeScript(t, "exit 0"),
		Logger:   slog.New(slog.NewTextHandler(&logs, nil)),
	}, &fixedKeys{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, m.Close()) })

	var named []string
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if !strings.Contains(line, "vTPM state directory collides") {
			continue
		}
		require.Contains(t, line, "level=ERROR")
		for _, name := range []string{"a:b", "_generations", "_instance-vm1", "acme", instancesDir, generationsDir} {
			if strings.Contains(line, "tenant="+name+" ") || strings.Contains(line, `tenant="`+name+`"`) {
				named = append(named, name)
			}
		}
	}
	require.ElementsMatch(t, []string{"a:b"}, named)
}
