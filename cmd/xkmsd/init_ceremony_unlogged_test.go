package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// The ceremony CA takes the unlogged opt-out, so building it warns on the
// ceremony's logger that it issues without a log entry.
func TestNewBootstrapCA_WarnsUnloggedIssuance(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	if _, err := newBootstrapCA(context.Background(), &ceremonyEnv{logger: logger}, testutil.NewMemoryDAOFactory()); err != nil {
		t.Fatalf("newBootstrapCA: %v", err)
	}
	out := buf.String()
	if n := strings.Count(out, "certificates are issued without a transparency log entry"); n != 1 {
		t.Fatalf("want one unlogged-issuance warning, got %d: %s", n, out)
	}
	if !strings.Contains(out, "spec_row=transparency-log") {
		t.Fatalf("the warning names no SPEC row: %s", out)
	}
}
