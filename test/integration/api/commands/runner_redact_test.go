package commands

import (
	"fmt"
	"strings"
	"testing"
)

// logRecorder captures what RunCommand logs in verbose mode.
type logRecorder struct {
	testing.TB
	lines []string
}

func (l *logRecorder) Helper() {}

func (l *logRecorder) Logf(format string, args ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

// TestRunCommand_VerboseRedactsToken drives the verbose path with a sentinel
// token on every remote transport: the logged command line must not carry it,
// in either the "--token value" or the "--token=value" form.
func TestRunCommand_VerboseRedactsToken(t *testing.T) {
	const sentinel = "SENTINEL-BEARER-7f3c"
	r := &TestRunner{
		CLIBinPath:  "true",
		RESTBaseURL: "https://localhost:8443",
		Verbose:     true,
		Token:       sentinel,
		ClientCert:  "/certs/client.crt",
		ClientKey:   "/certs/client.key",
	}
	for _, p := range []ProtocolType{ProtocolUnix, ProtocolREST, ProtocolGRPC, ProtocolQUIC, ProtocolMCP} {
		rec := &logRecorder{TB: t}
		r.RunCommand(rec, r.protocolArgs(p, []string{"key", "list"})...)
		rec2 := &logRecorder{TB: t}
		r.RunCommand(rec2, "--token="+sentinel, "key", "list")
		logged := strings.Join(append(rec.lines, rec2.lines...), "\n")
		if strings.Contains(logged, sentinel) {
			t.Errorf("%s: verbose log carries the token:\n%s", p, logged)
		}
		if !strings.Contains(logged, "--token") {
			t.Errorf("%s: verbose log lost the --token flag name:\n%s", p, logged)
		}
	}
}
