package commands

import (
	"fmt"
	"os"
	"path/filepath"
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

func TestRunCommand_VerboseRedactsMACKey(t *testing.T) {
	const secret = "s3cr3t"
	// The CLI output comes from a file, so only stdout can carry the key.
	out := filepath.Join(t.TempDir(), "eab-create.txt")
	if err := os.WriteFile(out, []byte("EAB key created\n  Key ID:    kid-123\n  MAC Key:   "+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &TestRunner{CLIBinPath: "cat", Verbose: true}
	rec := &logRecorder{TB: t}
	stdout, _, err := r.RunCommand(rec, out)
	if err != nil {
		t.Fatalf("cat: %v", err)
	}
	if !strings.Contains(stdout, secret) {
		t.Fatalf("stdout lost the MAC key the caller needs: %q", stdout)
	}
	logged := strings.Join(rec.lines, "\n")
	if strings.Contains(logged, secret) {
		t.Errorf("verbose log carries the MAC key:\n%s", logged)
	}
	if !strings.Contains(logged, "MAC Key:") || !strings.Contains(logged, "kid-123") {
		t.Errorf("verbose log lost the MAC Key label or the key ID:\n%s", logged)
	}
}

// TestRedact_InvitationsAndRecoveryCodes: the activation invitation of
// "user register" and the vault recovery code, in text and JSON, and the
// credential flags the matrix passes never reach a log; the labels and the
// non-secret fields do (go-xkms#3282).
func TestRedact_InvitationsAndRecoveryCodes(t *testing.T) {
	const (
		invite = "INVITE-SENTINEL-41"
		code   = "RECOVERY-SENTINEL-7Q"
	)
	outputs := []string{
		"\nActivation invitation (shown once — only its digest is stored):\n  Token:      " + invite +
			"\n  Link:       https://xkms.example/activate?token=" + invite + "\n  Expires:    2026-12-18T00:00:00Z\n",
		`{"invite_token": "` + invite + `", "invite_url": "https://xkms.example/activate?token=` + invite + `", "invite_expires_at": "2026-12-18T00:00:00Z"}`,
		`{"invite": {"token":"` + invite + `","url":"https://xkms.example/a?t=` + invite + `"}}`,
		"Passphrase enrolled:\n  ID:      f-1\n\n================================ RECOVERY CODE ================================\n  " + code + "\n\n  Store this now\n",
		`{"factor": {"id": "f-1"}, "recovery_code": "` + code + `"}`,
	}
	for _, out := range outputs {
		got := RedactOutput(out)
		if strings.Contains(got, invite) || strings.Contains(got, code) {
			t.Errorf("redacted output still carries a credential:\n%s", got)
		}
		if !strings.Contains(got, "[REDACTED]") {
			t.Errorf("redacted output lost its placeholder:\n%s", got)
		}
	}
	if got := RedactOutput("  ID:      f-1\n  Expires:    2026"); got != "  ID:      f-1\n  Expires:    2026" {
		t.Errorf("non-secret fields changed: %q", got)
	}

	args := []string{"password", "vault", "recover", "--recovery-code", code, "--passphrase=" + invite, "--new-pin", "1234", "--current-pin=5678", "--label", "it"}
	logged := strings.Join(RedactArgs(args), " ")
	for _, secret := range []string{code, invite, "1234", "5678"} {
		if strings.Contains(logged, secret) {
			t.Errorf("redacted args carry %q: %s", secret, logged)
		}
	}
	if !strings.Contains(logged, "--recovery-code") || !strings.Contains(logged, "--label it") {
		t.Errorf("redacted args lost a flag name or a non-secret value: %s", logged)
	}
	if args[4] != code {
		t.Errorf("RedactArgs changed the caller's args: %v", args)
	}
}
