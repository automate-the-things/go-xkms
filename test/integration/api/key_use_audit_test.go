//go:build integration

package integration

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/audit"
	xkmsauth "github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// defaultKeyUseAuditLog is the daemon's auth.audit path on the volume shared with the test runner.
const defaultKeyUseAuditLog = "/var/run/xkms/key-use-audit.ndjson"

// The suite's every transport authenticates with the init ceremony's admin
// credential (KEYSTORE_TLS_CERT, issued by `xkmsd init --admin-factor mtls`),
// which go-qrdb binds to the admin user in the system tenant
// (cmd/xkmsd/init_ceremony.go). go-qrdb names that caller in its audit
// records by the identity's subject, the user's ID, which each init assigns
// anew; the test reads it from the credential itself, as the daemon's
// authentication resolves it (credentialSubject), and checks go-qrdb's own
// authorization record of the same request names that caller too
// (authorizedActorBefore). Each test key is freshly generated, so
// every use selects its first version.
const (
	keyUseAuditTenant           = "system"
	keyUseAuditGeneratedVersion = "1"
	keyUseAuditSettle           = 500 * time.Millisecond
	// qrdbServiceActorPrefix marks go-qrdb's records of xkms's own service
	// calls, which are never the client's.
	qrdbServiceActorPrefix = "qrdb-service:"
	qrdbAuthorizeAction    = "auth.authorize"
)

func keyUseAuditLogPath() string {
	if p := os.Getenv("KEYSTORE_AUDIT_LOG"); p != "" {
		return p
	}
	return defaultKeyUseAuditLog
}

// readKeyUseEvent polls the daemon's audit file for the one key_use event of
// keyID and op, failing on none and on more than one.
func readKeyUseEvent(t *testing.T, keyID string, op keypolicy.Operation) qrdbsdk.NodeAuditEvent {
	t.Helper()
	path := keyUseAuditLogPath()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if evs := findKeyUseEvents(t, path, keyID, op); len(evs) > 0 {
			// The use is one request: let a duplicate write land, then
			// require exactly one event for this unique key and operation.
			time.Sleep(keyUseAuditSettle)
			evs = findKeyUseEvents(t, path, keyID, op)
			if len(evs) != 1 {
				t.Fatalf("%d %s events for key %q operation %q in %s, want exactly 1", len(evs), xkms.KeyUseAuditAction, keyID, op, path)
			}
			return evs[0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s event for key %q operation %q in %s", xkms.KeyUseAuditAction, keyID, op, path)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// findKeyUseEvents returns every key_use event in path for keyID and op.
func findKeyUseEvents(t *testing.T, path, keyID string, op keypolicy.Operation) []qrdbsdk.NodeAuditEvent {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("open audit log %s: %v", path, err)
	}
	defer f.Close()
	var found []qrdbsdk.NodeAuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var ev qrdbsdk.NodeAuditEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		if ev.Action != xkms.KeyUseAuditAction {
			continue
		}
		if attrString(ev, "key_id") == keyID && attrString(ev, "operation") == string(op) {
			found = append(found, ev)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read audit log %s: %v", path, err)
	}
	return found
}

func attrString(ev qrdbsdk.NodeAuditEvent, key string) string {
	v, ok := ev.Attributes[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

// authorizedActorBefore returns the actor of go-qrdb's last successful
// authorization record for resource (for example "keys:sign") at or before
// the time before: the authenticated caller of that request as go-qrdb itself
// names it. Records of xkms's own service calls are skipped. It fails when
// there is none, or when the actor is empty or the local-service placeholder,
// so an event can never match an unauthenticated caller.
func authorizedActorBefore(t *testing.T, resource string, before time.Time) string {
	t.Helper()
	path := keyUseAuditLogPath()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open audit log %s: %v", path, err)
	}
	defer f.Close()
	actor := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var ev qrdbsdk.NodeAuditEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		if ev.Action != qrdbAuthorizeAction || ev.Resource != resource || ev.Outcome != "success" {
			continue
		}
		if strings.HasPrefix(ev.Actor, qrdbServiceActorPrefix) || ev.Timestamp.After(before) {
			continue
		}
		actor = ev.Actor
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read audit log %s: %v", path, err)
	}
	if actor == "" {
		t.Fatalf("no %s record for %q at or before %s in %s", qrdbAuthorizeAction, resource, before.Format(time.RFC3339Nano), path)
	}
	if actor == xkmsauth.LocalServiceSubject {
		t.Fatalf("%s record for %q names the local-service placeholder, not an authenticated caller", qrdbAuthorizeAction, resource)
	}
	return actor
}

// credentialSubject returns the subject the daemon binds to the suite's test
// credential (KEYSTORE_TLS_CERT), read from /api/v1/auth/me with that
// credential: the expected actor comes from the caller's own authentication,
// never from an audit record the events under test could share a fault with.
func credentialSubject(t *testing.T, cfg *TestConfig) string {
	t.Helper()
	if getEnv("KEYSTORE_TLS_CERT", "") == "" || getEnv("KEYSTORE_TLS_KEY", "") == "" {
		t.Fatal("KEYSTORE_TLS_CERT and KEYSTORE_TLS_KEY name the suite's credential; both are required")
	}
	resp, err := NewRESTClient(cfg.RESTBaseURL).doRequest(http.MethodGet, "/api/v1/auth/me", nil)
	if err != nil {
		t.Fatalf("GET /api/v1/auth/me with the test credential: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/me with the test credential: status %d", resp.StatusCode)
	}
	var me struct {
		Subject  string `json:"subject"`
		TenantID string `json:"tenant_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&me); err != nil {
		t.Fatalf("decode /api/v1/auth/me: %v", err)
	}
	if me.Subject == "" || me.Subject == xkmsauth.LocalServiceSubject {
		t.Fatalf("the test credential resolved to %q, not an authenticated caller", me.Subject)
	}
	if me.TenantID != "" && me.TenantID != keyUseAuditTenant {
		t.Fatalf("the test credential is in tenant %q, want %q", me.TenantID, keyUseAuditTenant)
	}
	return me.Subject
}

func assertKeyUseEvent(t *testing.T, ev qrdbsdk.NodeAuditEvent, wantActor, keyID string, op keypolicy.Operation, outcome, reason string) {
	t.Helper()
	if wantActor == "" || wantActor == xkmsauth.LocalServiceSubject {
		t.Fatalf("expected actor %q is not an authenticated caller", wantActor)
	}
	if ev.Actor != wantActor {
		t.Errorf("principal = %q, want the authenticated caller %q", ev.Actor, wantActor)
	}
	if ev.TenantID != keyUseAuditTenant {
		t.Errorf("tenant_id = %q, want the caller's tenant %q", ev.TenantID, keyUseAuditTenant)
	}
	if got := attrString(ev, "tenant"); got != keyUseAuditTenant {
		t.Errorf("tenant attribute = %q, want %q", got, keyUseAuditTenant)
	}
	if ev.Resource != "keys" {
		t.Errorf("resource = %q, want keys", ev.Resource)
	}
	if got := attrString(ev, "key_id"); got != keyID {
		t.Errorf("key_id = %q, want %q", got, keyID)
	}
	if got := attrString(ev, "version"); got != keyUseAuditGeneratedVersion {
		t.Errorf("version = %q, want the generated key's version %q", got, keyUseAuditGeneratedVersion)
	}
	if got := attrString(ev, "operation"); got != string(op) {
		t.Errorf("operation = %q, want %q", got, op)
	}
	if ev.Outcome != outcome {
		t.Errorf("outcome = %q, want %q", ev.Outcome, outcome)
	}
	if got := attrString(ev, "reason"); got != reason {
		t.Errorf("reason = %q, want %q", got, reason)
	}
}

// TestCLIKeyUseAudit_EveryTransport drives one allowed and one denied key use per remote transport (unix, REST, gRPC, QUIC through the CLI; MCP through the MCP client) and reads both events back from the daemon's audit file.
func TestCLIKeyUseAudit_EveryTransport(t *testing.T) {
	cfg := LoadTestConfig()
	requireCLI(t, cfg)
	if !isUnixSocketAvailable(t, cfg) {
		t.Fatal("Unix socket server required for CLI tests. Run: make integration-test (uses Docker)")
	}

	keyDir := t.TempDir()
	// cliActor is the caller the suite's credential authenticates as; MCP
	// authenticates with the same credential and has no per-operation
	// authorization record of its own.
	cliActor := credentialSubject(t, cfg)
	// The CLI's key verbs run on the four CLI transports; MCP is not one of
	// them (SDK transport / server protocol mismatch, commands.CLIProtocols),
	// so the mcp subtest drives the daemon's MCP endpoint directly.
	for _, proto := range getAvailableProtocols(t, cfg) {
		t.Run(string(proto), func(t *testing.T) {
			if !cfg.IsProtocolAvailable(t, proto) {
				t.Fatalf("Server not available for protocol %s - server must be running", proto)
			}
			keyID := fmt.Sprintf("audit-key-use-%s-%d", proto, testTimestamp())
			genArgs := []string{
				"key", "generate", keyID,
				"--backend", "software",
				"--key-type", "rsa",
				"--key-algorithm", "rsa",
				"--key-size", "2048",
				"--key-dir", keyDir,
			}
			if stdout, stderr, err := execCLIWithProtocol(t, cfg, proto, genArgs...); err != nil {
				t.Fatalf("[%s] key generate: %v\nstdout: %s\nstderr: %s", proto, err, stdout, stderr)
			}
			defer execCLIWithProtocol(t, cfg, proto, "key", "delete", keyID, "--backend", "software", "--key-type", "rsa", "--key-dir", keyDir)

			signArgs := []string{
				"key", "sign", keyID, "key-use audit payload",
				"--backend", "software",
				"--key-dir", keyDir,
				"--hash", "sha256",
			}
			if stdout, stderr, err := execCLIWithProtocol(t, cfg, proto, signArgs...); err != nil {
				t.Fatalf("[%s] allowed sign failed: %v\nstdout: %s\nstderr: %s", proto, err, stdout, stderr)
			}
			allowed := readKeyUseEvent(t, keyID, keypolicy.OpSign)
			if signActor := authorizedActorBefore(t, "keys:sign", allowed.Timestamp); signActor != cliActor {
				t.Errorf("[%s] go-qrdb authorized %q, want the credential's caller %q", proto, signActor, cliActor)
			}
			assertKeyUseEvent(t, allowed, cliActor, keyID, keypolicy.OpSign, audit.OutcomeAllow, xkms.KeyUseReasonAllowed)

			// The key was generated without --exportable, so its policy refuses export.
			exportArgs := []string{
				"key", "export", keyID, filepath.Join(keyDir, keyID+".export"),
				"--backend", "software",
				"--key-dir", keyDir,
			}
			if stdout, _, err := execCLIWithProtocol(t, cfg, proto, exportArgs...); err == nil {
				t.Fatalf("[%s] export of a non-exportable key succeeded: %s", proto, stdout)
			}
			denied := readKeyUseEvent(t, keyID, keypolicy.OpExportKey)
			if exportActor := authorizedActorBefore(t, "keys:export", denied.Timestamp); exportActor != cliActor {
				t.Errorf("[%s] go-qrdb authorized %q, want the credential's caller %q", proto, exportActor, cliActor)
			}
			assertKeyUseEvent(t, denied, cliActor, keyID, keypolicy.OpExportKey, audit.OutcomeDeny, xkms.KeyUseReasonPolicyDenied)
			if denied.Actor != allowed.Actor || denied.TenantID != allowed.TenantID {
				t.Errorf("[%s] denied event principal/tenant %q/%q differ from allowed %q/%q", proto, denied.Actor, denied.TenantID, allowed.Actor, allowed.TenantID)
			}
		})
	}
	t.Run(string(ProtocolMCP), func(t *testing.T) { keyUseAuditMCP(t, cfg, cliActor) })
}

// keyUseAuditMCP makes the same allowed and denied key use over MCP, through
// the suite's MCP client on the daemon's MCP endpoint (the CLI's key verbs do
// not run over MCP), and reads both events back from the daemon's audit file.
func keyUseAuditMCP(t *testing.T, cfg *TestConfig, cliActor string) {
	if cliActor == "" {
		t.Fatal("the suite's credential established no authenticated caller")
	}
	if !isMCPServerAvailable(t, cfg) {
		t.Fatal("MCP server required for integration tests. Run: make integration-test (uses Docker)")
	}
	client, err := NewMCPClient(cfg.MCPAddr)
	assertNoError(t, err, "Failed to create MCP client")
	defer client.Close()

	keyID := fmt.Sprintf("audit-key-use-%s-%d", ProtocolMCP, testTimestamp())
	_, err = client.Call("xkms.generateKey", map[string]interface{}{
		"key_id":   keyID,
		"backend":  "software",
		"key_type": "rsa",
		"key_size": 2048,
	})
	assertNoError(t, err, "[mcp] key generate")
	defer client.Call("xkms.deleteKey", map[string]interface{}{
		"key_id":  keyID,
		"backend": "software",
	})

	_, err = client.Call("xkms.sign", map[string]interface{}{
		"key_id":  keyID,
		"backend": "software",
		"data":    []byte("key-use audit payload"),
		"hash":    "SHA256",
	})
	assertNoError(t, err, "[mcp] allowed sign failed")
	allowed := readKeyUseEvent(t, keyID, keypolicy.OpSign)
	assertKeyUseEvent(t, allowed, cliActor, keyID, keypolicy.OpSign, audit.OutcomeAllow, xkms.KeyUseReasonAllowed)

	// The key was generated without exportable, so its policy refuses export.
	if resp, err := client.Call("xkms.exportKeyMaterial", map[string]interface{}{
		"key_id":  keyID,
		"backend": "software",
	}); err == nil {
		t.Fatalf("[mcp] export of a non-exportable key succeeded: %v", resp)
	}
	denied := readKeyUseEvent(t, keyID, keypolicy.OpExportKey)
	assertKeyUseEvent(t, denied, cliActor, keyID, keypolicy.OpExportKey, audit.OutcomeDeny, xkms.KeyUseReasonPolicyDenied)
	if denied.Actor != allowed.Actor || denied.TenantID != allowed.TenantID {
		t.Errorf("[mcp] denied event principal/tenant %q/%q differ from allowed %q/%q", denied.Actor, denied.TenantID, allowed.Actor, allowed.TenantID)
	}
}
