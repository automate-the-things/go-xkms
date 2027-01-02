package e2e

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/pkg/acme/policy"
	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// boardACMEConfig is the shipped configuration with the board's sections of
// imx95-acme.yaml, as that file asks the board operator to do: acme appended
// and ca in the place of the shipped one. It is written to a temporary file.
func boardACMEConfig(t *testing.T) string {
	t.Helper()
	shipped, err := os.ReadFile(filepath.Join("..", "..", "configs", "xkmsd.yaml"))
	if err != nil {
		t.Fatalf("read shipped config: %v", err)
	}
	section, err := os.ReadFile("imx95-acme.yaml")
	if err != nil {
		t.Fatalf("read board ACME section: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(shipped, &doc); err != nil {
		t.Fatalf("parse shipped config: %v", err)
	}
	if _, ok := doc["acme"]; ok {
		t.Fatal("the shipped config already has an acme section; the board section would replace it")
	}
	var add map[string]any
	if err := yaml.Unmarshal(section, &add); err != nil {
		t.Fatalf("parse board ACME section: %v", err)
	}
	if len(add) != 2 || add["acme"] == nil || add["ca"] == nil {
		t.Fatalf("imx95-acme.yaml must hold the acme and the ca section only, got keys %v", keys(add))
	}
	doc["acme"], doc["ca"] = add["acme"], add["ca"]
	out, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal merged config: %v", err)
	}
	path := filepath.Join(t.TempDir(), "xkmsd.yaml")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatalf("write merged config: %v", err)
	}
	return path
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestBoardACMESection_LoadsOnShippedConfig proves the section the board
// operator appends turns the ACME listener on with what the script's
// steps 1-5 need, and that xkmsd accepts it: config.Load validates it and
// the result has no compliance gap, so the daemon starts.
func TestBoardACMESection_LoadsOnShippedConfig(t *testing.T) {
	cfg, err := config.Load(boardACMEConfig(t))
	if err != nil {
		t.Fatalf("config.Load with the board ACME section: %v", err)
	}
	if gaps := cfg.ComplianceGaps(); len(gaps) != 0 {
		t.Fatalf("xkmsd would refuse to start: %v", gaps)
	}
	a := cfg.ACME
	if a == nil || !a.Enabled {
		t.Fatal("the board section does not enable ACME")
	}
	if err := a.Validate(); err != nil {
		t.Fatalf("ACME section invalid: %v", err)
	}
	if a.HTTPSAddr == "" || a.ExternalURL == "" {
		t.Fatalf("ACME listener unset: https_addr=%q external_url=%q", a.HTTPSAddr, a.ExternalURL)
	}
	checkLabListener(t, a.HTTPSAddr)
	if !a.Challenges.HTTP01 {
		t.Fatal("http-01 is off: steps 3-5 order with http-01")
	}
	if !a.Challenges.AllowPrivateTargets {
		t.Fatal("allow_private_targets is off: the board refuses the lab node's private address at step 4")
	}
	if !a.Audit.IsEnabled() || !a.RateLimit.IsEnabled() {
		t.Fatal("the board section turns the audit trail or the rate limit off")
	}
	checkLabResolver(t, a.CAADNSServer)
}

// TestBoardACMESection_EnablesTheAttestedChallenges proves the section offers
// what the script's endorse and enroll steps order with, beside http-01, and
// that xkmsd still accepts it. The external account binding endorse-01 asks
// for stays required.
func TestBoardACMESection_EnablesTheAttestedChallenges(t *testing.T) {
	cfg, err := config.Load(boardACMEConfig(t))
	if err != nil {
		t.Fatalf("config.Load with the board ACME section: %v", err)
	}
	if gaps := cfg.ComplianceGaps(); len(gaps) != 0 {
		t.Fatalf("xkmsd would refuse to start: %v", gaps)
	}
	a := cfg.ACME
	if a == nil || !a.Enabled {
		t.Fatal("the board section does not enable ACME")
	}
	if !a.Challenges.Endorse01 {
		t.Error("endorse-01 is off: the endorse step has no challenge")
	}
	if !a.Challenges.Enroll01 {
		t.Error("enroll-01 is off: the enroll step has no challenge")
	}
	if !a.Challenges.HTTP01 {
		t.Error("the attested challenges replaced http-01")
	}
	if a.EndorseEABRequired != nil && !*a.EndorseEABRequired {
		t.Error("the section waives the external account binding of endorse-01")
	}
}

// TestBoardCASection_AddsOnlyTheEndorsementCA proves the board's ca section
// keeps the shipped root, with which a board already has its CA, and adds
// what the attested steps need: the CA that signs endorsement key
// certificates and a trust anchor for them. That the server issues with it is
// tested in test/integration/acme-tpm.
func TestBoardCASection_AddsOnlyTheEndorsementCA(t *testing.T) {
	shipped, err := config.Load(filepath.Join("..", "..", "configs", "xkmsd.yaml"))
	if err != nil {
		t.Fatalf("config.Load of the shipped config: %v", err)
	}
	board, err := config.Load(boardACMEConfig(t))
	if err != nil {
		t.Fatalf("config.Load with the board sections: %v", err)
	}
	if !reflect.DeepEqual(board.CA.RootIdentity(), shipped.CA.RootIdentity()) {
		t.Error("the board section changes the shipped root")
	}
	if got, want := board.CA.IssuingIdentity().Subject.CommonName, shipped.CA.IssuingIdentity().Subject.CommonName; got != want {
		t.Errorf("the board section changes the issuing CA: %q, want %q", got, want)
	}
	if got, want := len(board.CA.Identity), len(shipped.CA.Identity)+1; got != want {
		t.Errorf("the board section has %d identities, want the shipped ones and one more, %d", got, want)
	}
	if board.CA.EndorsementIdentity() == nil {
		t.Error("no tpm-endorsement CA: endorse-01 has no issuer")
	}
	if tcg := board.CA.TCGConfig; tcg == nil || tcg.TrustAnchors == nil || len(tcg.TrustAnchors.ExternalRootPaths) == 0 {
		t.Error("no trust anchor for endorsement key certificates: enroll-01 refuses each one")
	}
}

// checkLabResolver fails unless addr, the board's caa_dns_server, is a
// host:port on a private or loopback address: the lab resolver that sees the
// private zone's CAA records. Unset, the server asks a public resolver
// (8.8.8.8:53), which cannot see them.
// checkLabListener fails unless addr, the board's https_addr, binds one
// private address: the board's address on the lab LAN, so the enrolment
// listener is not offered on every interface the board has.
func checkLabListener(t *testing.T, addr string) {
	t.Helper()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("https_addr %q is no host:port: %v", addr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.IsUnspecified() || !ip.IsPrivate() {
		t.Fatalf("https_addr %q does not bind one private lab address: the listener is reachable on every interface", addr)
	}
}

func checkLabResolver(t *testing.T, addr string) {
	t.Helper()
	if addr == "" {
		t.Fatal("caa_dns_server unset: CAA queries for the lab zone go to a public resolver")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		t.Fatalf("caa_dns_server %q is not host:port: %v", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		t.Fatalf("caa_dns_server %q is not a lab (private) resolver address", addr)
	}
}

// checkBoardIdentifier applies the identifier policy the board's ACME
// server builds from the section to a DNS identifier, the way new-order
// does (pkg/acme/server/handlers/identifier_policy.go
// checkIdentifierPolicy): the blocklist, then the public-suffix rule.
func checkBoardIdentifier(t *testing.T, a *config.ACMEConfig, name string) error {
	t.Helper()
	cfg := a.Policy.PolicyConfig()
	bl := policy.NewBlocklist()
	if err := bl.LoadFromConfig(&cfg.Blocklist); err != nil {
		t.Fatalf("load blocklist: %v", err)
	}
	if err := bl.CheckIdentifier(policy.IdentifierTypeDNS, name); err != nil {
		return err
	}
	if cfg.RequirePublicSuffix {
		v := &policy.DomainValidator{RequirePublicSuffix: true, AllowWildcards: true}
		return v.ValidateDomain(name)
	}
	return nil
}

// TestBoardACMESection_AcceptsLabLANIdentifier pins which ACME_IDENTIFIER
// the board orders for under the section: a lab name under a private
// suffix passes (the public-suffix rule accepts unknown TLDs), while the
// default blocklist refuses localhost, .local (mDNS names), .test and the
// RFC 2606 names at new-order (rejectedIdentifier), so step 3 would stop
// there. The section keeps the blocklist defaults.
func TestBoardACMESection_AcceptsLabLANIdentifier(t *testing.T) {
	cfg, err := config.Load(boardACMEConfig(t))
	if err != nil {
		t.Fatalf("config.Load with the board ACME section: %v", err)
	}
	for _, name := range []string{"lab-node.lan", "build01.lab.internal"} {
		if err := checkBoardIdentifier(t, cfg.ACME, name); err != nil {
			t.Errorf("the board refuses ACME_IDENTIFIER %q at new-order: %v", name, err)
		}
	}
	for _, name := range []string{"localhost", "node.local", "node.test", "www.example.com"} {
		if err := checkBoardIdentifier(t, cfg.ACME, name); err == nil {
			t.Errorf("the board accepts the reserved identifier %q", name)
		}
	}
}
