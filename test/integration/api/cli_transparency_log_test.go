// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build integration

package integration

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/jeremyhahn/go-xkms/pkg/ca/checkpoint"
	catlog "github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	client "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/test/integration/api/commands"
)

// cliTransparencyLog runs "xkmsctl -o json transparency-log args" on protocol
// and decodes its answer into out.
func cliTransparencyLog(t *testing.T, runner *commands.TestRunner, protocol commands.ProtocolType, out any, args ...string) {
	t.Helper()
	stdout, stderr, err := runner.RunCommandWithProtocol(t, protocol,
		append([]string{"-o", "json", "transparency-log"}, args...)...)
	if err != nil {
		t.Fatalf("[%s] transparency-log %s: %v\nstderr: %s", protocol, args[0], err, stderr)
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), out); err != nil {
		t.Fatalf("[%s] transparency-log %s printed no JSON: %v\nstdout: %s", protocol, args[0], err, stdout)
	}
}

// requireEmbeddedNoTransparencyLog runs "xkmsctl -o json transparency-log args"
// on the embedded transport and fails the test unless the command is refused
// because the embedded service opens no transparency log. A verb that fails
// for another reason, such as an argument it does not know, fails the test.
func requireEmbeddedNoTransparencyLog(t *testing.T, runner *commands.TestRunner, args ...string) {
	t.Helper()
	stdout, stderr, err := runner.RunCommandWithProtocol(t, commands.ProtocolEmbedded,
		append([]string{"-o", "json", "transparency-log"}, args...)...)
	requireRefused(t, err, fmt.Sprintf("[%s] transparency-log %s must be refused (%s)",
		commands.ProtocolEmbedded, args[0], commands.ReasonEmbeddedNoTransparencyLog))
	if !strings.Contains(stdout+stderr, commands.EmbeddedNoTransparencyLogError) {
		t.Fatalf("[%s] transparency-log %s: want the refusal %q (%s), got err=%v\nstdout: %s\nstderr: %s",
			commands.ProtocolEmbedded, args[0], commands.EmbeddedNoTransparencyLogError,
			commands.ReasonEmbeddedNoTransparencyLog, err, stdout, stderr)
	}
}

// cliIssueAndReadHead issues a certificate on protocol and returns the leaf
// hash of its log entry and the head of the CA's log after it.
func cliIssueAndReadHead(t *testing.T, runner *commands.TestRunner, protocol commands.ProtocolType) (tlog.Hash, client.TransparencyLogHeadResponse) {
	t.Helper()
	certFile := filepath.Join(t.TempDir(), "cert.pem")
	if _, stderr, err := runner.RunCommandWithProtocol(t, protocol, "ca", "issue",
		"--cn", uniqueCN("tlog-"+string(protocol)), "--profile", "server",
		"--output", certFile); err != nil {
		t.Fatalf("[%s] ca issue: %v\nstderr: %s", protocol, err, stderr)
	}
	var head client.TransparencyLogHeadResponse
	cliTransparencyLog(t, runner, protocol, &head, "head", "--log", client.TransparencyLogIssuance)
	if head.Size == 0 || len(head.Root) != tlog.HashSize {
		t.Fatalf("[%s] head after an issue: size %d, root of %d bytes", protocol, head.Size, len(head.Root))
	}
	// The checkpoint is the signed note over this very size.
	body := strings.Split(string(head.Checkpoint), "\n")
	if len(body) < 3 || body[1] != strconv.FormatUint(head.Size, 10) || !strings.Contains(string(head.Checkpoint), "\n\n— ") {
		t.Fatalf("[%s] checkpoint does not sign size %d: %q", protocol, head.Size, head.Checkpoint)
	}
	return cliIssuedLeaf(t, certFile), head
}

// cliIssuedLeaf returns the RFC 6962 leaf hash of the entry the CA logs for
// the server certificate in certFile, issued to a system-tenant caller.
func cliIssuedLeaf(t *testing.T, certFile string) tlog.Hash {
	t.Helper()
	data, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("ca issue wrote no PEM: %q", data)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Raw)
	entry, err := catlog.Encode(catlog.CertIssued{
		SHA256:  hex.EncodeToString(sum[:]),
		Serial:  cert.SerialNumber.Text(16),
		Profile: "server",
		Tenant:  qrdbsdk.SystemTenantID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return tlog.RecordHash(entry)
}

// cliSignedRoot returns the root hash in head's signed checkpoint, which must
// be of head's own tree.
func cliSignedRoot(t *testing.T, head client.TransparencyLogHeadResponse) tlog.Hash {
	t.Helper()
	text, _, found := strings.Cut(string(head.Checkpoint), "\n\n")
	if !found {
		t.Fatalf("checkpoint is no signed note: %q", head.Checkpoint)
	}
	signed, err := checkpoint.ParseCheckpoint([]byte(text + "\n"))
	if err != nil {
		t.Fatalf("checkpoint %q: %v", head.Checkpoint, err)
	}
	if signed.Size != head.Size || !bytes.Equal(signed.Hash, head.Root) {
		t.Fatalf("checkpoint signs %d entries under %x, head answers %d under %x", signed.Size, signed.Hash, head.Size, head.Root)
	}
	return cliTlogHashes(t, [][]byte{signed.Hash})[0]
}

// cliProveIncluded finds the entry with hash leaf in the CA's log of head and
// checks its inclusion proof against the root head signs. Another issue may
// have followed, so the entry is found by its content, newest first.
func cliProveIncluded(t *testing.T, runner *commands.TestRunner, protocol commands.ProtocolType, leaf tlog.Hash, head client.TransparencyLogHeadResponse) {
	t.Helper()
	root := cliSignedRoot(t, head)
	for next := head.Size; next > 0; next-- {
		index := next - 1
		var proof client.TransparencyLogInclusionProofResponse
		cliTransparencyLog(t, runner, protocol, &proof, "inclusion-proof", "--log", client.TransparencyLogIssuance,
			"--index", strconv.FormatUint(index, 10), "--size", strconv.FormatUint(head.Size, 10))
		if proof.Index != index || proof.Size != head.Size {
			t.Fatalf("[%s] inclusion proof is of entry %d in size %d, want %d in %d",
				protocol, proof.Index, proof.Size, index, head.Size)
		}
		if tlog.CheckRecord(cliTlogHashes(t, proof.Hashes), int64(head.Size), root, int64(index), leaf) == nil {
			return
		}
	}
	t.Fatalf("[%s] no entry of the log of size %d is the issued certificate's", protocol, head.Size)
}

// cliTlogHashes converts a proof's hashes for golang.org/x/mod/sumdb/tlog.
func cliTlogHashes(t *testing.T, hashes [][]byte) []tlog.Hash {
	t.Helper()
	out := make([]tlog.Hash, len(hashes))
	for i, h := range hashes {
		if len(h) != tlog.HashSize {
			t.Fatalf("proof hash %d has %d bytes", i, len(h))
		}
		copy(out[i][:], h)
	}
	return out
}

// TestCLITransparencyLog_IssueAndProve issues a certificate, reads the CA
// log's head, checks the inclusion proof of that certificate's own entry
// against the root the head signs, issues again and asks for the consistency
// proof between the two heads, on every server transport. The consistency
// proof is checked against both roots. The embedded service opens no
// transparency log, so there each of the three reading verbs is refused.
func TestCLITransparencyLog_IssueAndProve(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	for _, protocol := range commands.CLIProtocols() {
		t.Run(string(protocol), func(t *testing.T) {
			if protocol == commands.ProtocolEmbedded {
				requireEmbeddedNoTransparencyLog(t, runner, "head", "--log", client.TransparencyLogIssuance)
				requireEmbeddedNoTransparencyLog(t, runner, "inclusion-proof", "--log", client.TransparencyLogIssuance,
					"--index", "0", "--size", "1")
				requireEmbeddedNoTransparencyLog(t, runner, "consistency-proof", "--log", client.TransparencyLogIssuance,
					"--size1", "1", "--size2", "2")
				return
			}
			if !isProtocolAvailable(t, runner, protocol) {
				t.Fatalf("Protocol %s not available - server must be running", protocol)
			}

			leaf, first := cliIssueAndReadHead(t, runner, protocol)
			size1 := strconv.FormatUint(first.Size, 10)
			cliProveIncluded(t, runner, protocol, leaf, first)

			leaf, second := cliIssueAndReadHead(t, runner, protocol)
			cliProveIncluded(t, runner, protocol, leaf, second)
			if second.Size <= first.Size {
				t.Fatalf("[%s] the second issue left the log at %d entries, was %d", protocol, second.Size, first.Size)
			}
			var consistency client.TransparencyLogConsistencyProofResponse
			cliTransparencyLog(t, runner, protocol, &consistency, "consistency-proof", "--log", client.TransparencyLogIssuance,
				"--size1", size1, "--size2", strconv.FormatUint(second.Size, 10))
			roots := cliTlogHashes(t, [][]byte{first.Root, second.Root})
			if err := tlog.CheckTree(cliTlogHashes(t, consistency.Hashes),
				int64(second.Size), roots[1], int64(first.Size), roots[0]); err != nil {
				t.Fatalf("[%s] consistency proof %d to %d: %v", protocol, first.Size, second.Size, err)
			}
		})
	}
}

// TestCLITransparencyLog_AppendExternal appends an external entry on every
// server transport and gets the inclusion proof at the index it answered. A
// kind go-xkms writes itself is refused. The embedded service opens no
// transparency log, so there the same append of an external entry is refused.
func TestCLITransparencyLog_AppendExternal(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)
	const digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

	for _, protocol := range commands.CLIProtocols() {
		t.Run(string(protocol), func(t *testing.T) {
			appendArgs := []string{"append", "--kind", client.TransparencyLogKindExternal,
				"--event", "integration", "--sha256", digest}
			if protocol == commands.ProtocolEmbedded {
				requireEmbeddedNoTransparencyLog(t, runner, appendArgs...)
				return
			}
			if !isProtocolAvailable(t, runner, protocol) {
				t.Fatalf("Protocol %s not available - server must be running", protocol)
			}

			var entry client.TransparencyLogAppendResponse
			cliTransparencyLog(t, runner, protocol, &entry, appendArgs...)
			if entry.Log != client.TransparencyLogExternal {
				t.Fatalf("[%s] appended to log %q, want %q", protocol, entry.Log, client.TransparencyLogExternal)
			}
			var head client.TransparencyLogHeadResponse
			cliTransparencyLog(t, runner, protocol, &head, "head", "--log", entry.Log)
			if head.Size <= entry.Index {
				t.Fatalf("[%s] head of size %d does not hold entry %d", protocol, head.Size, entry.Index)
			}
			var proof client.TransparencyLogInclusionProofResponse
			cliTransparencyLog(t, runner, protocol, &proof, "inclusion-proof", "--log", entry.Log,
				"--index", strconv.FormatUint(entry.Index, 10), "--size", strconv.FormatUint(head.Size, 10))
			if proof.Index != entry.Index || proof.Size != head.Size {
				t.Fatalf("[%s] inclusion proof is of entry %d in size %d", protocol, proof.Index, proof.Size)
			}

			_, stderr, err := runner.RunCommandWithProtocol(t, protocol, "transparency-log", "append",
				"--kind", "cert-issued", "--sha256", digest)
			if err == nil || !strings.Contains(stderr, "cert-issued") {
				t.Fatalf("[%s] append of a reserved kind: err=%v, stderr %q, want its refusal", protocol, err, stderr)
			}
		})
	}
}
