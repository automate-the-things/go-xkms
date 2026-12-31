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
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/tlog"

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

// cliIssueAndReadHead issues a certificate on protocol and reads the head of
// the CA's log after it.
func cliIssueAndReadHead(t *testing.T, runner *commands.TestRunner, protocol commands.ProtocolType) client.TransparencyLogHeadResponse {
	t.Helper()
	if _, stderr, err := runner.RunCommandWithProtocol(t, protocol, "ca", "issue",
		"--cn", uniqueCN("tlog-"+string(protocol)), "--profile", "server",
		"--output", filepath.Join(t.TempDir(), "cert.pem")); err != nil {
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
	return head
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
// log's head, asks for the inclusion proof of the newest entry, issues again
// and asks for the consistency proof between the two heads, on every server
// transport. The consistency proof is checked against both roots.
func TestCLITransparencyLog_IssueAndProve(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	for _, protocol := range commands.CLIProtocols() {
		t.Run(string(protocol), func(t *testing.T) {
			if reason, skip := commands.CAParitySkip(protocol); skip {
				t.Skip(reason)
			}
			if !isProtocolAvailable(t, runner, protocol) {
				t.Fatalf("Protocol %s not available - server must be running", protocol)
			}

			first := cliIssueAndReadHead(t, runner, protocol)
			size1 := strconv.FormatUint(first.Size, 10)
			var inclusion client.TransparencyLogInclusionProofResponse
			cliTransparencyLog(t, runner, protocol, &inclusion, "inclusion-proof", "--log", client.TransparencyLogIssuance,
				"--index", strconv.FormatUint(first.Size-1, 10), "--size", size1)
			if inclusion.Index != first.Size-1 || inclusion.Size != first.Size {
				t.Fatalf("[%s] inclusion proof is of entry %d in size %d, want %d in %d",
					protocol, inclusion.Index, inclusion.Size, first.Size-1, first.Size)
			}
			if first.Size > 1 && len(inclusion.Hashes) == 0 {
				t.Fatalf("[%s] empty inclusion proof in a tree of %d", protocol, first.Size)
			}

			second := cliIssueAndReadHead(t, runner, protocol)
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
// kind go-xkms writes itself is refused.
func TestCLITransparencyLog_AppendExternal(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)
	const digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

	for _, protocol := range commands.CLIProtocols() {
		t.Run(string(protocol), func(t *testing.T) {
			if protocol == commands.ProtocolEmbedded {
				t.Skip(commands.ReasonEmbeddedNoTransparencyLog)
			}
			if !isProtocolAvailable(t, runner, protocol) {
				t.Fatalf("Protocol %s not available - server must be running", protocol)
			}

			var entry client.TransparencyLogAppendResponse
			cliTransparencyLog(t, runner, protocol, &entry, "append", "--kind", client.TransparencyLogKindExternal,
				"--event", "integration", "--sha256", digest)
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
