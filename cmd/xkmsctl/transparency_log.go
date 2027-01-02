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

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

// transparencyLogCmd groups the transparency log verbs.
var transparencyLogCmd = &cobra.Command{
	Use:   "transparency-log",
	Short: "Append to and prove a tenant's transparency logs",
	Long: `Append an entry to one of the caller's tenant's transparency logs, read a
log's signed head, and get the RFC 9162 proofs that an entry is in the log and
that one tree of the log extends another. No other tenant's log can be read.

A proof is printed as the server answers it and is not verified here.`,
}

var transparencyLogAppendCmd = &cobra.Command{
	Use:   "append",
	Short: "Append an entry and show its log and index",
	Long: `Append an entry under the caller's own SPIFFE ID. The entry records the
SHA-256 of a document, never the document. The answer names the log and the
entry's index; keep the index to ask for the inclusion proof later.

--kind is external (with --event), manifest-head, manifest-head-revoked,
manifest-declaration, manifest-declaration-revoked (the revoked kinds with
--reason) or validation-registry-revision. Each kind needs its own permission
beside transparency_log:get. The kinds go-xkms writes itself are refused.

Example:
  xkmsctl transparency-log append --kind external --event deployment \
    --sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, _ []string) {
		fr := newFlagReader(cmd)
		req := &client.TransparencyLogAppendRequest{
			TenantID: fr.String("tenant"),
			Log:      fr.String("log"),
			Kind:     fr.String("kind"),
			Event:    fr.String("event"),
			SHA256:   fr.String("sha256"),
			Reason:   fr.String("reason"),
		}
		if !transparencyLogFlagsRead(cmd, fr, "kind", "sha256") {
			return
		}
		runClientCall(getConfig(), "Appending to the transparency log", ErrTransparencyLogAppendFailed,
			func(ctx context.Context, cl client.Client) (any, error) {
				return cl.TransparencyLogAppend(ctx, req)
			}, printTransparencyLogAppend)
	},
}

var transparencyLogHeadCmd = &cobra.Command{
	Use:   "head",
	Short: "Show a log's signed head",
	Long: `Show the size and root hash of a log's current tree and the signed
checkpoint over them, a C2SP signed note.

Example:
  xkmsctl transparency-log head --log external`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, _ []string) {
		fr := newFlagReader(cmd)
		req := &client.TransparencyLogHeadRequest{TenantID: fr.String("tenant"), Log: fr.String("log")}
		if !transparencyLogFlagsRead(cmd, fr, "log") {
			return
		}
		runClientCall(getConfig(), "Reading the transparency log head", ErrTransparencyLogHeadFailed,
			func(ctx context.Context, cl client.Client) (any, error) {
				return cl.TransparencyLogHead(ctx, req)
			}, printTransparencyLogHead)
	},
}

var transparencyLogInclusionProofCmd = &cobra.Command{
	Use:   "inclusion-proof",
	Short: "Prove that an entry is in a log",
	Long: `Show the RFC 9162 proof that the entry at --index is in the log's tree of
--size entries.

Example:
  xkmsctl transparency-log inclusion-proof --log external --index 4 --size 7`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, _ []string) {
		fr := newFlagReader(cmd)
		req := &client.TransparencyLogInclusionProofRequest{
			TenantID: fr.String("tenant"),
			Log:      fr.String("log"),
			Index:    fr.Uint64("index"),
			Size:     fr.Uint64("size"),
		}
		if !transparencyLogFlagsRead(cmd, fr, "log", "index", "size") {
			return
		}
		runClientCall(getConfig(), "Getting the inclusion proof", ErrTransparencyLogInclusionProofFailed,
			func(ctx context.Context, cl client.Client) (any, error) {
				return cl.TransparencyLogInclusionProof(ctx, req)
			}, printTransparencyLogInclusionProof)
	},
}

var transparencyLogConsistencyProofCmd = &cobra.Command{
	Use:   "consistency-proof",
	Short: "Prove that a log's tree extends an earlier one",
	Long: `Show the RFC 9162 proof that the log's tree of --size1 entries is a prefix
of its tree of --size2 entries.

Example:
  xkmsctl transparency-log consistency-proof --log external --size1 4 --size2 7`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, _ []string) {
		fr := newFlagReader(cmd)
		req := &client.TransparencyLogConsistencyProofRequest{
			TenantID: fr.String("tenant"),
			Log:      fr.String("log"),
			Size1:    fr.Uint64("size1"),
			Size2:    fr.Uint64("size2"),
		}
		if !transparencyLogFlagsRead(cmd, fr, "log", "size1", "size2") {
			return
		}
		runClientCall(getConfig(), "Getting the consistency proof", ErrTransparencyLogConsistencyProofFailed,
			func(ctx context.Context, cl client.Client) (any, error) {
				return cl.TransparencyLogConsistencyProof(ctx, req)
			}, printTransparencyLogConsistencyProof)
	},
}

// transparencyLogFlagsRead reports whether fr read every flag and each of the
// required ones was given a value; it reports the first that was not.
func transparencyLogFlagsRead(cmd *cobra.Command, fr *flagReader, required ...string) bool {
	if err := fr.Err(); err != nil {
		handleError(err)
		return false
	}
	for _, name := range required {
		if f := cmd.Flags().Lookup(name); f == nil || !f.Changed || f.Value.String() == "" {
			handleError(fmt.Errorf("%w: --%s", ErrTransparencyLogFlagRequired, name))
			return false
		}
	}
	return true
}

func printTransparencyLogAppend(p *Printer, result any) {
	resp, ok := result.(*client.TransparencyLogAppendResponse)
	if !ok || printJSONResult(p, result) {
		return
	}
	printLines(p, fmt.Sprintf("Appended to log %s at index %d", escapeControl(resp.Log), resp.Index))
}

func printTransparencyLogHead(p *Printer, result any) {
	resp, ok := result.(*client.TransparencyLogHeadResponse)
	if !ok || printJSONResult(p, result) {
		return
	}
	lines := []string{
		"Log:  " + escapeControl(resp.Log),
		fmt.Sprintf("Size: %d", resp.Size),
		"Root: " + base64.StdEncoding.EncodeToString(resp.Root),
		"Checkpoint:",
	}
	for line := range strings.Lines(string(resp.Checkpoint)) {
		lines = append(lines, escapeControl(strings.TrimSuffix(line, "\n")))
	}
	printLines(p, lines...)
}

func printTransparencyLogInclusionProof(p *Printer, result any) {
	resp, ok := result.(*client.TransparencyLogInclusionProofResponse)
	if !ok || printJSONResult(p, result) {
		return
	}
	printLines(p, append([]string{fmt.Sprintf("Inclusion proof of entry %d in the tree of size %d of log %s:",
		resp.Index, resp.Size, escapeControl(resp.Log))}, proofLines(resp.Hashes)...)...)
}

func printTransparencyLogConsistencyProof(p *Printer, result any) {
	resp, ok := result.(*client.TransparencyLogConsistencyProofResponse)
	if !ok || printJSONResult(p, result) {
		return
	}
	printLines(p, append([]string{fmt.Sprintf("Consistency proof of the trees of sizes %d and %d of log %s:",
		resp.Size1, resp.Size2, escapeControl(resp.Log))}, proofLines(resp.Hashes)...)...)
}

// proofLines renders a proof's hashes in base64, one a line.
func proofLines(hashes [][]byte) []string {
	if len(hashes) == 0 {
		return []string{"  (empty)"}
	}
	lines := make([]string, len(hashes))
	for i, h := range hashes {
		lines[i] = "  " + base64.StdEncoding.EncodeToString(h)
	}
	return lines
}

// printLines prints lines and stops at the first that cannot be printed.
func printLines(p *Printer, lines ...string) {
	for _, line := range lines {
		if err := p.PrintMessage(line); err != nil {
			handleError(err)
			return
		}
	}
}

func init() {
	rootCmd.AddCommand(transparencyLogCmd)
	transparencyLogCmd.AddCommand(transparencyLogAppendCmd, transparencyLogHeadCmd,
		transparencyLogInclusionProofCmd, transparencyLogConsistencyProofCmd)

	for _, c := range transparencyLogCmd.Commands() {
		c.Flags().String("log", "", "Name of the log")
		c.Flags().String("tenant", "", "The caller's own tenant; no other is accepted (default: the caller's own)")
	}
	appendFlags := transparencyLogAppendCmd.Flags()
	appendFlags.Lookup("log").Usage = "Name of the log (default: the log of the entry's kind)"
	appendFlags.String("kind", "", "Entry kind (required)")
	appendFlags.String("event", "", "What an external entry records, such as deployment")
	appendFlags.String("sha256", "", "Lower-case hex SHA-256 of the document (required)")
	appendFlags.String("reason", "", "Why a revoked kind revokes")
	transparencyLogInclusionProofCmd.Flags().Uint64("index", 0, "Index of the entry (required)")
	transparencyLogInclusionProofCmd.Flags().Uint64("size", 0, "Size of the tree to prove it in (required)")
	transparencyLogConsistencyProofCmd.Flags().Uint64("size1", 0, "Size of the earlier tree (required)")
	transparencyLogConsistencyProofCmd.Flags().Uint64("size2", 0, "Size of the later tree (required)")
}
