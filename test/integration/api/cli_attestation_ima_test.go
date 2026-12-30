//go:build integration

// Copyright (c) 2025 Automate The Things, LLC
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

package integration

import (
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/test/integration/api/commands"
)

// TestCLIAttestationAppraiseIMAList appraises quotes with an IMA measurement
// list on every transport: a signed file and the boot aggregate verify and
// print the os claims, a file no reference value names is printed quoted and
// fails the command, and an empty list is judged as malformed evidence, which
// no list at all is not.
func TestCLIAttestationAppraiseIMAList(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	for _, protocol := range commands.CLIProtocols() {
		t.Run(string(protocol), func(t *testing.T) {
			suffix := fmt.Sprintf("%s-%d", protocol, time.Now().UnixNano())
			akRoot := "it-ima-ak-root-" + suffix
			signerName := "it-ima-signer-" + suffix
			valuesName := "it-ima-values-" + suffix
			ev := newIMAEvidence(t)

			run := func(args ...string) (string, error) {
				stdout, stderr, err := runner.RunCommandWithProtocol(t, protocol, append([]string{"attestation"}, args...)...)
				return stdout + stderr, err
			}
			store := func(args ...string) {
				t.Helper()
				if out, err := run(args...); err != nil {
					t.Fatalf("attestation %s: %v: %s", strings.Join(args[:2], " "), err, commands.RedactOutput(out))
				}
			}
			store("endorsement", "put", akRoot, "--kind", "ak-root", "--cert", ev.akRootFile)
			t.Cleanup(func() {
				deleteAttestationRecord(t, runner, protocol, "attestation-endorsement-delete", akRoot)
			})
			store("endorsement", "put", signerName, "--kind", "reference-signer", "--public-key", ev.signerFile)
			t.Cleanup(func() {
				deleteAttestationRecord(t, runner, protocol, "attestation-endorsement-delete", signerName)
			})
			store("reference-values", "put", valuesName, "--corim", ev.corimFile)
			t.Cleanup(func() {
				deleteAttestationRecord(t, runner, protocol, "attestation-reference-values-delete", valuesName)
			})

			signed := appraisaltest.IMAFile("/usr/bin/it", ev.program)
			for _, tc := range []struct {
				name     string
				entries  []appraisaltest.IMAEntry
				send     bool
				verified bool
				want     []string
				absent   string
			}{
				{
					name: "signed file", entries: []appraisaltest.IMAEntry{signed}, send: true, verified: true,
					want: []string{"IMA entries: 2 (proven 2, unjudged 0, of another register 0)", "IMA files: matched 1, excused 0"},
				},
				{
					name: "unknown file", send: true,
					entries: []appraisaltest.IMAEntry{signed, appraisaltest.IMAFile("/tmp/x\x1b[2J", []byte("not signed"))},
					want:    []string{`IMA unknown file: "/tmp/x\x1b[2J"`},
				},
				{name: "empty list", send: true, want: []string{"ima-log", "empty"}},
				{name: "no list", verified: true, absent: "IMA "},
			} {
				t.Run(tc.name, func(t *testing.T) {
					out, err := run(ev.appraiseArgs(t, valuesName, tc.entries, tc.send)...)
					if (err == nil) != tc.verified {
						t.Fatalf("appraise: error %v, want verified %t: %s", err, tc.verified, commands.RedactOutput(out))
					}
					for _, want := range tc.want {
						if !strings.Contains(out, want) {
							t.Errorf("output does not show %q: %s", want, commands.RedactOutput(out))
						}
					}
					if tc.absent != "" && strings.Contains(out, tc.absent) {
						t.Errorf("output shows %q: %s", tc.absent, commands.RedactOutput(out))
					}
				})
			}
		})
	}
}

// imaEvidence is one test machine: its attestation key, its boot registers
// and the files that anchor and describe it.
type imaEvidence struct {
	ak                                *appraisaltest.AttestationKey
	boot                              map[uint32][]byte
	program                           []byte
	akRootFile, signerFile, corimFile string
}

// newIMAEvidence issues an attestation key and signs reference values for
// registers 0 to 9 and for the file /usr/bin/it.
func newIMAEvidence(t *testing.T) *imaEvidence {
	t.Helper()
	akRoot, err := appraisaltest.NewAuthority("it AK root")
	if err != nil {
		t.Fatalf("AK root: %v", err)
	}
	ak, err := appraisaltest.IssueAttestationKey(akRoot, true)
	if err != nil {
		t.Fatalf("attestation key: %v", err)
	}
	signer, err := appraisaltest.NewAuthority("it IMA reference signer")
	if err != nil {
		t.Fatalf("reference signer: %v", err)
	}
	signerPEM, err := signer.PublicKeyPEM()
	if err != nil {
		t.Fatalf("reference signer public key: %v", err)
	}
	ev := &imaEvidence{ak: ak, boot: appraisaltest.PCRValues(0, 1, 2, 3, 4, 5, 6, 7, 8, 9), program: []byte("it program")}
	corim, err := appraisaltest.SignCoRIMFiles(appraisaltest.SHA256Digests(ev.boot),
		[]appraisaltest.FileDigest{appraisaltest.FileFor("/usr/bin/it", ev.program)}, nil, signer.Key, nil)
	if err != nil {
		t.Fatalf("sign CoRIM: %v", err)
	}
	dir := t.TempDir()
	ev.akRootFile = writeEvidenceFile(t, dir, "ak-root.pem", akRoot.CertificatePEM())
	ev.signerFile = writeEvidenceFile(t, dir, "reference-signer.pem", signerPEM)
	ev.corimFile = writeEvidenceFile(t, dir, "reference-values.corim", corim)
	return ev
}

// appraiseArgs quotes the machine and returns the appraise arguments. With
// send, the list is the boot aggregate and entries, register 10 is quoted,
// and no entries at all is an empty list file.
func (ev *imaEvidence) appraiseArgs(t *testing.T, valuesName string, entries []appraisaltest.IMAEntry, send bool) []string {
	t.Helper()
	dir := t.TempDir()
	pcrs := maps.Clone(ev.boot)
	var imaArgs []string
	if send {
		list := []byte{}
		if len(entries) > 0 {
			list, pcrs[10] = appraisaltest.IMAList(append([]appraisaltest.IMAEntry{appraisaltest.IMABootAggregate(ev.boot)}, entries...)...)
		}
		imaArgs = []string{"--ima-log", writeEvidenceFile(t, dir, "ima.bin", list)}
	}
	nonce := []byte("it-ima-nonce-0123456789abcdef012")
	quote, err := appraisaltest.SignQuote(ev.ak, pcrs, nonce)
	if err != nil {
		t.Fatalf("sign quote: %v", err)
	}
	args := []string{
		"appraise", "--reference-values", valuesName,
		"--ak-cert", writeEvidenceFile(t, dir, "ak.pem", ev.ak.CertificatePEM()),
		"--quote", writeEvidenceFile(t, dir, "quote.bin", quote.Attest),
		"--signature", writeEvidenceFile(t, dir, "quote.sig", quote.Signature),
		"--nonce", hex.EncodeToString(nonce),
	}
	for _, idx := range slices.Sorted(maps.Keys(pcrs)) {
		args = append(args, "--pcr", fmt.Sprintf("%d=%x", idx, pcrs[idx]))
	}
	return append(args, imaArgs...)
}

// writeEvidenceFile writes data to dir/name and returns the path.
func writeEvidenceFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}
