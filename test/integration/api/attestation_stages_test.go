//go:build integration

// Copyright (c) 2025 Jeremy Hahn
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
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/test/integration/api/commands"
)

// bootEvent is one measured event of the test device's boot. An event with no
// stage is one the signed stage table does not name.
type bootEvent struct {
	pcr   uint32
	stage string
	layer uint64 // 0 is the firmware layer
	what  string // the measured content, hashed into the digest
}

func (e bootEvent) digest() []byte {
	sum := sha256.Sum256([]byte(e.what))
	return sum[:]
}

// stageWorld is one tenant's trust anchors and one device's attestation key.
type stageWorld struct {
	dir        string
	ak         *appraisaltest.AttestationKey
	signerKey  crypto.Signer
	signerCert *x509.Certificate
}

func (w *stageWorld) write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(w.dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// stageTable signs the reference document for boot: the final value of every
// register, and one entry for each event that names a stage.
func (w *stageWorld) stageTable(t *testing.T, boot []bootEvent) []byte {
	t.Helper()
	_, pcrs := bootEventLog(boot)
	var finals []appraisaltest.PCRDigest
	for idx, value := range pcrs {
		finals = append(finals, appraisaltest.PCRDigest{Index: idx, Hash: crypto.SHA256, Value: value})
	}
	positions := map[uint32]uint64{}
	var entries []appraisaltest.StageEntry
	for _, ev := range boot {
		pcr, position := ev.pcr, positions[ev.pcr]
		positions[ev.pcr]++
		if ev.stage == "" {
			continue
		}
		entries = append(entries, appraisaltest.StageEntry{
			Stage: ev.stage, Layer: ev.layer, PCR: &pcr, Ordinal: position,
			Digests: map[crypto.Hash][]byte{crypto.SHA256: ev.digest()},
		})
	}
	corim, err := appraisaltest.SignCoRIMStages(finals, entries, w.signerKey, []*x509.Certificate{w.signerCert})
	if err != nil {
		t.Fatalf("sign stage table: %v", err)
	}
	return corim
}

// appraiseArgs writes the device's evidence for boot and returns the appraise
// command that sends it.
func (w *stageWorld) appraiseArgs(t *testing.T, table string, boot []bootEvent) []string {
	t.Helper()
	log, pcrs := bootEventLog(boot)
	nonce := sha256.Sum256([]byte(table + time.Now().String()))
	quote, err := appraisaltest.SignQuoteBank(w.ak, crypto.SHA256, pcrs, nonce[:])
	if err != nil {
		t.Fatalf("sign quote: %v", err)
	}
	args := []string{
		"attestation", "appraise",
		"--reference-values", table,
		"--ak-cert", w.write(t, "ak.pem", w.ak.CertificatePEM()),
		"--quote", w.write(t, "quote.bin", quote.Attest),
		"--signature", w.write(t, "quote.sig", quote.Signature),
		"--nonce", hex.EncodeToString(nonce[:]),
		"--event-log", w.write(t, "eventlog.bin", log),
	}
	for idx, value := range pcrs {
		args = append(args, "--pcr", fmt.Sprintf("%d=%x", idx, value))
	}
	return args
}

func bootEventLog(boot []bootEvent) ([]byte, map[uint32][]byte) {
	events := make([]appraisaltest.LogEvent, 0, len(boot))
	for _, ev := range boot {
		events = append(events, appraisaltest.LogEvent{PCR: ev.pcr, Digest: ev.digest()})
	}
	return appraisaltest.BootEventLog(events)
}

// stageLinesOf returns the stage and event lines of an appraisal's output.
func stageLinesOf(output string) []string {
	var lines []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		for _, prefix := range []string{"Firmware stage ", "Firmware event ", "Boot stage ", "Boot event "} {
			if strings.HasPrefix(line, prefix) {
				lines = append(lines, line)
				break
			}
		}
	}
	return lines
}

// TestProtocolParity_AttestationStages stores a signed stage table, appraises
// a boot against it and reads the boot stages, on every protocol: a listed
// boot is verified with one measured claim per stage, an event the table does
// not name is reported by its place and not verified, and an altered stage is
// refused with no stage claim at all.
func TestProtocolParity_AttestationStages(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	listed := []bootEvent{
		{pcr: 0, stage: "boot-rom", layer: 0, what: "boot rom"},
		{pcr: 0, stage: "trusted-firmware", layer: 0, what: "trusted firmware"},
		{pcr: 4, stage: "kernel", layer: 1, what: "kernel"},
	}
	unlisted := append(append([]bootEvent{}, listed...), bootEvent{pcr: 4, what: "a second loader"})
	altered := append([]bootEvent{}, listed...)
	altered[1].what = "patched firmware"

	measured := []string{
		fmt.Sprintf("Firmware stage boot-rom: measured at PCR 0 event 0 (sha256 %x)", listed[0].digest()),
		fmt.Sprintf("Firmware stage trusted-firmware: measured at PCR 0 event 1 (sha256 %x)", listed[1].digest()),
		fmt.Sprintf("Boot stage kernel: measured at PCR 4 event 0 (sha256 %x)", listed[2].digest()),
	}

	for _, protocol := range commands.CLIProtocols() {
		t.Run(string(protocol), func(t *testing.T) {
			if !isProtocolAvailable(t, runner, protocol) {
				t.Fatalf("Protocol %s not available - server must be running", protocol)
			}
			run := func(args ...string) (string, error) {
				stdout, stderr, err := runner.RunCommandWithProtocol(t, protocol, args...)
				return stdout + stderr, err
			}
			must := func(args ...string) string {
				t.Helper()
				output, err := run(args...)
				if err != nil {
					t.Fatalf("[%s] %s: %v\n%s", protocol, strings.Join(args[:3], " "), err, output)
				}
				return output
			}

			akCA, err := appraisaltest.NewAuthority("stages AK root")
			assertNoError(t, err, "create AK root")
			signerCA, err := appraisaltest.NewAuthority("stages signer root")
			assertNoError(t, err, "create signer root")
			ak, err := appraisaltest.IssueAttestationKey(akCA, true)
			assertNoError(t, err, "issue AK")
			signerCert, signerKey, err := appraisaltest.SignerUnder(signerCA)
			assertNoError(t, err, "issue reference signer")
			w := &stageWorld{dir: t.TempDir(), ak: ak, signerKey: signerKey, signerCert: signerCert}

			suffix := fmt.Sprintf("%s-%d", protocol, time.Now().UnixNano())
			// store runs a put and deletes what it stored when the test ends.
			store := func(resource, name string, flags ...string) {
				t.Helper()
				must(append([]string{"attestation", resource, "put", name}, flags...)...)
				t.Cleanup(func() {
					if output, err := run("attestation", resource, "delete", name); err != nil {
						t.Errorf("[%s] delete %s %s: %v\n%s", protocol, resource, name, err, output)
					}
				})
			}
			store("endorsement", "stages-ak-"+suffix, "--kind", "ak-root",
				"--cert", w.write(t, "ak-root.pem", akCA.CertificatePEM()))
			store("endorsement", "stages-signer-"+suffix, "--kind", "reference-signer",
				"--cert", w.write(t, "signer-root.pem", signerCA.CertificatePEM()))
			table := "stages-" + suffix
			store("reference-values", table, "--corim", w.write(t, "stages.corim", w.stageTable(t, listed)))
			// This table signs the final values of the longer boot, so only
			// the event it does not name keeps that boot from verifying.
			gapTable := "stages-gap-" + suffix
			store("reference-values", gapTable, "--corim", w.write(t, "stages-gap.corim", w.stageTable(t, unlisted)))

			output := must(w.appraiseArgs(t, table, listed)...)
			assertContains(t, output, "Appraisal: verified", "the listed boot verifies")
			assertEqual(t, strings.Join(measured, "\n"), strings.Join(stageLinesOf(output), "\n"), "stages of the listed boot")

			output, err = run(w.appraiseArgs(t, gapTable, unlisted)...)
			assertError(t, err, "a boot with an unlisted event must exit non-zero")
			assertContains(t, output, "Appraisal: NOT verified\n", "an unlisted event is no cryptographic failure")
			gap := fmt.Sprintf("Boot event at PCR 4 event 1: unlisted (sha256 %x)", unlisted[3].digest())
			assertEqual(t, strings.Join(append(append([]string{}, measured...), gap), "\n"),
				strings.Join(stageLinesOf(output), "\n"), "stages of the boot with an unlisted event")

			output, err = run(w.appraiseArgs(t, table, altered)...)
			assertError(t, err, "a boot with an altered stage must exit non-zero")
			assertContains(t, output, "Appraisal: NOT verified (cryptographic failure)", "an altered stage is a cryptographic failure")
			assertContains(t, output, "trusted-firmware", "the altered stage is named")
			assertEqual(t, "", strings.Join(stageLinesOf(output), "\n"), "an altered boot makes no stage claim")
		})
	}
}
