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

// stageWorld is one tenant's trust anchors, stored over one protocol, and one
// device's attestation key.
type stageWorld struct {
	protocol   commands.ProtocolType
	runner     *commands.TestRunner
	suffix     string // keeps the names this world stores its own
	dir        string
	ak         *appraisaltest.AttestationKey
	signerKey  crypto.Signer
	signerCert *x509.Certificate
}

// newStageWorld stores the root of a new attestation key and the root of a
// new reference signer over protocol.
func newStageWorld(t *testing.T, runner *commands.TestRunner, protocol commands.ProtocolType) *stageWorld {
	t.Helper()
	if !isProtocolAvailable(t, runner, protocol) {
		t.Fatalf("Protocol %s not available - server must be running", protocol)
	}
	akCA, err := appraisaltest.NewAuthority("stages AK root")
	assertNoError(t, err, "create AK root")
	signerCA, err := appraisaltest.NewAuthority("stages signer root")
	assertNoError(t, err, "create signer root")
	ak, err := appraisaltest.IssueAttestationKey(akCA, true)
	assertNoError(t, err, "issue AK")
	signerCert, signerKey, err := appraisaltest.SignerUnder(signerCA)
	assertNoError(t, err, "issue reference signer")
	w := &stageWorld{
		// The embedded transport keeps its records in the key directory.
		protocol: protocol, runner: runner.WithKeyDir(commands.CreateTempKeyDir(t)), suffix: fmt.Sprintf("%s-%d", protocol, time.Now().UnixNano()),
		dir: t.TempDir(), ak: ak, signerKey: signerKey, signerCert: signerCert,
	}
	w.store(t, "endorsement", "stages-ak-"+w.suffix, "--kind", "ak-root",
		"--cert", w.write(t, "ak-root.pem", akCA.CertificatePEM()))
	w.store(t, "endorsement", "stages-signer-"+w.suffix, "--kind", "reference-signer",
		"--cert", w.write(t, "signer-root.pem", signerCA.CertificatePEM()))
	return w
}

func (w *stageWorld) run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	stdout, stderr, err := w.runner.RunCommandWithProtocol(t, w.protocol, args...)
	return stdout + stderr, err
}

func (w *stageWorld) must(t *testing.T, args ...string) string {
	t.Helper()
	output, err := w.run(t, args...)
	if err != nil {
		t.Fatalf("[%s] %s: %v\n%s", w.protocol, strings.Join(args[:3], " "), err, output)
	}
	return output
}

// store runs a put and deletes what it stored when the test ends.
func (w *stageWorld) store(t *testing.T, resource, name string, flags ...string) {
	t.Helper()
	w.must(t, append([]string{"attestation", resource, "put", name}, flags...)...)
	t.Cleanup(func() {
		if output, err := w.run(t, "attestation", resource, "delete", name); err != nil {
			t.Errorf("[%s] delete %s %s: %v\n%s", w.protocol, resource, name, err, output)
		}
	})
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
	finals := appraisaltest.SHA256Digests(pcrs)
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

// appraiseArgs writes the device's evidence, a boot log and a quote over the
// registers it replays to, and returns the appraise command that sends it.
func (w *stageWorld) appraiseArgs(t *testing.T, table string, log []byte, pcrs map[uint32][]byte) []string {
	t.Helper()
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
			w := newStageWorld(t, runner, protocol)
			appraise := func(table string, boot []bootEvent) []string {
				t.Helper()
				log, pcrs := bootEventLog(boot)
				return w.appraiseArgs(t, table, log, pcrs)
			}

			table := "stages-" + w.suffix
			w.store(t, "reference-values", table, "--corim", w.write(t, "stages.corim", w.stageTable(t, listed)))
			// This table signs the final values of the longer boot, so only
			// the event it does not name keeps that boot from verifying.
			gapTable := "stages-gap-" + w.suffix
			w.store(t, "reference-values", gapTable, "--corim", w.write(t, "stages-gap.corim", w.stageTable(t, unlisted)))

			output := w.must(t, appraise(table, listed)...)
			assertContains(t, output, "Appraisal: verified", "the listed boot verifies")
			assertEqual(t, strings.Join(measured, "\n"), strings.Join(stageLinesOf(output), "\n"), "stages of the listed boot")

			output, err := w.run(t, appraise(gapTable, unlisted)...)
			requireRefused(t, err, "a boot with an unlisted event must exit non-zero")
			assertContains(t, output, "Appraisal: NOT verified\n", "an unlisted event is no cryptographic failure")
			gap := fmt.Sprintf("Boot event at PCR 4 event 1: unlisted (sha256 %x)", unlisted[3].digest())
			assertEqual(t, strings.Join(append(append([]string{}, measured...), gap), "\n"),
				strings.Join(stageLinesOf(output), "\n"), "stages of the boot with an unlisted event")

			output, err = w.run(t, appraise(table, altered)...)
			requireRefused(t, err, "a boot with an altered stage must exit non-zero")
			assertContains(t, output, "Appraisal: NOT verified (cryptographic failure)", "an altered stage is a cryptographic failure")
			assertContains(t, output, "trusted-firmware", "the altered stage is named")
			assertEqual(t, "", strings.Join(stageLinesOf(output), "\n"), "an altered boot makes no stage claim")
		})
	}
}

// uefiLine is the line the CLI prints for the claim of event position on pcr.
func uefiLine(t *testing.T, events []appraisaltest.LogEvent, layer, stage string, pcr uint32, position int, contents string) string {
	t.Helper()
	seen := 0
	for _, ev := range events {
		if ev.PCR != pcr {
			continue
		}
		if seen == position {
			return fmt.Sprintf("%s stage %s: measured at PCR %d event %d (sha256 %x)%s", layer, stage, pcr, position, ev.Digest, contents)
		}
		seen++
	}
	t.Fatalf("the log has no event %d on PCR %d", position, pcr)
	return ""
}

// TestProtocolParity_UEFIClaims appraises a PC's boot log against a document
// of final register values, with no stage table, on every protocol: the boot
// is verified with every firmware and boot claim the log proves, an event the
// authenticated facts do not place is reported as unclassified, and a Secure
// Boot variable rewritten beside its digest is refused with no claim at all.
func TestProtocolParity_UEFIClaims(t *testing.T) {
	runner := commands.NewTestRunner()
	runner.RequireCLI(t)

	boot := appraisaltest.PCBoot(crypto.SHA256)
	log, pcrs := appraisaltest.BootEventLog(boot)
	hexOf := func(contents string) string { return fmt.Sprintf(", contents %x", contents) }
	commandLine := fmt.Sprintf(", contents of %d bytes", len(appraisaltest.UTF16Text(appraisaltest.PCCommandLine)))
	placed := []string{
		uefiLine(t, boot, "Firmware", "first-measurement", 0, 0, ""),
		uefiLine(t, boot, "Firmware", "firmware", 0, 1, ""),
		uefiLine(t, boot, "Firmware", "option-rom", 2, 0, ""),
		uefiLine(t, boot, "Firmware", "secure-boot", 7, 0, hexOf("\x01")),
		uefiLine(t, boot, "Firmware", "secure-boot-pk", 7, 1, hexOf("platform key")),
		uefiLine(t, boot, "Firmware", "secure-boot-kek", 7, 2, hexOf("key exchange key")),
		uefiLine(t, boot, "Firmware", "secure-boot-db", 7, 3, hexOf("allowed signers")),
		uefiLine(t, boot, "Firmware", "secure-boot-dbx", 7, 4, hexOf("forbidden hashes")),
		uefiLine(t, boot, "Firmware", "secure-boot-authority", 7, 6, hexOf("the signer used")),
		uefiLine(t, boot, "Boot", "unified-kernel-image", 4, 2, ""),
		uefiLine(t, boot, "Boot", "kernel", 9, 0, ""),
		uefiLine(t, boot, "Boot", "initrd", 9, 1, ""),
		uefiLine(t, boot, "Boot", "command-line", 9, 2, commandLine),
		uefiLine(t, boot, "Boot", "uki.linux", 11, 1, ""),
		uefiLine(t, boot, "Boot", "uki.osrel", 11, 3, ""),
		uefiLine(t, boot, "Boot", "uki.initrd", 11, 5, ""),
		uefiLine(t, boot, "Boot", "pcr-policy-signer", 11, 7, ""),
		uefiLine(t, boot, "Boot", "command-line", 12, 0, commandLine),
	}

	// The added event is the last on PCR 12, so its line is the last one.
	extra := appraisaltest.DescribedEvent(crypto.SHA256, 12, appraisaltest.EventIPL,
		[]byte("credentials"), appraisaltest.UTF16Text("Credentials initrd"))
	extraLog, extraPCRs := appraisaltest.BootEventLog(append(appraisaltest.PCBoot(crypto.SHA256), extra))
	unplaced := append(append([]string{}, placed...),
		fmt.Sprintf("Boot event at PCR 12 event 1: unclassified (sha256 %x)", extra.Digest))

	// The digests, and so the registers, stay those of the real boot.
	rewritten := appraisaltest.PCBoot(crypto.SHA256)
	for i, ev := range rewritten {
		if ev.PCR == 7 {
			rewritten[i].Data = appraisaltest.UEFIVariable(appraisaltest.EFIGlobalVariable, "SecureBoot", []byte{0})
			break
		}
	}
	rewrittenLog, _ := appraisaltest.BootEventLog(rewritten)

	for _, protocol := range commands.CLIProtocols() {
		t.Run(string(protocol), func(t *testing.T) {
			w := newStageWorld(t, runner, protocol)
			storeFinals := func(name string, pcrs map[uint32][]byte) string {
				t.Helper()
				corim, err := appraisaltest.SignCoRIM(pcrs, w.signerKey, []*x509.Certificate{w.signerCert})
				assertNoError(t, err, "sign final register values")
				name += "-" + w.suffix
				w.store(t, "reference-values", name, "--corim", w.write(t, name+".corim", corim))
				return name
			}
			finals := storeFinals("uefi", pcrs)
			extraFinals := storeFinals("uefi-extra", extraPCRs)

			output := w.must(t, w.appraiseArgs(t, finals, log, pcrs)...)
			assertContains(t, output, "Appraisal: verified", "the PC's boot verifies")
			assertEqual(t, strings.Join(placed, "\n"), strings.Join(stageLinesOf(output), "\n"), "claims of the PC's boot")

			output = w.must(t, w.appraiseArgs(t, extraFinals, extraLog, extraPCRs)...)
			assertContains(t, output, "Appraisal: verified", "an unclassified event leaves the verdict as it was")
			assertEqual(t, strings.Join(unplaced, "\n"), strings.Join(stageLinesOf(output), "\n"), "claims beside an unclassified event")

			output, err := w.run(t, w.appraiseArgs(t, finals, rewrittenLog, pcrs)...)
			requireRefused(t, err, "a rewritten Secure Boot variable must exit non-zero")
			assertContains(t, output, "Appraisal: NOT verified (cryptographic failure)", "a rewritten variable is a cryptographic failure")
			assertContains(t, output, "PCR 7 event 0", "the rewritten variable is named by its place")
			assertEqual(t, "", strings.Join(stageLinesOf(output), "\n"), "a rewritten variable leaves no claim")
		})
	}
}
