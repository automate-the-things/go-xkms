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
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

// maxPCRIndex is the highest PCR index a TPM 2.0 quote selects.
const maxPCRIndex = 23

// pcrFlagValue collects --pcr values. It is repeatable and also takes a
// comma-separated list; an empty value clears it.
type pcrFlagValue struct {
	entries []string
}

func (v *pcrFlagValue) String() string { return strings.Join(v.entries, ",") }

func (v *pcrFlagValue) Set(value string) error {
	if value == "" {
		v.entries = nil
		return nil
	}
	v.entries = append(v.entries, strings.Split(value, ",")...)
	return nil
}

func (v *pcrFlagValue) Type() string { return "index=hex" }

// appraisePCRs holds the appraise verb's --pcr values.
var appraisePCRs = &pcrFlagValue{}

var attestationAppraiseCmd = &cobra.Command{
	Use:   "appraise",
	Short: "Appraise a TPM quote against stored reference values",
	Long: `Appraise TPM quote evidence against stored, signed reference values and
print the attestation result. The command exits 0 only when the result is
verified; otherwise it prints the result and exits non-zero. The CLI does not
parse the quote or the certificate; xkmsd does.

--pcr is <index>=<hex>, index 0-23, each index once; repeat the flag or give
a comma-separated list.

--ima-log is the kernel's binary IMA measurement list
(/sys/kernel/security/ima/binary_runtime_measurements). The
binary_runtime_measurements_sha256 file of a newer kernel is not read. An
empty file is sent as an empty list, which xkmsd judges as malformed evidence;
an empty flag value is refused; leave the flag out to send no list. The result then prints the os claims. File names in
them come from the measured machine: they are printed quoted, with '%' and
each byte that is not valid UTF-8 written %XX.

Example:
  xkmsctl attestation appraise --reference-values fw-2026 \
    --ak-cert ak.pem --quote quote.bin --signature quote.sig \
    --nonce 0a0b0c0d --pcr 0=<hex> --pcr 7=<hex> --event-log eventlog.bin \
    --ima-log binary_runtime_measurements`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, _ []string) {
		fr := newFlagReader(cmd)
		paths := appraisePaths{
			referenceValues: fr.String("reference-values"),
			akCert:          fr.String("ak-cert"),
			quote:           fr.String("quote"),
			signature:       fr.String("signature"),
			nonce:           fr.String("nonce"),
			eventLog:        fr.String("event-log"),
			imaLog:          fr.String("ima-log"),
			imaLogGiven:     cmd.Flags().Changed("ima-log"),
		}
		if err := fr.Err(); err != nil {
			handleError(err)
			return
		}
		req, err := appraiseRequest(paths, appraisePCRs.entries)
		if err != nil {
			handleError(err)
			return
		}
		var result *client.AttestationAppraisalResult
		runClientCall(getConfig(), "Appraising attestation quote against "+req.ReferenceValues, ErrAppraiseAttestationQuoteFailed,
			func(ctx context.Context, cl client.Client) (any, error) {
				res, callErr := cl.AppraiseAttestationQuote(ctx, req)
				result = res
				return res, callErr
			}, printAppraisalResult)
		if result != nil && !result.Verified {
			handleError(notVerifiedError(result))
		}
	},
}

// appraisePaths are the appraise verb's string flags.
type appraisePaths struct {
	referenceValues, akCert, quote, signature, nonce, eventLog, imaLog string
	// imaLogGiven keeps --ima-log with an empty value apart from no flag.
	imaLogGiven bool
}

// appraiseRequest checks every input and builds the request; nothing is sent
// until it succeeds.
func appraiseRequest(in appraisePaths, pcrs []string) (*client.AppraiseAttestationQuoteRequest, error) {
	if in.referenceValues == "" {
		return nil, fmt.Errorf("%w: --reference-values is required", ErrInvalidAppraiseFlags)
	}
	req := &client.AppraiseAttestationQuoteRequest{ReferenceValues: in.referenceValues}
	var err error
	if req.AKCertificatePEM, err = readAppraiseFile("ak-cert", in.akCert); err != nil {
		return nil, err
	}
	if req.Quote, err = readAppraiseFile("quote", in.quote); err != nil {
		return nil, err
	}
	if req.Signature, err = readAppraiseFile("signature", in.signature); err != nil {
		return nil, err
	}
	if in.eventLog != "" {
		if req.EventLog, err = readAppraiseFile("event-log", in.eventLog); err != nil {
			return nil, err
		}
	}
	if in.imaLogGiven {
		if in.imaLog == "" {
			return nil, fmt.Errorf("%w: --ima-log names no file; leave the flag out to send no list", ErrInvalidAppraiseFlags)
		}
		// An empty list is evidence too: it is sent, and xkmsd judges it.
		if req.IMALog, err = readAppraiseEvidence(in.imaLog); err != nil {
			return nil, err
		}
	}
	if in.nonce == "" {
		return nil, fmt.Errorf("%w: --nonce is required", ErrInvalidAppraiseFlags)
	}
	if req.Nonce, err = hex.DecodeString(in.nonce); err != nil {
		return nil, fmt.Errorf("%w: --nonce is not hex: %w", ErrInvalidAppraiseFlags, err)
	}
	if req.PCRs, err = parseAppraisePCRs(pcrs); err != nil {
		return nil, err
	}
	return req, nil
}

// readAppraiseFile reads a required, non-empty evidence file.
func readAppraiseFile(flag, path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: --%s is required", ErrInvalidAppraiseFlags, flag)
	}
	data, err := readAppraiseEvidence(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: --%s file %q is empty", ErrInvalidAppraiseFlags, flag, path)
	}
	return data, nil
}

// readAppraiseEvidence reads an evidence file. The bytes of an empty file
// are empty and never nil, so they stay apart from evidence not given.
func readAppraiseEvidence(path string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, &WrappedError{Sentinel: ErrReadDataFileFailed, Err: err}
	}
	if data == nil {
		data = []byte{}
	}
	return data, nil
}

// parseAppraisePCRs parses <index>=<hex> entries, index 0-23, each once.
func parseAppraisePCRs(entries []string) (map[uint32][]byte, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: at least one --pcr is required", ErrInvalidAppraiseFlags)
	}
	pcrs := make(map[uint32][]byte, len(entries))
	for _, entry := range entries {
		idxText, valueText, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("%w: --pcr %q is not <index>=<hex>", ErrInvalidAppraiseFlags, entry)
		}
		idx, err := strconv.ParseUint(idxText, 10, 32)
		if err != nil || idx > maxPCRIndex {
			return nil, fmt.Errorf("%w: --pcr %q: index must be 0-%d", ErrInvalidAppraiseFlags, entry, maxPCRIndex)
		}
		value, err := hex.DecodeString(valueText)
		if err != nil || len(value) == 0 {
			return nil, fmt.Errorf("%w: --pcr %q: value must be non-empty hex", ErrInvalidAppraiseFlags, entry)
		}
		if _, dup := pcrs[uint32(idx)]; dup {
			return nil, fmt.Errorf("%w: --pcr index %d given twice", ErrInvalidAppraiseFlags, idx)
		}
		pcrs[uint32(idx)] = value
	}
	return pcrs, nil
}

// notVerifiedError is the exit error of a result that is not verified.
func notVerifiedError(result *client.AttestationAppraisalResult) error {
	if result.CryptographicFailure {
		return fmt.Errorf("%w: cryptographic failure: evidence present and wrong", ErrAttestationNotVerified)
	}
	return ErrAttestationNotVerified
}

func printAppraisalResult(p *Printer, result any) {
	res, ok := result.(*client.AttestationAppraisalResult)
	if !ok || printJSONResult(p, result) {
		return
	}
	verdict := "verified"
	switch {
	case res.CryptographicFailure:
		verdict = "NOT verified (cryptographic failure)"
	case !res.Verified:
		verdict = "NOT verified"
	}
	lines := []string{
		"Appraisal: " + verdict,
		"Reference values: " + res.ReferenceValues,
		"Manifest ID: " + res.ManifestID,
		"Signer: " + res.Signer,
		"Baseline source: " + res.BaselineSource,
		"Appraised at: " + res.AppraisedAt.UTC().Format(time.RFC3339),
	}
	for _, check := range res.Checks {
		line := fmt.Sprintf("Check %s: %s", check.Name, check.Outcome)
		if check.Reason != "" {
			line += ": " + escapeUnprintable(check.Reason)
		}
		lines = append(lines, line)
	}
	lines = append(lines, stageLines("Firmware", res.FirmwareStages)...)
	lines = append(lines, stageLines("Boot", res.BootStages)...)
	lines = append(lines, stageLines("Firmware", res.UEFIFirmware)...)
	lines = append(lines, stageLines("Boot", res.UEFIBoot)...)
	lines = append(lines, imaLines(res)...)
	if err := p.PrintMessage(strings.Join(lines, "\n")); err != nil {
		handleError(err)
	}
}

// maxPrintedContents is the longest measured contents the text output prints.
const maxPrintedContents = 32

// stageLines prints a layer's stage claims, one line each: a measured
// stage with its register and event position, an endorsed stage with the
// report that covers it, and an unlisted or unclassified event by its place
// alone. Measured contents print in hex when short, such as the Secure Boot
// state, and by their size otherwise; the JSON output holds them whole.
func stageLines(layer string, stages client.AttestationStageList) []string {
	var lines []string
	for _, s := range stages {
		// A claim by register alone (no position) stands for every event of
		// its kind on that register: it still names the register.
		var place string
		switch {
		case s.Register != nil && s.Position != nil:
			place = fmt.Sprintf("PCR %d event %d", *s.Register, *s.Position)
		case s.Register != nil:
			place = fmt.Sprintf("PCR %d", *s.Register)
		}
		// Names come from the signed document: a control character in one
		// must not break the line or change what the terminal shows.
		stage, class, report := escapeControl(s.Stage), escapeControl(s.Class), escapeControl(s.Report)
		var line string
		switch {
		case s.Stage == "" && s.Register != nil && s.Position == nil:
			line = fmt.Sprintf("%s events at %s: %s", layer, place, class)
		case s.Stage == "":
			line = fmt.Sprintf("%s event at %s: %s", layer, place, class)
		case s.Report != "":
			line = fmt.Sprintf("%s stage %s: %s by %s", layer, stage, class, report)
		case place != "":
			line = fmt.Sprintf("%s stage %s: %s at %s", layer, stage, class, place)
		default:
			line = fmt.Sprintf("%s stage %s: %s", layer, stage, class)
		}
		if len(s.Digest) > 0 {
			line += fmt.Sprintf(" (%s %x)", escapeControl(s.Algorithm), s.Digest)
		}
		switch n := len(s.Contents); {
		case n > maxPrintedContents:
			line += fmt.Sprintf(", contents of %d bytes", n)
		case n > 0:
			line += fmt.Sprintf(", contents %x", s.Contents)
		}
		lines = append(lines, line)
	}
	return lines
}

// imaLines prints the os claims of a result whose request carried an IMA
// list, and nothing for any other result. Every path and the template name
// come from the measured machine, so each is quoted on a line of its own.
func imaLines(res *client.AttestationAppraisalResult) []string {
	var lines []string
	named := func(label string, paths []string) {
		for _, path := range paths {
			lines = append(lines, label+": "+strconv.Quote(path))
		}
	}
	if m := res.IMAMeasurements; m != nil {
		class := "IMA list: " + escapeUnprintable(m.Class)
		if m.Unanchored {
			class += ", unanchored (no verified quote proves it)"
		}
		aggregate := "not judged"
		if m.BootAggregate != "" {
			aggregate = escapeUnprintable(m.BootAggregate)
		}
		lines = append(lines, class,
			fmt.Sprintf("IMA entries: %d (proven %d, unjudged %d, of another register %d)", m.Entries, m.Proven, m.Unjudged, m.OtherRegister),
			fmt.Sprintf("IMA files: matched %d, excused %d", m.Matched, m.Excused),
			"IMA boot aggregate: "+aggregate)
		if m.UnsupportedTemplate != "" {
			lines = append(lines, "IMA unsupported template: "+strconv.Quote(m.UnsupportedTemplate))
		}
		named("IMA forged file", m.Forged)
		named("IMA unknown file", m.Unknown)
		named("IMA uncompared file", m.Uncompared)
		if m.Violations > 0 {
			lines = append(lines, fmt.Sprintf("IMA violations: %d", m.Violations))
		}
		// The quote proves that a violation occurred, never its path.
		named("IMA violation path, unproven", m.ViolationPathsListed)
		if m.Omitted > 0 {
			lines = append(lines, fmt.Sprintf("IMA paths not named: %d", m.Omitted))
		}
	}
	named("IMA excused folder", res.IMAPolicyExceptions)
	return lines
}

// escapeUnprintable returns s quoted Go-style when it holds a character
// that does not print, a direction override included, and s unchanged
// otherwise. Unlike escapeControl it is for text the measured machine
// supplies.
func escapeUnprintable(s string) string {
	for _, r := range s {
		if !strconv.IsPrint(r) {
			return strconv.Quote(s)
		}
	}
	return s
}

func init() {
	attestationCmd.AddCommand(attestationAppraiseCmd)

	flags := attestationAppraiseCmd.Flags()
	flags.String("reference-values", "", "Name of the stored reference values to appraise against (required)")
	flags.String("ak-cert", "", "Attestation-key certificate PEM file, leaf first (required)")
	flags.String("quote", "", "Marshaled TPMS_ATTEST file (required)")
	flags.String("signature", "", "Quote signature file (required)")
	flags.String("nonce", "", "Qualifying data the quote carries, hex (required)")
	flags.Var(appraisePCRs, "pcr", "PCR value <index>=<hex>, index 0-23; repeatable (at least one required)")
	flags.String("event-log", "", "TCG event log file (optional)")
	flags.String("ima-log", "", "Linux IMA measurement list file, binary form; an empty file is sent as an empty list (optional)")
}
