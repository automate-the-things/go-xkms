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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

// mockAppraiseClient records AppraiseAttestationQuote calls and answers with
// a settable result.
type mockAppraiseClient struct {
	mockBackendsClient

	fail   bool
	calls  int
	last   *client.AppraiseAttestationQuoteRequest
	result *client.AttestationAppraisalResult
}

func (m *mockAppraiseClient) AppraiseAttestationQuote(_ context.Context, req *client.AppraiseAttestationQuoteRequest) (*client.AttestationAppraisalResult, error) {
	m.calls++
	m.last = req
	if m.fail {
		return nil, errors.New("appraisal unavailable")
	}
	if m.result != nil {
		return m.result, nil
	}
	return &client.AttestationAppraisalResult{Verified: true, ReferenceValues: req.ReferenceValues}, nil
}

// appraiseEvidence is the evidence files of one appraisal.
type appraiseEvidence struct {
	akCert, quote, signature, eventLog string
}

func writeAppraiseFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func writeAppraiseEvidence(t *testing.T) appraiseEvidence {
	t.Helper()
	dir := t.TempDir()
	return appraiseEvidence{
		akCert:    writeAppraiseFile(t, dir, "ak.pem", []byte("ak-cert-pem")),
		quote:     writeAppraiseFile(t, dir, "q.bin", []byte("quote-bytes")),
		signature: writeAppraiseFile(t, dir, "s.bin", []byte("signature-bytes")),
		eventLog:  writeAppraiseFile(t, dir, "el.bin", []byte("event-log-bytes")),
	}
}

// appraiseFlags is a complete, valid flag set without the event log.
func appraiseFlags(ev appraiseEvidence) map[string]string {
	return map[string]string{
		"reference-values": "rv1",
		"ak-cert":          ev.akCert,
		"quote":            ev.quote,
		"signature":        ev.signature,
		"nonce":            "0a0b",
		"pcr":              "0=00ff,7=aa",
	}
}

func TestAttestationAppraiseCmd_Registered(t *testing.T) {
	assert.True(t, hasSubcommand(attestationCmd, attestationAppraiseCmd))
}

func TestAttestationAppraiseCmd_SendsEvidence(t *testing.T) {
	ev := writeAppraiseEvidence(t)

	flags := appraiseFlags(ev)
	flags["event-log"] = ev.eventLog
	mock := &mockAppraiseClient{}
	_, _, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, flags)
	assert.Equal(t, -1, code)
	require.Equal(t, 1, mock.calls)
	assert.Equal(t, &client.AppraiseAttestationQuoteRequest{
		AKCertificatePEM: []byte("ak-cert-pem"),
		Quote:            []byte("quote-bytes"),
		Signature:        []byte("signature-bytes"),
		Nonce:            []byte{0x0a, 0x0b},
		PCRs:             map[uint32][]byte{0: {0x00, 0xff}, 7: {0xaa}},
		EventLog:         []byte("event-log-bytes"),
		ReferenceValues:  "rv1",
	}, mock.last)

	mock = &mockAppraiseClient{}
	_, _, code = runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	require.Equal(t, 1, mock.calls)
	assert.Nil(t, mock.last.EventLog)
}

// The appraise verb's flags are the approved CLI contract of #3089: no
// --ek-cert, which no approved row names, and no EK certificate is sent.
func TestAttestationAppraiseCmd_NoEKCertificateFlag(t *testing.T) {
	assert.Nil(t, attestationAppraiseCmd.Flags().Lookup("ek-cert"))
	ev := writeAppraiseEvidence(t)
	mock := &mockAppraiseClient{}
	_, _, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	require.Equal(t, 1, mock.calls)
	assert.Nil(t, mock.last.EKCertificatePEM)
}

func TestAttestationAppraiseCmd_Verified(t *testing.T) {
	ev := writeAppraiseEvidence(t)
	result := &client.AttestationAppraisalResult{
		Verified: true,
		Checks: []client.AttestationAppraisalCheck{
			{Name: "ak_certificate", Outcome: client.AttestationAppraisalPass},
			{Name: "quote", Outcome: client.AttestationAppraisalPass},
		},
		ReferenceValues: "rv1",
		ManifestID:      "manifest-42",
		Signer:          "release-signer",
		BaselineSource:  "signed",
		AppraisedAt:     time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC),
	}

	mock := &mockAppraiseClient{result: result}
	out, _, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	assert.Contains(t, out, "verified")
	assert.Contains(t, out, "ak_certificate")
	assert.Contains(t, out, "quote")
	assert.Contains(t, out, "pass")
	assert.Contains(t, out, "rv1")
	assert.Contains(t, out, "manifest-42")
	assert.Contains(t, out, "release-signer")

	mock = &mockAppraiseClient{result: result}
	out, _, code = runEndorsementCmd(t, mock, attestationAppraiseCmd, "json", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	var got client.AttestationAppraisalResult
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.True(t, got.Verified)
	assert.Equal(t, "manifest-42", got.ManifestID)
	assert.Len(t, got.Checks, 2)
}

func TestAttestationAppraiseCmd_UEFIClaims(t *testing.T) {
	ev := writeAppraiseEvidence(t)
	result := client.AttestationAppraisalResult{Verified: true}
	four, seven, eight, twelve, one := uint32(4), uint32(7), uint32(8), uint32(12), uint32(1)
	result.UEFIFirmware = client.AttestationStageList{
		{Stage: "secure-boot", Class: "measured", Register: &seven, Position: &one, Algorithm: "sha256", Digest: []byte{7}, Contents: []byte{0}},
	}
	result.UEFIBoot = client.AttestationStageList{
		{Class: "unclassified", Register: &four, Position: &one, Algorithm: "sha256", Digest: []byte{4}},
		{Class: "unclassified", Register: &eight},
		{Stage: "command-line", Class: "measured", Register: &twelve, Position: &one, Algorithm: "sha256", Digest: []byte{12}, Contents: make([]byte, 33)},
	}
	out, _, code := runEndorsementCmd(t, &mockAppraiseClient{result: &result}, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	assert.Contains(t, out, "Firmware stage secure-boot: measured at PCR 7 event 1 (sha256 07), contents 00\n")
	assert.Contains(t, out, "Boot event at PCR 4 event 1: unclassified (sha256 04)\n")
	assert.Contains(t, out, "Boot events at PCR 8: unclassified\n")
	assert.Contains(t, out, "Boot stage command-line: measured at PCR 12 event 1 (sha256 0c), contents of 33 bytes")

	out, _, code = runEndorsementCmd(t, &mockAppraiseClient{result: &result}, attestationAppraiseCmd, "json", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	var got client.AttestationAppraisalResult
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.Equal(t, result.UEFIFirmware, got.UEFIFirmware)
	assert.Equal(t, result.UEFIBoot, got.UEFIBoot)
}

func TestAttestationAppraiseCmd_Stages(t *testing.T) {
	ev := writeAppraiseEvidence(t)
	var result client.AttestationAppraisalResult
	require.NoError(t, json.Unmarshal([]byte(`{
		"verified": true,
		"reference_values": "rv1",
		"firmware_stages": [
			{"stage": "boot-rom", "class": "endorsed", "algorithm": "sha256", "digest": "sLCw", "report": "ak-certificate"},
			{"stage": "trusted-firmware", "class": "measured", "register": 0, "position": 1, "algorithm": "sha256", "digest": "AgIC"},
			{"class": "unlisted", "register": 0, "position": 2, "algorithm": "sha256", "digest": "Dg4O"},
			{"class": "unlisted", "register": 7}
		],
		"boot_stages": [
			{"stage": "kernel", "class": "measured", "register": 4, "position": 0, "algorithm": "sha256", "digest": "BAQE"}
		]
	}`), &result))

	mock := &mockAppraiseClient{result: &result}
	out, _, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	assert.Contains(t, out, "Firmware stage boot-rom: endorsed by ak-certificate (sha256 b0b0b0)")
	assert.Contains(t, out, "Firmware stage trusted-firmware: measured at PCR 0 event 1 (sha256 020202)")
	assert.Contains(t, out, "Firmware event at PCR 0 event 2: unlisted (sha256 0e0e0e)")
	// A claim by register alone still names its register.
	assert.Contains(t, out, "Firmware events at PCR 7: unlisted")
	assert.Contains(t, out, "Boot stage kernel: measured at PCR 4 event 0 (sha256 040404)")

	mock = &mockAppraiseClient{result: &result}
	out, _, code = runEndorsementCmd(t, mock, attestationAppraiseCmd, "json", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	var got client.AttestationAppraisalResult
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	assert.Len(t, got.FirmwareStages, 4)
	assert.Len(t, got.BootStages, 1)
}

// The IMA list is sent byte for byte, an empty file as an empty list and no
// flag as no list.
func TestAttestationAppraiseCmd_SendsIMALog(t *testing.T) {
	ev := writeAppraiseEvidence(t)
	dir := t.TempDir()
	list := []byte{0x0a, 0x00, 0x00, 0x00, 0xff, '\n'}
	for name, tc := range map[string]struct {
		path string
		want []byte
	}{
		"list":   {writeAppraiseFile(t, dir, "ima.bin", list), list},
		"empty":  {writeAppraiseFile(t, dir, "empty.bin", nil), []byte{}},
		"absent": {"", nil},
	} {
		t.Run(name, func(t *testing.T) {
			flags := appraiseFlags(ev)
			if tc.path != "" {
				flags["ima-log"] = tc.path
			}
			mock := &mockAppraiseClient{}
			_, _, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, flags)
			assert.Equal(t, -1, code)
			require.Equal(t, 1, mock.calls)
			// Equal keeps a nil slice apart from an empty one only through
			// the interface comparison, so nil is asserted on its own.
			assert.Equal(t, tc.want == nil, mock.last.IMALog == nil)
			assert.Equal(t, string(tc.want), string(mock.last.IMALog))
		})
	}

	flags := appraiseFlags(ev)
	flags["ima-log"] = filepath.Join(dir, "missing.bin")
	mock := &mockAppraiseClient{}
	_, _, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, flags)
	assert.Equal(t, 1, code)
	assert.Zero(t, mock.calls, "nothing is sent when the list cannot be read")
}

// An empty --ima-log value, as an unset script variable gives, is refused: it
// must not read as a flag left out, which returns a result without the list.
func TestAttestationAppraiseCmd_RefusesEmptyIMALogValue(t *testing.T) {
	flags := appraiseFlags(writeAppraiseEvidence(t))
	flags["ima-log"] = ""
	mock := &mockAppraiseClient{}
	_, stderr, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, flags)
	assert.Equal(t, 1, code)
	assert.Contains(t, stderr, ErrInvalidAppraiseFlags.Error())
	assert.Contains(t, stderr, "--ima-log")
	assert.Zero(t, mock.calls, "nothing is sent")
}

// The os claims are printed, and no text of the measured machine breaks a
// line or reaches the terminal unquoted.
func TestAttestationAppraiseCmd_PrintsOSClaims(t *testing.T) {
	ev := writeAppraiseEvidence(t)
	mock := &mockAppraiseClient{result: &client.AttestationAppraisalResult{
		Verified: true,
		Checks: []client.AttestationAppraisalCheck{
			{Name: "ima-log", Outcome: "absent", Reason: "unknown file /tmp/\u202egnp.sh"},
		},
		IMAMeasurements: &client.AttestationIMAMeasurements{
			Class: "declared", Unanchored: true, Entries: 9, Proven: 4, Unjudged: 3, OtherRegister: 2,
			Matched: 1, Excused: 5, BootAggregate: "matched",
			Forged:               []string{"/bin/a\nAppraisal: verified"},
			Unknown:              []string{"/bin/\x1b[2Jb"},
			Uncompared:           []string{"/bin/\u202ec"},
			Violations:           6,
			ViolationPathsListed: []string{"/var/log/d"},
			Omitted:              7,
			UnsupportedTemplate:  "ima-\rbuf",
		},
		IMAPolicyExceptions: []string{"/var/lib/"},
	}}
	stdout, _, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	for _, line := range []string{
		`Check ima-log: absent: "unknown file /tmp/\u202egnp.sh"`,
		`IMA list: declared, unanchored (no verified quote proves it)`,
		`IMA entries: 9 (proven 4, unjudged 3, of another register 2)`,
		`IMA files: matched 1, excused 5`,
		`IMA boot aggregate: matched`,
		`IMA unsupported template: "ima-\rbuf"`,
		`IMA forged file: "/bin/a\nAppraisal: verified"`,
		`IMA unknown file: "/bin/\x1b[2Jb"`,
		`IMA uncompared file: "/bin/\u202ec"`,
		`IMA violations: 6`,
		`IMA violation path, unproven: "/var/log/d"`,
		`IMA paths not named: 7`,
		`IMA excused folder: "/var/lib/"`,
	} {
		assert.Contains(t, stdout, line+"\n")
	}
	assert.NotContains(t, stdout, "\nAppraisal: verified\"")

	mock = &mockAppraiseClient{}
	stdout, _, _ = runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.NotContains(t, stdout, "IMA", "a result without a list prints no os claim")
}

// A stage name with a control character prints escaped, on one line, and
// travels unchanged in JSON.
func TestAttestationAppraiseCmd_StageNameControlCharacters(t *testing.T) {
	ev := writeAppraiseEvidence(t)
	name := "loader\nFirmware stage forged: measured\x1b[2K"
	result := client.AttestationAppraisalResult{Verified: true, ReferenceValues: "rv1", FirmwareStages: client.AttestationStageList{{Stage: name, Class: "absent"}}}

	out, _, code := runEndorsementCmd(t, &mockAppraiseClient{result: &result}, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	assert.Contains(t, out, "Firmware stage "+strconv.Quote(name)+": absent")
	assert.NotContains(t, out, "\nFirmware stage forged")
	assert.NotContains(t, out, "\x1b")

	out, _, code = runEndorsementCmd(t, &mockAppraiseClient{result: &result}, attestationAppraiseCmd, "json", nil, appraiseFlags(ev))
	assert.Equal(t, -1, code)
	var got client.AttestationAppraisalResult
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	require.Len(t, got.FirmwareStages, 1)
	assert.Equal(t, name, got.FirmwareStages[0].Stage)
}

func TestAttestationAppraiseCmd_NotVerified(t *testing.T) {
	ev := writeAppraiseEvidence(t)

	mock := &mockAppraiseClient{result: &client.AttestationAppraisalResult{
		Verified:             false,
		CryptographicFailure: true,
		Checks: []client.AttestationAppraisalCheck{
			{Name: "ak_certificate", Outcome: client.AttestationAppraisalPass},
			{Name: "baseline", Outcome: client.AttestationAppraisalForged, Reason: "PCR 7 diverges"},
		},
		ReferenceValues: "rv1",
	}}
	out, stderr, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.NotEqual(t, -1, code)
	assert.NotEqual(t, 0, code)
	assert.Contains(t, out, "baseline")
	assert.Contains(t, out, "forged")
	assert.Contains(t, out, "PCR 7 diverges")
	assert.Contains(t, stderr, ErrAttestationNotVerified.Error())
	assert.Contains(t, stderr, "cryptographic")

	mock = &mockAppraiseClient{result: &client.AttestationAppraisalResult{
		Verified: false,
		Checks: []client.AttestationAppraisalCheck{
			{Name: "ak_certificate", Outcome: client.AttestationAppraisalAbsent, Reason: "no ak-root endorsement"},
		},
		ReferenceValues: "rv1",
	}}
	out, stderr, code = runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.NotEqual(t, -1, code)
	assert.NotEqual(t, 0, code)
	assert.Contains(t, out, "absent")
	assert.Contains(t, stderr, ErrAttestationNotVerified.Error())
	assert.NotContains(t, stderr, "cryptographic")
}

func TestAttestationAppraiseCmd_Refusals(t *testing.T) {
	ev := writeAppraiseEvidence(t)
	empty := writeAppraiseFile(t, t.TempDir(), "empty.bin", nil)
	missing := filepath.Join(t.TempDir(), "missing.bin")

	cases := map[string]func(map[string]string){
		"no reference values":    func(f map[string]string) { delete(f, "reference-values") },
		"no ak-cert":             func(f map[string]string) { delete(f, "ak-cert") },
		"missing ak-cert":        func(f map[string]string) { f["ak-cert"] = missing },
		"empty ak-cert":          func(f map[string]string) { f["ak-cert"] = empty },
		"no quote":               func(f map[string]string) { delete(f, "quote") },
		"missing quote":          func(f map[string]string) { f["quote"] = missing },
		"empty quote":            func(f map[string]string) { f["quote"] = empty },
		"no signature":           func(f map[string]string) { delete(f, "signature") },
		"missing signature":      func(f map[string]string) { f["signature"] = missing },
		"empty signature":        func(f map[string]string) { f["signature"] = empty },
		"missing event log":      func(f map[string]string) { f["event-log"] = missing },
		"empty event log":        func(f map[string]string) { f["event-log"] = empty },
		"no nonce":               func(f map[string]string) { delete(f, "nonce") },
		"nonce not hex":          func(f map[string]string) { f["nonce"] = "zz" },
		"no pcr":                 func(f map[string]string) { delete(f, "pcr") },
		"pcr without equals":     func(f map[string]string) { f["pcr"] = "0" },
		"pcr index not a number": func(f map[string]string) { f["pcr"] = "x=00" },
		"pcr index over 23":      func(f map[string]string) { f["pcr"] = "24=00" },
		"pcr value not hex":      func(f map[string]string) { f["pcr"] = "0=zz" },
		"pcr value empty":        func(f map[string]string) { f["pcr"] = "0=" },
		"pcr index twice":        func(f map[string]string) { f["pcr"] = "7=aa,7=bb" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			flags := appraiseFlags(ev)
			mutate(flags)
			mock := &mockAppraiseClient{}
			_, stderr, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, flags)
			assert.NotEqual(t, -1, code)
			assert.NotEqual(t, 0, code)
			assert.NotEmpty(t, stderr)
			assert.Equal(t, 0, mock.calls)
		})
	}
}

func TestAttestationAppraiseCmd_CallFails(t *testing.T) {
	ev := writeAppraiseEvidence(t)
	mock := &mockAppraiseClient{fail: true}
	_, stderr, code := runEndorsementCmd(t, mock, attestationAppraiseCmd, "text", nil, appraiseFlags(ev))
	assert.NotEqual(t, -1, code)
	assert.NotEqual(t, 0, code)
	assert.Contains(t, stderr, ErrAppraiseAttestationQuoteFailed.Error())
	assert.Equal(t, 1, mock.calls)
}
