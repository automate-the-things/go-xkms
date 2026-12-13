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

package cmd

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// appraiseFixture is TPM quote evidence signed by an attestation key under
// akCA, and reference values for its PCRs signed under rvCA.
type appraiseFixture struct {
	akCA, rvCA *appraisaltest.Authority
	ak         *appraisaltest.AttestationKey
	pcrs       map[uint32][]byte
	corim      []byte
}

// newAppraiseFixture generates the fixture's keys and certificates at test
// time.
func newAppraiseFixture(t *testing.T) *appraiseFixture {
	t.Helper()
	f := &appraiseFixture{pcrs: appraisaltest.PCRValues(0, 7)}
	var err error
	f.akCA, err = appraisaltest.NewAuthority("AK CA")
	require.NoError(t, err)
	f.rvCA, err = appraisaltest.NewAuthority("Reference Value CA")
	require.NoError(t, err)
	f.ak, err = appraisaltest.IssueAttestationKey(f.akCA, true)
	require.NoError(t, err)
	signerCert, signerKey, err := appraisaltest.SignerUnder(f.rvCA)
	require.NoError(t, err)
	f.corim, err = appraisaltest.SignCoRIM(f.pcrs, signerKey, []*x509.Certificate{signerCert})
	require.NoError(t, err)
	return f
}

// endorse stores the fixture's trust anchors and its "golden" reference
// values through client.
func (f *appraiseFixture) endorse(t *testing.T, client transport.AttestationAppraisalService) {
	t.Helper()
	ctx := context.Background()
	_, err := client.PutAttestationEndorsement(ctx, &transport.PutAttestationEndorsementRequest{
		Name: "ak-ca", Kind: xkmssdk.AttestationEndorsementAKRoot, CertificatePEM: f.akCA.CertificatePEM(),
	})
	require.NoError(t, err)
	_, err = client.PutAttestationEndorsement(ctx, &transport.PutAttestationEndorsementRequest{
		Name: "rv-ca", Kind: xkmssdk.AttestationEndorsementReferenceSigner, CertificatePEM: f.rvCA.CertificatePEM(),
	})
	require.NoError(t, err)
	_, err = client.PutAttestationReferenceValues(ctx, &transport.PutAttestationReferenceValuesRequest{
		Name: "golden", SignedCoRIM: f.corim,
	})
	require.NoError(t, err)
}

// args writes a quote over the fixture's PCRs with nonce to files in a temp
// dir and returns the appraise verb's arguments for it.
func (f *appraiseFixture) args(t *testing.T, nonce []byte) []string {
	t.Helper()
	quote, err := appraisaltest.SignQuote(f.ak, f.pcrs, nonce)
	require.NoError(t, err)
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	args := []string{
		"--reference-values", "golden",
		"--ak-cert", write("ak.pem", f.ak.CertificatePEM()),
		"--quote", write("quote.bin", quote.Attest),
		"--signature", write("quote.sig", quote.Signature),
		"--nonce", hex.EncodeToString(nonce),
	}
	indices := make([]int, 0, len(f.pcrs))
	for idx := range f.pcrs {
		indices = append(indices, int(idx))
	}
	sort.Ints(indices)
	for _, idx := range indices {
		args = append(args, "--pcr", fmt.Sprintf("%d=%s", idx, hex.EncodeToString(f.pcrs[uint32(idx)])))
	}
	return args
}

// runAppraise runs a fresh appraise command with args and returns its
// output.
func runAppraise(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := &cobra.Command{Use: "appraise", RunE: runAttestationAppraise, SilenceUsage: true, SilenceErrors: true}
	addAttestationAppraiseFlags(cmd)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// TestAttestationAppraise_StandaloneUsesEmbeddedTransport drives the
// appraise verb with no xkmsd configured: the quote is appraised by the
// local Verifier through the sdk/go embedded transport, against the
// endorsements and reference values stored through that same transport.
func TestAttestationAppraise_StandaloneUsesEmbeddedTransport(t *testing.T) {
	isolateXKMSdEndpoint(t)
	previous := connectAppraisalServer
	connectAppraisalServer = func(*cobra.Command) (attestationAppraisalClient, error) {
		t.Fatal("a standalone appraisal must not connect to xkmsd")
		return nil, nil
	}
	t.Cleanup(func() { connectAppraisalServer = previous })

	f := newAppraiseFixture(t)
	client, err := openAttestationAppraisal(&cobra.Command{})
	require.NoError(t, err)
	local, ok := client.(*localAttestationAppraisal)
	require.True(t, ok, "standalone xkey must use the embedded transport, got %T", client)
	f.endorse(t, local.Transport)
	require.NoError(t, client.Close())

	t.Run("verified", func(t *testing.T) {
		out, err := runAppraise(t, f.args(t, []byte("xkey-appraise-nonce-000000000000"))...)
		require.NoError(t, err, out)
		assert.Contains(t, out, "Appraisal: verified")
		assert.Contains(t, out, "Reference values: golden")
	})

	t.Run("wrong nonce is not verified", func(t *testing.T) {
		args := f.args(t, []byte("xkey-appraise-nonce-000000000000"))
		for i, arg := range args {
			if arg == "--nonce" {
				args[i+1] = hex.EncodeToString([]byte("another-nonce-000000000000000000"))
			}
		}
		out, err := runAppraise(t, args...)
		require.ErrorIs(t, err, ErrAppraiseNotVerified)
		assert.Contains(t, out, "NOT verified")
	})

	t.Run("unknown reference values are not verified", func(t *testing.T) {
		args := append(f.args(t, []byte("xkey-appraise-nonce-000000000000")), "--reference-values", "missing")
		out, err := runAppraise(t, args...)
		require.ErrorIs(t, err, ErrAppraiseNotVerified)
		assert.Contains(t, out, "NOT verified")
	})
}

// appraisalServerFake is the xkmsd Verifier a server-mode test connects to.
type appraisalServerFake struct {
	transport.AttestationAppraisalService
	got    *transport.AppraiseAttestationQuoteRequest
	closed bool
}

func (s *appraisalServerFake) AppraiseAttestationQuote(_ context.Context, req *transport.AppraiseAttestationQuoteRequest) (*transport.AttestationResult, error) {
	s.got = req
	return &transport.AttestationResult{Verified: true, ReferenceValues: req.ReferenceValues}, nil
}

func (s *appraisalServerFake) Close() error {
	s.closed = true
	return nil
}

// TestAttestationAppraise_ServerUsesRemoteTransport proves that with an
// xkmsd endpoint configured the verb sends the evidence to the server's
// Verifier and never opens the local store.
func TestAttestationAppraise_ServerUsesRemoteTransport(t *testing.T) {
	isolateXKMSdEndpoint(t)
	t.Setenv(envXKMSdURL, "unix:///run/xkmsd-test.sock")
	server := &appraisalServerFake{}
	previousServer, previousLocal := connectAppraisalServer, openLocalAttestationAppraisal
	connectAppraisalServer = func(*cobra.Command) (attestationAppraisalClient, error) { return server, nil }
	openLocalAttestationAppraisal = func(context.Context) (attestationAppraisalClient, error) {
		t.Fatal("a server appraisal must not open the local store")
		return nil, nil
	}
	t.Cleanup(func() {
		connectAppraisalServer, openLocalAttestationAppraisal = previousServer, previousLocal
	})

	f := newAppraiseFixture(t)
	out, err := runAppraise(t, f.args(t, []byte("xkey-appraise-nonce-000000000000"))...)
	require.NoError(t, err, out)
	require.NotNil(t, server.got)
	assert.Equal(t, "golden", server.got.ReferenceValues)
	assert.Equal(t, f.ak.CertificatePEM(), server.got.AKCertificatePEM)
	assert.Len(t, server.got.PCRs, len(f.pcrs))
	assert.True(t, server.closed)
}

// TestAttestationAppraise_FlagsCheckedBeforeConnecting proves a malformed
// request fails on the flags and reaches no Verifier.
func TestAttestationAppraise_FlagsCheckedBeforeConnecting(t *testing.T) {
	isolateXKMSdEndpoint(t)
	previous := openLocalAttestationAppraisal
	openLocalAttestationAppraisal = func(context.Context) (attestationAppraisalClient, error) {
		t.Fatal("a malformed request must reach no Verifier")
		return nil, nil
	}
	t.Cleanup(func() { openLocalAttestationAppraisal = previous })

	f := newAppraiseFixture(t)
	valid := f.args(t, []byte("xkey-appraise-nonce-000000000000"))
	cases := map[string][]string{
		"no reference values": {"--ak-cert", "x"},
		"missing ak-cert":     {"--reference-values", "golden"},
		"nonce not hex":       append(append([]string{}, valid...), "--nonce", "zz"),
		"pcr not index=hex":   append(append([]string{}, valid...), "--pcr", "7"),
		"pcr index too high":  append(append([]string{}, valid...), "--pcr", "24=00"),
		"pcr value not hex":   append(append([]string{}, valid...), "--pcr", "3=zz"),
		"pcr given twice":     append(append([]string{}, valid...), "--pcr", "7=00"),
		"unreadable quote":    append(append([]string{}, valid...), "--quote", filepath.Join(t.TempDir(), "absent")),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := runAppraise(t, args...)
			require.ErrorIs(t, err, ErrAppraiseFlagsInvalid)
		})
	}
}
