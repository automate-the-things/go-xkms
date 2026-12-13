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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// runAttestationStoreVerb runs a fresh copy of the named verb with args and
// returns its output.
func runAttestationStoreVerb(t *testing.T, verb string, args ...string) (string, error) {
	t.Helper()
	runs := map[string]func(*cobra.Command, []string) error{
		"endorsement put":         runEndorsementPut,
		"endorsement list":        runEndorsementList,
		"endorsement delete":      runEndorsementDelete,
		"reference-values put":    runReferenceValuesPut,
		"reference-values get":    runReferenceValuesGet,
		"reference-values list":   runReferenceValuesList,
		"reference-values delete": runReferenceValuesDelete,
	}
	run, ok := runs[verb]
	require.True(t, ok, "unknown verb %q", verb)
	newCmd := func() *cobra.Command {
		return &cobra.Command{Use: verb, RunE: run, SilenceUsage: true, SilenceErrors: true}
	}
	cmd, endorsementPut, endorsementList, referenceValuesPut := newCmd(), newCmd(), newCmd(), newCmd()
	switch verb {
	case "endorsement put":
		endorsementPut = cmd
	case "endorsement list":
		endorsementList = cmd
	case "reference-values put":
		referenceValuesPut = cmd
	}
	addAttestationStoreFlags(endorsementPut, endorsementList, referenceValuesPut, cmd)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// writeStoreInput writes data to a file in a temp dir and returns its path.
func writeStoreInput(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

// TestAttestationStore_StandaloneFillsLocalVerifier proves standalone xkey
// fills its own Verifier's store through the embedded transport: the
// endorsements and reference values put with the xkey verbs are the ones a
// later appraisal is judged against, and deleting them changes the verdict.
func TestAttestationStore_StandaloneFillsLocalVerifier(t *testing.T) {
	isolateXKMSdEndpoint(t)
	previous := connectAppraisalServer
	connectAppraisalServer = func(*cobra.Command) (attestationAppraisalClient, error) {
		t.Fatal("a standalone store call must not connect to xkmsd")
		return nil, nil
	}
	t.Cleanup(func() { connectAppraisalServer = previous })

	f := newAppraiseFixture(t)
	nonce := []byte("xkey-store-nonce-000000000000000")

	out, err := runAttestationStoreVerb(t, "endorsement put", "ak-ca", "--kind", "ak-root",
		"--cert", writeStoreInput(t, "ak-ca.pem", f.akCA.CertificatePEM()))
	require.NoError(t, err, out)
	assert.Contains(t, out, "Put endorsement ak-ca (ak-root)")
	out, err = runAttestationStoreVerb(t, "endorsement put", "rv-ca", "--kind", "reference-signer",
		"--cert", writeStoreInput(t, "rv-ca.pem", f.rvCA.CertificatePEM()))
	require.NoError(t, err, out)

	out, err = runAttestationStoreVerb(t, "endorsement list", "--kind", "reference-signer")
	require.NoError(t, err, out)
	assert.Contains(t, out, "rv-ca\treference-signer")
	assert.NotContains(t, out, "ak-ca")

	out, err = runAttestationStoreVerb(t, "reference-values put", "golden",
		"--corim", writeStoreInput(t, "golden.corim", f.corim))
	require.NoError(t, err, out)
	assert.Contains(t, out, "Put reference values golden")

	out, err = runAttestationStoreVerb(t, "reference-values get", "golden")
	require.NoError(t, err, out)
	assert.Contains(t, out, "golden\tmanifest=")
	assert.Contains(t, out, "pcrs=0,7")

	out, err = runAttestationStoreVerb(t, "reference-values list", "--json")
	require.NoError(t, err, out)
	var listed transport.ListAttestationReferenceValuesResponse
	require.NoError(t, json.Unmarshal([]byte(out), &listed))
	require.Len(t, listed.ReferenceValues, 1)
	assert.Equal(t, "golden", listed.ReferenceValues[0].Name)

	out, err = runAppraise(t, f.args(t, nonce)...)
	require.NoError(t, err, out)
	assert.Contains(t, out, "Appraisal: verified")

	out, err = runAttestationStoreVerb(t, "endorsement delete", "ak-ca")
	require.NoError(t, err, out)
	out, err = runAppraise(t, f.args(t, nonce)...)
	require.ErrorIs(t, err, ErrAppraiseNotVerified, out)

	out, err = runAttestationStoreVerb(t, "reference-values delete", "golden")
	require.NoError(t, err, out)
	out, err = runAttestationStoreVerb(t, "reference-values list")
	require.NoError(t, err, out)
	assert.Contains(t, out, "No reference values")

	_, err = runAttestationStoreVerb(t, "reference-values get", "golden")
	require.ErrorIs(t, err, ErrAttestationStoreFailed, "a deleted record is refused by the Verifier")
}

// storeServerFake is the xkmsd Verifier a server-mode store test connects
// to.
type storeServerFake struct {
	transport.AttestationAppraisalService
	put    *transport.PutAttestationEndorsementRequest
	closed bool
}

func (s *storeServerFake) PutAttestationEndorsement(_ context.Context, req *transport.PutAttestationEndorsementRequest) (*transport.AttestationEndorsement, error) {
	s.put = req
	return &transport.AttestationEndorsement{Name: req.Name, Kind: req.Kind}, nil
}

func (s *storeServerFake) Close() error {
	s.closed = true
	return nil
}

// TestAttestationStore_ServerUsesRemoteTransport proves that with an xkmsd
// endpoint configured an endorsement goes to the server's Verifier and the
// local store is never opened.
func TestAttestationStore_ServerUsesRemoteTransport(t *testing.T) {
	isolateXKMSdEndpoint(t)
	t.Setenv(envXKMSdURL, "unix:///run/xkmsd-test.sock")
	server := &storeServerFake{}
	previousServer, previousLocal := connectAppraisalServer, openLocalAttestationAppraisal
	connectAppraisalServer = func(*cobra.Command) (attestationAppraisalClient, error) { return server, nil }
	openLocalAttestationAppraisal = func(context.Context) (attestationAppraisalClient, error) {
		t.Fatal("a server store call must not open the local store")
		return nil, nil
	}
	t.Cleanup(func() {
		connectAppraisalServer, openLocalAttestationAppraisal = previousServer, previousLocal
	})

	f := newAppraiseFixture(t)
	out, err := runAttestationStoreVerb(t, "endorsement put", "ak-ca", "--kind", "ak-root",
		"--cert", writeStoreInput(t, "ak-ca.pem", f.akCA.CertificatePEM()))
	require.NoError(t, err, out)
	require.NotNil(t, server.put)
	assert.Equal(t, f.akCA.CertificatePEM(), server.put.CertificatePEM)
	assert.True(t, server.closed)
}

// TestAttestationStore_FlagsCheckedBeforeConnecting proves malformed store
// flags fail before any Verifier is reached.
func TestAttestationStore_FlagsCheckedBeforeConnecting(t *testing.T) {
	isolateXKMSdEndpoint(t)
	previous := openLocalAttestationAppraisal
	openLocalAttestationAppraisal = func(context.Context) (attestationAppraisalClient, error) {
		t.Fatal("a malformed request must reach no Verifier")
		return nil, nil
	}
	t.Cleanup(func() { openLocalAttestationAppraisal = previous })

	pem := writeStoreInput(t, "root.pem", []byte("pem"))
	empty := writeStoreInput(t, "empty", nil)
	cases := map[string][]string{
		"unknown kind":           {"endorsement put", "a", "--kind", "bogus", "--cert", pem},
		"neither cert nor key":   {"endorsement put", "a", "--kind", "ak-root"},
		"both cert and key":      {"endorsement put", "a", "--kind", "ak-root", "--cert", pem, "--public-key", pem},
		"empty cert file":        {"endorsement put", "a", "--kind", "ak-root", "--cert", empty},
		"unreadable key file":    {"endorsement put", "a", "--kind", "ek-root", "--public-key", filepath.Join(t.TempDir(), "absent")},
		"list with unknown kind": {"endorsement list", "--kind", "bogus"},
		"no corim":               {"reference-values put", "golden"},
		"empty corim":            {"reference-values put", "golden", "--corim", empty},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := runAttestationStoreVerb(t, c[0], c[1:]...)
			require.ErrorIs(t, err, ErrAttestationStoreFlagsInvalid)
		})
	}
}

// TestEscapeControl_QuotesControlCharacters proves a stored name with a
// control character is printed quoted.
func TestEscapeControl_QuotesControlCharacters(t *testing.T) {
	assert.Equal(t, "plain", escapeControl("plain"))
	assert.Equal(t, `"a\x1b[2Jb"`, escapeControl("a\x1b[2Jb"))
}
