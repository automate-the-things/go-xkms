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
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	sdkembedded "github.com/jeremyhahn/go-xkms/sdk/go/transport/embedded"
	"github.com/spf13/cobra"
)

// Attestation appraisal command errors.
var (
	// ErrAppraiseFlagsInvalid indicates a missing or malformed evidence flag.
	ErrAppraiseFlagsInvalid = errors.New("attestation appraise: invalid flags")

	// ErrAppraiseFailed indicates the Verifier could not appraise the
	// evidence: it was unreachable or refused the request.
	ErrAppraiseFailed = errors.New("attestation appraise: appraisal failed")

	// ErrAppraiseNotVerified indicates the Verifier appraised the evidence
	// and did not verify it.
	ErrAppraiseNotVerified = errors.New("attestation appraise: evidence not verified")

	// ErrAppraisalStoreOpen indicates the local appraisal store could not be
	// opened.
	ErrAppraisalStoreOpen = errors.New("attestation: failed to open the local appraisal store")

	// ErrAppraiseOutputFailed indicates the result could not be written.
	ErrAppraiseOutputFailed = errors.New("attestation appraise: failed to write output")
)

const (
	// attestationDataSubdir is the data-directory subfolder of the local
	// appraisal store.
	attestationDataSubdir = "attestation"

	// localAppraisalTenant is the tenant the standalone Verifier keeps its
	// endorsements and reference values under.
	localAppraisalTenant = "local"

	// appraiseMaxPCRIndex is the highest PCR index a TPM 2.0 quote selects.
	appraiseMaxPCRIndex = 23
)

// attestationAppraisalClient is the attestation Verifier the attestation
// commands call, which the caller closes: the xkmsd client against a server,
// the sdk/go embedded transport over the local store otherwise.
type attestationAppraisalClient interface {
	transport.AttestationAppraisalService
	Close() error
}

// openAttestationAppraisal returns the Verifier the attestation commands
// use: the server's when an xkmsd endpoint is configured, else the local
// store's through the sdk/go embedded transport. Both modes share one code
// path.
func openAttestationAppraisal(cmd *cobra.Command) (attestationAppraisalClient, error) {
	if resolveXKMSdURL() != "" {
		return connectAppraisalServer(cmd)
	}
	return openLocalAttestationAppraisal(commandContext(cmd))
}

// connectAppraisalServer connects to the xkmsd server's Verifier. A variable
// so tests can observe which Verifier a command opened.
var connectAppraisalServer = func(cmd *cobra.Command) (attestationAppraisalClient, error) {
	return connectXKMSdClient(cmd)
}

// openLocalAttestationAppraisal opens the local appraisal store behind the
// sdk/go embedded transport. A variable so tests can observe which Verifier
// a command opened.
var openLocalAttestationAppraisal = func(ctx context.Context) (attestationAppraisalClient, error) {
	dir, err := featureDataDir(attestationDataSubdir)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrAppraisalStoreOpen, Cause: err}
	}
	backend, err := xkmssdk.NewFileStorageBackend(dir)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrAppraisalStoreOpen, Cause: err}
	}
	embedded, err := newLocalAppraisalTransport(backend)
	if err == nil {
		err = embedded.Connect(ctx)
	}
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrAppraisalStoreOpen, Cause: errors.Join(err, backend.Close())}
	}
	return &localAttestationAppraisal{Transport: embedded, backend: backend}, nil
}

// newLocalAppraisalTransport builds the embedded transport over an
// appraiser whose store persists through backend.
func newLocalAppraisalTransport(backend xkmssdk.StorageBackend) (*sdkembedded.Transport, error) {
	daos, err := xkmssdk.NewBackendDAOFactory(backend)
	if err != nil {
		return nil, err
	}
	store, err := xkmssdk.NewAttestationAppraisalStore(xkmssdk.AttestationAppraisalStoreConfig{DAOs: daos})
	if err != nil {
		return nil, err
	}
	appraiser, err := xkmssdk.NewAttestationAppraiser(store)
	if err != nil {
		return nil, err
	}
	return sdkembedded.NewWithService(&localAppraisalServicer{appraiser: appraiser})
}

// localAttestationAppraisal is the embedded transport over the local store;
// Close closes both.
type localAttestationAppraisal struct {
	*sdkembedded.Transport
	backend xkmssdk.StorageBackend
}

// Close closes the transport and the backend under it.
func (l *localAttestationAppraisal) Close() error {
	return errors.Join(l.Transport.Close(), l.backend.Close())
}

// localAppraisalServicer serves the attestation Verifier methods of the
// embedded transport from the local appraiser, under the one local tenant.
// Only those methods are served: the embedded XKMSServicer is nil.
type localAppraisalServicer struct {
	sdkembedded.XKMSServicer
	appraiser *xkmssdk.AttestationAppraiser
}

// PutAttestationEndorsement stores a trust anchor.
func (s *localAppraisalServicer) PutAttestationEndorsement(ctx context.Context, req *transport.PutAttestationEndorsementRequest) (*transport.AttestationEndorsement, error) {
	return s.appraiser.PutEndorsement(ctx, localAppraisalTenant, req)
}

// ListAttestationEndorsements lists the trust anchors, optionally by kind.
func (s *localAppraisalServicer) ListAttestationEndorsements(ctx context.Context, req *transport.ListAttestationEndorsementsRequest) (*transport.ListAttestationEndorsementsResponse, error) {
	return s.appraiser.ListEndorsements(ctx, localAppraisalTenant, req)
}

// DeleteAttestationEndorsement removes a trust anchor.
func (s *localAppraisalServicer) DeleteAttestationEndorsement(ctx context.Context, req *transport.DeleteAttestationEndorsementRequest) error {
	return s.appraiser.DeleteEndorsement(ctx, localAppraisalTenant, req)
}

// PutAttestationReferenceValues verifies a signed CoRIM and stores its
// reference values.
func (s *localAppraisalServicer) PutAttestationReferenceValues(ctx context.Context, req *transport.PutAttestationReferenceValuesRequest) (*transport.AttestationReferenceValues, error) {
	return s.appraiser.PutReferenceValues(ctx, localAppraisalTenant, req)
}

// GetAttestationReferenceValues returns stored reference values.
func (s *localAppraisalServicer) GetAttestationReferenceValues(ctx context.Context, req *transport.GetAttestationReferenceValuesRequest) (*transport.AttestationReferenceValues, error) {
	return s.appraiser.GetReferenceValues(ctx, localAppraisalTenant, req)
}

// ListAttestationReferenceValues lists the stored reference values.
func (s *localAppraisalServicer) ListAttestationReferenceValues(ctx context.Context) (*transport.ListAttestationReferenceValuesResponse, error) {
	return s.appraiser.ListReferenceValues(ctx, localAppraisalTenant)
}

// DeleteAttestationReferenceValues removes stored reference values.
func (s *localAppraisalServicer) DeleteAttestationReferenceValues(ctx context.Context, req *transport.DeleteAttestationReferenceValuesRequest) error {
	return s.appraiser.DeleteReferenceValues(ctx, localAppraisalTenant, req)
}

// AppraiseAttestationQuote appraises a TPM quote.
func (s *localAppraisalServicer) AppraiseAttestationQuote(ctx context.Context, req *transport.AppraiseAttestationQuoteRequest) (*transport.AttestationResult, error) {
	return s.appraiser.AppraiseQuote(ctx, localAppraisalTenant, req)
}

var attestationCmd = &cobra.Command{
	Use:   "attestation",
	Short: "Manage and appraise with the attestation Verifier",
	Long: `Manage the go-xkms attestation Verifier's endorsements and reference values
and appraise attestation evidence against them, through the sdk/go client:
the xkmsd server's Verifier when an xkmsd endpoint is configured, else the
local appraisal store through the embedded transport.`,
}

var attestationAppraiseCmd = &cobra.Command{
	Use:   "appraise",
	Short: "Appraise a TPM quote against stored reference values",
	Long: `Appraise TPM quote evidence against stored, signed reference values and
print the attestation result. The command exits 0 only when the result is
verified; otherwise it prints the result and exits non-zero.

--pcr is <index>=<hex>, index 0-23, each index once; repeat the flag or give
a comma-separated list.

Example:
  xkey attestation appraise --reference-values fw-2026 \
    --ak-cert ak.pem --quote quote.bin --signature quote.sig \
    --nonce 0a0b0c0d --pcr 0=<hex> --pcr 7=<hex> --event-log eventlog.bin`,
	Args: cobra.NoArgs,
	RunE: runAttestationAppraise,
}

// runAttestationAppraise builds the request from the flags, appraises it
// through the Verifier openAttestationAppraisal returns and prints the
// result.
func runAttestationAppraise(cmd *cobra.Command, _ []string) (err error) {
	req, err := attestationAppraiseRequest(cmd)
	if err != nil {
		return err
	}
	client, err := openAttestationAppraisal(cmd)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrAppraiseFailed, Cause: err}
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	result, err := client.AppraiseAttestationQuote(commandContext(cmd), req)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrAppraiseFailed, Cause: err}
	}
	if err := printAttestationAppraisal(cmd, result); err != nil {
		return err
	}
	if result.CryptographicFailure {
		return fmt.Errorf("%w: cryptographic failure: evidence present and wrong", ErrAppraiseNotVerified)
	}
	if !result.Verified {
		return ErrAppraiseNotVerified
	}
	return nil
}

// attestationAppraiseRequest checks every input and builds the request;
// nothing is sent until it succeeds.
func attestationAppraiseRequest(cmd *cobra.Command) (*transport.AppraiseAttestationQuoteRequest, error) {
	req := &transport.AppraiseAttestationQuoteRequest{ReferenceValues: commandFlagString(cmd, "reference-values")}
	if req.ReferenceValues == "" {
		return nil, fmt.Errorf("%w: --reference-values is required", ErrAppraiseFlagsInvalid)
	}
	var err error
	if req.AKCertificatePEM, err = readAppraiseEvidence(cmd, "ak-cert", true); err != nil {
		return nil, err
	}
	if req.Quote, err = readAppraiseEvidence(cmd, "quote", true); err != nil {
		return nil, err
	}
	if req.Signature, err = readAppraiseEvidence(cmd, "signature", true); err != nil {
		return nil, err
	}
	if req.EventLog, err = readAppraiseEvidence(cmd, "event-log", false); err != nil {
		return nil, err
	}
	nonce := commandFlagString(cmd, "nonce")
	if nonce == "" {
		return nil, fmt.Errorf("%w: --nonce is required", ErrAppraiseFlagsInvalid)
	}
	if req.Nonce, err = hex.DecodeString(nonce); err != nil {
		return nil, fmt.Errorf("%w: --nonce is not hex: %w", ErrAppraiseFlagsInvalid, err)
	}
	entries, err := cmd.Flags().GetStringSlice("pcr")
	if err != nil {
		return nil, fmt.Errorf("%w: --pcr: %w", ErrAppraiseFlagsInvalid, err)
	}
	if req.PCRs, err = parseAppraisePCRs(entries); err != nil {
		return nil, err
	}
	return req, nil
}

// readAppraiseEvidence reads the non-empty evidence file a flag names. An
// optional flag left unset reads nothing.
func readAppraiseEvidence(cmd *cobra.Command, flag string, required bool) ([]byte, error) {
	path := commandFlagString(cmd, flag)
	if path == "" {
		if required {
			return nil, fmt.Errorf("%w: --%s is required", ErrAppraiseFlagsInvalid, flag)
		}
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("%w: --%s: %w", ErrAppraiseFlagsInvalid, flag, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: --%s file %q is empty", ErrAppraiseFlagsInvalid, flag, path)
	}
	return data, nil
}

// parseAppraisePCRs parses <index>=<hex> entries, index 0-23, each once.
func parseAppraisePCRs(entries []string) (map[uint32][]byte, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: at least one --pcr is required", ErrAppraiseFlagsInvalid)
	}
	pcrs := make(map[uint32][]byte, len(entries))
	for _, entry := range entries {
		idxText, valueText, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, fmt.Errorf("%w: --pcr %q is not <index>=<hex>", ErrAppraiseFlagsInvalid, entry)
		}
		idx, err := strconv.ParseUint(idxText, 10, 32)
		if err != nil || idx > appraiseMaxPCRIndex {
			return nil, fmt.Errorf("%w: --pcr %q: index must be 0-%d", ErrAppraiseFlagsInvalid, entry, appraiseMaxPCRIndex)
		}
		value, err := hex.DecodeString(valueText)
		if err != nil || len(value) == 0 {
			return nil, fmt.Errorf("%w: --pcr %q: value must be non-empty hex", ErrAppraiseFlagsInvalid, entry)
		}
		if _, dup := pcrs[uint32(idx)]; dup {
			return nil, fmt.Errorf("%w: --pcr index %d given twice", ErrAppraiseFlagsInvalid, idx)
		}
		pcrs[uint32(idx)] = value
	}
	return pcrs, nil
}

// printAttestationAppraisal prints the result as text, or as JSON with
// --json.
func printAttestationAppraisal(cmd *cobra.Command, res *transport.AttestationResult) error {
	asJSON, err := commandFlagBool(cmd, "json")
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), res)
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
			line += ": " + check.Reason
		}
		lines = append(lines, line)
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), strings.Join(lines, "\n")); err != nil {
		return &SentinelCauseError{Sentinel: ErrAppraiseOutputFailed, Cause: err}
	}
	return nil
}

// addAttestationAppraiseFlags registers the appraise verb's flags on cmd.
func addAttestationAppraiseFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.String("reference-values", "", "Name of the stored reference values to appraise against (required)")
	flags.String("ak-cert", "", "Attestation-key certificate PEM file, leaf first (required)")
	flags.String("quote", "", "Marshaled TPMS_ATTEST file (required)")
	flags.String("signature", "", "Quote signature file (required)")
	flags.String("nonce", "", "Qualifying data the quote carries, hex (required)")
	flags.StringSlice("pcr", nil, "PCR value <index>=<hex>, index 0-23; repeatable (at least one required)")
	flags.String("event-log", "", "TCG event log file (optional)")
	flags.Bool("json", false, "output the result as JSON")
}

func init() {
	addAttestationAppraiseFlags(attestationAppraiseCmd)
	attestationCmd.AddCommand(attestationAppraiseCmd)
	RootCmd.AddCommand(attestationCmd)
}
