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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/spf13/cobra"
)

// Attestation store command errors.
var (
	// ErrAttestationStoreFlagsInvalid indicates a missing or malformed
	// endorsement or reference-values flag.
	ErrAttestationStoreFlagsInvalid = errors.New("attestation: invalid flags")

	// ErrAttestationStoreFailed indicates the Verifier could not be reached
	// or refused an endorsement or reference-values call.
	ErrAttestationStoreFailed = errors.New("attestation: Verifier store call failed")
)

var attestationEndorsementCmd = &cobra.Command{
	Use:   "endorsement",
	Short: "Manage the Verifier's endorsements",
	Long: `Manage the Verifier's endorsements: the AK roots that anchor attestation-key
certificates (kind ak-root), the keys that sign CoRIM reference values
(kind reference-signer), the roots of Android key attestation chains
(kind android-root) and the roots of TPM endorsement-key certificates
(kind ek-root). They are kept in the local appraisal store, or on xkmsd
when an xkmsd endpoint is configured.`,
}

var attestationEndorsementPutCmd = &cobra.Command{
	Use:   "put <name>",
	Short: "Create or replace an endorsement",
	Long: `Create or replace an endorsement from a PEM file: a certificate (--cert) or a
public key (--public-key), exactly one. The Verifier validates the PEM.

Example:
  xkey attestation endorsement put ak1 --kind ak-root --cert ak-root.pem`,
	Args: cobra.ExactArgs(1),
	RunE: runEndorsementPut,
}

var attestationEndorsementListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the endorsements",
	Long: `List the endorsements, optionally of one kind.

Example:
  xkey attestation endorsement list --kind reference-signer`,
	Args: cobra.NoArgs,
	RunE: runEndorsementList,
}

var attestationEndorsementDeleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Delete an endorsement",
	Args:  cobra.ExactArgs(1),
	RunE:  runEndorsementDelete,
}

var attestationReferenceValuesCmd = &cobra.Command{
	Use:   "reference-values",
	Short: "Manage the Verifier's reference values",
	Long: `Manage the Verifier's reference values: signed CoRIM manifests that name the
measurements it appraises evidence against. The Verifier checks each CoRIM's
COSE_Sign1 signature against a reference-signer endorsement.`,
}

var attestationReferenceValuesPutCmd = &cobra.Command{
	Use:   "put <name>",
	Short: "Create or replace reference values",
	Long: `Create or replace reference values from a COSE_Sign1 signed CoRIM file
(--corim). The command does not parse the CoRIM; the Verifier verifies it.

Example:
  xkey attestation reference-values put fw-2026 --corim fw.corim`,
	Args: cobra.ExactArgs(1),
	RunE: runReferenceValuesPut,
}

var attestationReferenceValuesGetCmd = &cobra.Command{
	Use:   "get <name>",
	Short: "Show reference values",
	Args:  cobra.ExactArgs(1),
	RunE:  runReferenceValuesGet,
}

var attestationReferenceValuesListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the reference values",
	Args:  cobra.NoArgs,
	RunE:  runReferenceValuesList,
}

var attestationReferenceValuesDeleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Delete reference values",
	Args:  cobra.ExactArgs(1),
	RunE:  runReferenceValuesDelete,
}

// withAttestationVerifier runs call against the Verifier
// openAttestationAppraisal returns and closes it.
func withAttestationVerifier(cmd *cobra.Command, call func(context.Context, attestationAppraisalClient) error) (err error) {
	client, err := openAttestationAppraisal(cmd)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrAttestationStoreFailed, Cause: err}
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if err := call(commandContext(cmd), client); err != nil {
		return &SentinelCauseError{Sentinel: ErrAttestationStoreFailed, Cause: err}
	}
	return nil
}

func runEndorsementPut(cmd *cobra.Command, args []string) error {
	req, err := endorsementPutRequest(args[0], commandFlagString(cmd, "kind"),
		commandFlagString(cmd, "cert"), commandFlagString(cmd, "public-key"))
	if err != nil {
		return err
	}
	var put *transport.AttestationEndorsement
	if err := withAttestationVerifier(cmd, func(ctx context.Context, c attestationAppraisalClient) error {
		put, err = c.PutAttestationEndorsement(ctx, req)
		return err
	}); err != nil {
		return err
	}
	return printAttestationStore(cmd, put, fmt.Sprintf("Put endorsement %s (%s)", escapeControl(put.Name), put.Kind))
}

func runEndorsementList(cmd *cobra.Command, _ []string) error {
	kind := commandFlagString(cmd, "kind")
	if kind != "" {
		if err := checkEndorsementKind(kind); err != nil {
			return err
		}
	}
	var resp *transport.ListAttestationEndorsementsResponse
	if err := withAttestationVerifier(cmd, func(ctx context.Context, c attestationAppraisalClient) (err error) {
		resp, err = c.ListAttestationEndorsements(ctx, &transport.ListAttestationEndorsementsRequest{Kind: xkmssdk.AttestationEndorsementKind(kind)})
		return err
	}); err != nil {
		return err
	}
	lines := make([]string, 0, len(resp.Endorsements))
	for _, e := range resp.Endorsements {
		lines = append(lines, fmt.Sprintf("%s\t%s", escapeControl(e.Name), e.Kind))
	}
	if len(lines) == 0 {
		lines = append(lines, "No endorsements")
	}
	return printAttestationStore(cmd, resp, strings.Join(lines, "\n"))
}

func runEndorsementDelete(cmd *cobra.Command, args []string) error {
	name := args[0]
	if err := withAttestationVerifier(cmd, func(ctx context.Context, c attestationAppraisalClient) error {
		return c.DeleteAttestationEndorsement(ctx, &transport.DeleteAttestationEndorsementRequest{Name: name})
	}); err != nil {
		return err
	}
	return printAttestationStore(cmd, map[string]string{"deleted": name}, "Deleted endorsement "+escapeControl(name))
}

func runReferenceValuesPut(cmd *cobra.Command, args []string) error {
	req, err := referenceValuesPutRequest(args[0], commandFlagString(cmd, "corim"), commandFlagString(cmd, "repository"))
	if err != nil {
		return err
	}
	var put *transport.AttestationReferenceValues
	if err := withAttestationVerifier(cmd, func(ctx context.Context, c attestationAppraisalClient) error {
		put, err = c.PutAttestationReferenceValues(ctx, req)
		return err
	}); err != nil {
		return err
	}
	return printAttestationStore(cmd, put, fmt.Sprintf("Put reference values %s (manifest %s)", escapeControl(put.Name), escapeControl(put.ManifestID)))
}

func runReferenceValuesGet(cmd *cobra.Command, args []string) error {
	var rv *transport.AttestationReferenceValues
	if err := withAttestationVerifier(cmd, func(ctx context.Context, c attestationAppraisalClient) (err error) {
		rv, err = c.GetAttestationReferenceValues(ctx, &transport.GetAttestationReferenceValuesRequest{Name: args[0]})
		return err
	}); err != nil {
		return err
	}
	return printAttestationStore(cmd, rv, referenceValuesLine(rv))
}

func runReferenceValuesList(cmd *cobra.Command, _ []string) error {
	var resp *transport.ListAttestationReferenceValuesResponse
	if err := withAttestationVerifier(cmd, func(ctx context.Context, c attestationAppraisalClient) (err error) {
		resp, err = c.ListAttestationReferenceValues(ctx)
		return err
	}); err != nil {
		return err
	}
	lines := make([]string, 0, len(resp.ReferenceValues))
	for _, rv := range resp.ReferenceValues {
		lines = append(lines, referenceValuesLine(rv))
	}
	if len(lines) == 0 {
		lines = append(lines, "No reference values")
	}
	return printAttestationStore(cmd, resp, strings.Join(lines, "\n"))
}

func runReferenceValuesDelete(cmd *cobra.Command, args []string) error {
	name := args[0]
	if err := withAttestationVerifier(cmd, func(ctx context.Context, c attestationAppraisalClient) error {
		return c.DeleteAttestationReferenceValues(ctx, &transport.DeleteAttestationReferenceValuesRequest{Name: name})
	}); err != nil {
		return err
	}
	return printAttestationStore(cmd, map[string]string{"deleted": name}, "Deleted reference values "+escapeControl(name))
}

// checkEndorsementKind refuses a kind other than ak-root, reference-signer,
// android-root or ek-root.
func checkEndorsementKind(kind string) error {
	switch xkmssdk.AttestationEndorsementKind(kind) {
	case xkmssdk.AttestationEndorsementAKRoot, xkmssdk.AttestationEndorsementReferenceSigner,
		xkmssdk.AttestationEndorsementAndroidRoot, xkmssdk.AttestationEndorsementEKRoot:
		return nil
	}
	return fmt.Errorf("%w: --kind %q is not %s, %s, %s or %s", ErrAttestationStoreFlagsInvalid, kind,
		xkmssdk.AttestationEndorsementAKRoot, xkmssdk.AttestationEndorsementReferenceSigner,
		xkmssdk.AttestationEndorsementAndroidRoot, xkmssdk.AttestationEndorsementEKRoot)
}

// endorsementPutRequest checks the put flags and reads the one PEM file they
// name; nothing is sent until it succeeds.
func endorsementPutRequest(name, kind, certPath, keyPath string) (*transport.PutAttestationEndorsementRequest, error) {
	if err := checkEndorsementKind(kind); err != nil {
		return nil, err
	}
	if (certPath == "") == (keyPath == "") {
		return nil, fmt.Errorf("%w: give exactly one of --cert and --public-key", ErrAttestationStoreFlagsInvalid)
	}
	path := certPath
	if path == "" {
		path = keyPath
	}
	data, err := readAttestationStoreFile(path)
	if err != nil {
		return nil, err
	}
	req := &transport.PutAttestationEndorsementRequest{Name: name, Kind: xkmssdk.AttestationEndorsementKind(kind)}
	if certPath != "" {
		req.CertificatePEM = data
	} else {
		req.PublicKeyPEM = data
	}
	return req, nil
}

// referenceValuesPutRequest reads the signed CoRIM file; nothing is sent
// until it succeeds.
func referenceValuesPutRequest(name, corimPath, repository string) (*transport.PutAttestationReferenceValuesRequest, error) {
	if corimPath == "" {
		return nil, fmt.Errorf("%w: --corim is required", ErrAttestationStoreFlagsInvalid)
	}
	data, err := readAttestationStoreFile(corimPath)
	if err != nil {
		return nil, err
	}
	return &transport.PutAttestationReferenceValuesRequest{Name: name, SignedCoRIM: data, Repository: repository}, nil
}

// readAttestationStoreFile reads a non-empty input file.
func readAttestationStoreFile(path string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAttestationStoreFlagsInvalid, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: file %q is empty", ErrAttestationStoreFlagsInvalid, path)
	}
	return data, nil
}

// referenceValuesLine is the one-line text form of a record; it leaves out
// the CoRIM bytes.
func referenceValuesLine(rv *transport.AttestationReferenceValues) string {
	pcrs := make([]string, 0, len(rv.PCRIndices))
	for _, i := range rv.PCRIndices {
		pcrs = append(pcrs, strconv.FormatUint(uint64(i), 10))
	}
	notAfter := "-"
	if !rv.NotAfter.IsZero() {
		notAfter = rv.NotAfter.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("%s\tmanifest=%s\tprofile=%s\tpcrs=%s\tnot-after=%s",
		escapeControl(rv.Name), escapeControl(rv.ManifestID), escapeControl(rv.Profile), strings.Join(pcrs, ","), notAfter)
}

// escapeControl returns s quoted Go-style when it holds a control character,
// so a stored name cannot drive the terminal, and s unchanged otherwise.
func escapeControl(s string) string {
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return strconv.Quote(s)
	}
	return s
}

// printAttestationStore prints v as JSON with --json, else text.
func printAttestationStore(cmd *cobra.Command, v any, text string) error {
	asJSON, err := commandFlagBool(cmd, "json")
	if err != nil {
		return err
	}
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), v)
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), text); err != nil {
		return &SentinelCauseError{Sentinel: ErrAppraiseOutputFailed, Cause: err}
	}
	return nil
}

// addAttestationStoreFlags registers the endorsement and reference-values
// verbs' flags on the given commands.
func addAttestationStoreFlags(endorsementPut, endorsementList, referenceValuesPut *cobra.Command, all ...*cobra.Command) {
	endorsementPut.Flags().String("kind", "", "Endorsement kind: ak-root, reference-signer, android-root or ek-root (required)")
	endorsementPut.Flags().String("cert", "", "PEM certificate file")
	endorsementPut.Flags().String("public-key", "", "PEM public key file")
	endorsementList.Flags().String("kind", "", "List only this kind: ak-root, reference-signer, android-root or ek-root")
	referenceValuesPut.Flags().String("corim", "", "COSE_Sign1 signed CoRIM file (required)")
	referenceValuesPut.Flags().String("repository", "", "Repository the reference values came from")
	for _, c := range all {
		c.Flags().Bool("json", false, "output as JSON")
	}
}

func init() {
	addAttestationStoreFlags(attestationEndorsementPutCmd, attestationEndorsementListCmd, attestationReferenceValuesPutCmd,
		attestationEndorsementPutCmd, attestationEndorsementListCmd, attestationEndorsementDeleteCmd,
		attestationReferenceValuesPutCmd, attestationReferenceValuesGetCmd, attestationReferenceValuesListCmd,
		attestationReferenceValuesDeleteCmd)
	attestationEndorsementCmd.AddCommand(attestationEndorsementPutCmd, attestationEndorsementListCmd, attestationEndorsementDeleteCmd)
	attestationReferenceValuesCmd.AddCommand(attestationReferenceValuesPutCmd, attestationReferenceValuesGetCmd,
		attestationReferenceValuesListCmd, attestationReferenceValuesDeleteCmd)
	attestationCmd.AddCommand(attestationEndorsementCmd, attestationReferenceValuesCmd)
}
