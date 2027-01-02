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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

// The crypto policy scopes --scope accepts.
const (
	cryptoPolicyScopeOperator = "operator"
	cryptoPolicyScopeTenant   = "tenant"
)

// cryptoPolicyCmd groups the crypto policy verbs.
var cryptoPolicyCmd = &cobra.Command{
	Use:   "crypto-policy",
	Short: "Manage the crypto policy",
	Long: `Read and replace a crypto policy: the default class (classical, post-quantum
or hybrid) and, per use, the algorithms allowed, the minimum strength, the
required class, the class and default set apart for that use, and the retired
names. The operator policy (--scope operator) bounds every tenant; a tenant policy (--scope tenant,
the default) can only narrow it.`,
}

var cryptoPolicyGetCmd = &cobra.Command{
	Use:   "get",
	Short: "Show a crypto policy and its revision",
	Long: `Show the operator policy or a tenant's policy and its revision. Revision 0
means no policy is stored and the scope limits nothing.

Example:
  xkmsctl crypto-policy get --scope operator`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, _ []string) {
		fr := newFlagReader(cmd)
		scope := fr.String("scope")
		tenant := fr.String("tenant")
		if err := fr.Err(); err != nil {
			handleError(err)
			return
		}
		if err := checkCryptoPolicyScope(scope); err != nil {
			handleError(err)
			return
		}
		req := &client.CryptoPolicyRequest{Scope: scope, Tenant: tenant}
		runClientCall(getConfig(), "Getting the "+scope+" crypto policy", ErrGetCryptoPolicyFailed,
			func(ctx context.Context, cl client.Client) (any, error) {
				return cl.CryptoPolicyGet(ctx, req)
			}, printCryptoPolicy)
	},
}

var cryptoPolicySetCmd = &cobra.Command{
	Use:   "set",
	Short: "Replace a crypto policy",
	Long: `Replace the operator policy or a tenant's policy with the JSON policy
document in --file. --revision is the revision the write replaces (0 when none
is stored); a stale revision is refused, and so is a tenant policy wider than
the operator's or naming a class against one the operator requires. A file with
an unknown field is refused and nothing is sent; {} is a policy with no limits.

Example:
  xkmsctl crypto-policy set --scope tenant --revision 2 --file policy.json`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, _ []string) {
		fr := newFlagReader(cmd)
		scope := fr.String("scope")
		tenant := fr.String("tenant")
		path := fr.String("file")
		if err := fr.Err(); err != nil {
			handleError(err)
			return
		}
		revision, err := cmd.Flags().GetUint64("revision")
		if err != nil {
			handleError(&FlagReadError{Command: cmd.CommandPath(), Flag: "revision", Kind: "uint64", Cause: err})
			return
		}
		req, err := cryptoPolicySetRequest(scope, tenant, path, revision)
		if err != nil {
			handleError(err)
			return
		}
		runClientCall(getConfig(), "Setting the "+scope+" crypto policy", ErrSetCryptoPolicyFailed,
			func(ctx context.Context, cl client.Client) (any, error) {
				return cl.CryptoPolicySet(ctx, req)
			}, printCryptoPolicy)
	},
}

// checkCryptoPolicyScope refuses a scope other than operator or tenant.
func checkCryptoPolicyScope(scope string) error {
	switch scope {
	case cryptoPolicyScopeOperator, cryptoPolicyScopeTenant:
		return nil
	}
	return fmt.Errorf("%w: --scope %q is not %s or %s", ErrInvalidCryptoPolicyFlags, scope,
		cryptoPolicyScopeOperator, cryptoPolicyScopeTenant)
}

// cryptoPolicySetRequest checks the set flags and reads the policy document
// --file names. It returns an error before any call is made.
func cryptoPolicySetRequest(scope, tenant, path string, revision uint64) (*client.CryptoPolicySetRequest, error) {
	if err := checkCryptoPolicyScope(scope); err != nil {
		return nil, err
	}
	if path == "" {
		return nil, fmt.Errorf("%w: --file is required", ErrInvalidCryptoPolicyFlags)
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, &WrappedError{Sentinel: ErrReadDataFileFailed, Err: err}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	// A JSON null decodes into a nil pointer, never into an empty document
	// that would clear every limit; input after the document is refused.
	var doc *client.CryptoPolicyDocument
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: --file %s is not a JSON policy document: %w", ErrInvalidCryptoPolicyFlags, path, err)
	}
	if doc == nil {
		return nil, fmt.Errorf("%w: --file %s holds no policy document", ErrInvalidCryptoPolicyFlags, path)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: --file %s has input after the policy document", ErrInvalidCryptoPolicyFlags, path)
	}
	return &client.CryptoPolicySetRequest{Scope: scope, Tenant: tenant, Revision: revision, Policy: doc}, nil
}

func printCryptoPolicy(p *Printer, result any) {
	resp, ok := result.(*client.CryptoPolicy)
	if !ok || printJSONResult(p, result) {
		return
	}
	header := escapeControl(resp.Scope) + " crypto policy"
	if resp.Tenant != "" {
		header += " of tenant " + escapeControl(resp.Tenant)
	}
	lines := []string{fmt.Sprintf("%s, revision %d", header, resp.Revision)}
	if resp.Policy != nil && resp.Policy.DefaultClass != "" {
		lines = append(lines, "  default class "+escapeControl(resp.Policy.DefaultClass))
	}
	if resp.Policy == nil || len(resp.Policy.Uses) == 0 {
		lines = append(lines, "  no limits")
	} else {
		for _, u := range resp.Policy.Uses {
			lines = append(lines, cryptoPolicyUseLine(u))
		}
	}
	for _, line := range lines {
		if err := p.PrintMessage(line); err != nil {
			handleError(err)
			return
		}
	}
}

// cryptoPolicyUseLine renders the limits of one use on one line.
func cryptoPolicyUseLine(u client.CryptoPolicyUse) string {
	parts := []string{"  " + escapeControl(u.Use) + ":"}
	if len(u.Allowed) > 0 {
		parts = append(parts, "allowed "+escapeControl(strings.Join(u.Allowed, ", ")))
	}
	if u.MinStrength > 0 {
		parts = append(parts, fmt.Sprintf("min strength %d", u.MinStrength))
	}
	if u.RequiredClass != "" {
		parts = append(parts, "required class "+escapeControl(u.RequiredClass))
	}
	if u.Class != "" {
		parts = append(parts, "class "+escapeControl(u.Class))
	}
	if u.Default != "" {
		parts = append(parts, "default "+escapeControl(u.Default))
	}
	for _, r := range u.Retired {
		retired := "retired " + escapeControl(r.Name)
		if !r.VerifyUntil.IsZero() {
			retired += " (verify until " + r.VerifyUntil.UTC().Format("2006-01-02T15:04:05Z") + ")"
		}
		parts = append(parts, retired)
	}
	return strings.Join(parts, " ")
}

func init() {
	rootCmd.AddCommand(cryptoPolicyCmd)
	cryptoPolicyCmd.AddCommand(cryptoPolicyGetCmd, cryptoPolicySetCmd)

	for _, c := range []*cobra.Command{cryptoPolicyGetCmd, cryptoPolicySetCmd} {
		c.Flags().String("scope", cryptoPolicyScopeTenant, "Policy scope: operator or tenant")
		c.Flags().String("tenant", "", "Tenant of a tenant policy (default: the caller's own)")
	}
	cryptoPolicySetCmd.Flags().String("file", "", "JSON policy document file (required)")
	cryptoPolicySetCmd.Flags().Uint64("revision", 0, "Revision the write replaces, 0 when none is stored")
}
