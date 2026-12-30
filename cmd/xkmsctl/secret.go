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

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
	"github.com/spf13/cobra"
)

// openSecretsFn connects to the secrets service. Tests replace it.
var openSecretsFn = client.OpenSecrets

// secretCmd is the top-level command for the secrets service.
var secretCmd = &cobra.Command{
	Use:   "secret",
	Short: "Manage your tenant's secrets",
	Long: `Store, read and manage the secrets of your tenant.

The server keeps each secret under its barrier, with versions. The tenant is
the one of your client certificate or token; no flag names it.

The service is served over unix, rest, grpc and mcp.`,
}

var secretPutCmd = &cobra.Command{
	Use:   "put <name>",
	Short: "Store a secret",
	Long: `Store a secret.

The value comes from --file, from a prompt without echo on a terminal, or
from all of stdin otherwise. Trailing newlines from stdin are dropped; --file
keeps every byte. No flag takes the value itself, because it would show in
the shell history and in the process list.

Examples:
  xkmsctl secret put db/password
  xkmsctl secret put tls-key --file ./key.pem
  printf '%s' "$TOKEN" | xkmsctl secret put api-token`,
	Args: cobra.ExactArgs(1),
	Run:  runSecret(secretPut),
}

var secretGetCmd = &cobra.Command{
	Use:   "get <name>",
	Short: "Read a secret",
	Long: `Read a secret, or one of its versions.

The raw bytes go to stdout, or to --output-file with mode 0600. With
--output json the value is base64.

Examples:
  xkmsctl secret get db/password
  xkmsctl secret get db/password --version 3
  xkmsctl secret get tls-key --output-file ./key.pem`,
	Args: cobra.ExactArgs(1),
	Run:  runSecret(secretGet),
}

var secretListCmd = &cobra.Command{
	Use:   "list",
	Short: "List secret names",
	Args:  cobra.NoArgs,
	Run:   runSecret(secretList),
}

var secretVersionsCmd = &cobra.Command{
	Use:   "versions <name>",
	Short: "List a secret's readable versions",
	Args:  cobra.ExactArgs(1),
	Run:   runSecret(secretVersions),
}

var secretDescribeCmd = &cobra.Command{
	Use:   "describe <name>",
	Short: "Show a secret's state and metadata, without its value",
	Args:  cobra.ExactArgs(1),
	Run:   runSecret(secretDescribe),
}

var secretMetadataCmd = &cobra.Command{
	Use:   "metadata <name>",
	Short: "Replace a secret's metadata",
	Long: `Replace a secret's metadata. Pairs that are not named are removed.

Metadata is not secret: "secret describe" prints it.

Examples:
  xkmsctl secret metadata db/password --set owner=billing --set env=prod
  xkmsctl secret metadata db/password --clear`,
	Args: cobra.ExactArgs(1),
	Run:  runSecret(secretMetadata),
}

var secretDeleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Delete a secret and keep its versions",
	Long: `Delete a secret and keep its versions. Reads are refused until
"secret undelete" or a new "secret put". To remove the data, use
"secret destroy" or "secret purge".`,
	Args: cobra.ExactArgs(1),
	Run:  runSecret(secretDelete),
}

var secretUndeleteCmd = &cobra.Command{
	Use:   "undelete <name>",
	Short: "Bring a deleted secret back",
	Args:  cobra.ExactArgs(1),
	Run:   runSecret(secretUndelete),
}

var secretDestroyCmd = &cobra.Command{
	Use:   "destroy <name>",
	Short: "Wipe the data of versions, for good",
	Long: `Wipe the data of the named versions, or of every version with --all.
Their numbers stay in "secret describe". This cannot be undone.

Asks first; --yes skips the question.

Examples:
  xkmsctl secret destroy db/password --version 1 --version 2
  xkmsctl secret destroy db/password --all --yes`,
	Args: cobra.ExactArgs(1),
	Run:  runSecret(secretDestroy),
}

var secretPurgeCmd = &cobra.Command{
	Use:   "purge <name>",
	Short: "Remove a secret and all its versions, for good",
	Long: `Remove a secret, all its versions and its metadata. This cannot be
undone.

Asks first; --yes skips the question.`,
	Args: cobra.ExactArgs(1),
	Run:  runSecret(secretPurge),
}

var secretRotateCmd = &cobra.Command{
	Use:   "rotate <name>",
	Short: "Replace a secret's value",
	Long: `Replace a secret's value. With --grace-period the version before stays
readable for that long; without it, it is wiped at once.

The value is read as "secret put" reads it.

Examples:
  xkmsctl secret rotate db/password --grace-period 24h
  xkmsctl secret rotate tls-key --file ./new-key.pem`,
	Args: cobra.ExactArgs(1),
	Run:  runSecret(secretRotate),
}

var secretRotationPolicyCmd = &cobra.Command{
	Use:   "rotation-policy",
	Short: "Show or set a secret's rotation schedule",
}

var secretRotationPolicyGetCmd = &cobra.Command{
	Use:   "get <name>",
	Short: "Show a secret's rotation schedule",
	Args:  cobra.ExactArgs(1),
	Run:   runSecret(secretRotationPolicyGet),
}

var secretRotationPolicySetCmd = &cobra.Command{
	Use:   "set <name>",
	Short: "Set a secret's rotation schedule",
	Long: `Set a secret's rotation schedule, or stop it with --disable.

Examples:
  xkmsctl secret rotation-policy set db/password --interval 720h --retain 2
  xkmsctl secret rotation-policy set db/password --disable`,
	Args: cobra.ExactArgs(1),
	Run:  runSecret(secretRotationPolicySet),
}

// secretRun is one secret command in progress.
type secretRun struct {
	cfg     *Config
	printer *Printer
	flags   *flagReader
	name    string
}

// runSecret adapts a secret verb to cobra. The verb returns its error, so its
// deferred wipes run before handleError ends the process.
func runSecret(verb func(ctx context.Context, r *secretRun) error) func(*cobra.Command, []string) {
	return func(cmd *cobra.Command, args []string) {
		cfg := getConfig()
		r := &secretRun{cfg: cfg, printer: NewPrinter(cfg.OutputFormat, os.Stdout), flags: newFlagReader(cmd)}
		if len(args) > 0 {
			r.name = args[0]
		}
		if err := verb(context.Background(), r); err != nil {
			handleError(err)
		}
	}
}

// call connects, runs fn and closes the connection. A failure of the
// connection or of fn is wrapped in failure.
func (r *secretRun) call(ctx context.Context, failure error, fn func(conn client.SecretsConn) error) (err error) {
	cfg, err := r.cfg.secretsConfig()
	if err != nil {
		return err
	}
	conn, err := openSecretsFn(ctx, cfg)
	if err != nil {
		return &WrappedError{Sentinel: failure, Err: err}
	}
	err = fn(conn)
	if closeErr := conn.Close(); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	if err != nil {
		return &WrappedError{Sentinel: failure, Err: err}
	}
	return nil
}

// secretsConfig returns the connection of the secrets service. A scheme in
// --server chooses the transport, as it does for every other command. A
// scheme without TLS stays in the address, so OpenSecrets refuses it.
func (c *Config) secretsConfig() (*client.BackendConfig, error) {
	cfg, err := c.backendConfig()
	if err != nil {
		return nil, err
	}
	cfg.Protocol, cfg.Address = client.Protocol(c.Protocol), c.Server
	scheme, rest, ok := strings.Cut(c.Server, "://")
	if !ok {
		return cfg, nil
	}
	switch scheme {
	case "unix":
		cfg.Protocol = client.ProtocolUnix
	case "http", "https":
		cfg.Protocol = client.ProtocolREST
	case "grpc", "grpcs":
		cfg.Protocol = client.ProtocolGRPC
	case "mcp", "mcps":
		cfg.Protocol = client.ProtocolMCP
	default:
		cfg.Protocol = client.Protocol(scheme)
	}
	if scheme == "grpcs" || scheme == "mcps" {
		cfg.Address = rest
	}
	return cfg, nil
}

// show prints v as JSON, or runs text for the other formats.
func (r *secretRun) show(v any, text func()) error {
	switch r.printer.format {
	case OutputFormatJSON:
		return r.printer.PrintJSON(v)
	case OutputFormatTable, OutputFormatText:
		text()
		return r.printer.Err()
	default:
		return &WrappedDetailError{Sentinel: ErrUnknownOutputFormat, Detail: string(r.printer.format)}
	}
}

// readSecretValue reads a secret's value from file, or from the terminal
// without echo, or from all of stdin. The caller wipes what it returns.
func readSecretValue(file string) ([]byte, error) {
	var value []byte
	var err error
	fd := secretStdinFd()
	switch {
	case file != "":
		if value, err = os.ReadFile(filepath.Clean(file)); err != nil {
			return nil, &WrappedError{Sentinel: ErrReadSecretFileFailed, Err: err}
		}
	case isTerminalFn(fd):
		if _, err = fmt.Fprint(os.Stderr, "Secret: "); err != nil {
			return nil, &WrappedError{Sentinel: ErrReadSecretFailed, Err: err}
		}
		value, err = readPasswordFn(fd)
		if _, printErr := fmt.Fprintln(os.Stderr); err == nil {
			err = printErr
		}
	default:
		value, err = io.ReadAll(secretStdin)
		value = bytes.TrimRight(value, "\r\n")
	}
	if err != nil {
		secure.Wipe(value)
		return nil, &WrappedError{Sentinel: ErrReadSecretFailed, Err: err}
	}
	if len(value) == 0 {
		return nil, ErrSecretValueEmpty
	}
	return value, nil
}

// confirmSecret asks on stderr before data is lost for good, unless yes is
// set. Any answer but y or yes, the end of stdin included, is a refusal.
func confirmSecret(yes bool, question string) error {
	if yes {
		return nil
	}
	if _, err := fmt.Fprintf(os.Stderr, "%s This cannot be undone. [y/N]: ", question); err != nil {
		return &WrappedError{Sentinel: ErrSecretNotConfirmed, Err: err}
	}
	answer, err := bufio.NewReader(secretStdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return &WrappedError{Sentinel: ErrSecretNotConfirmed, Err: err}
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return nil
	}
	return ErrSecretNotConfirmed
}

func secretPut(ctx context.Context, r *secretRun) error {
	file := r.flags.String("file")
	if err := r.flags.Err(); err != nil {
		return err
	}
	value, err := readSecretValue(file)
	if err != nil {
		return err
	}
	defer secure.Wipe(value)
	err = r.call(ctx, ErrPutSecretFailed, func(conn client.SecretsConn) error {
		return conn.CredentialStore(ctx, r.name, value)
	})
	if err != nil {
		return err
	}
	return r.printer.PrintSuccess("Stored secret: " + r.name)
}

func secretGet(ctx context.Context, r *secretRun) error {
	version := r.flags.Uint("version")
	outputFile := r.flags.String("output-file")
	if err := r.flags.Err(); err != nil {
		return err
	}
	return r.call(ctx, ErrGetSecretFailed, func(conn client.SecretsConn) error {
		value, err := conn.CredentialRetrieveVersionBuffer(ctx, &client.SecretsRetrieveVersionRequest{
			Name: r.name, Version: uint64(version),
		})
		if err != nil {
			return err
		}
		defer value.Destroy()
		return value.WithBytes(func(data []byte) error {
			if outputFile == "" {
				return r.showValue(uint64(version), data)
			}
			if err := fsutil.WriteFileAtomic(filepath.Clean(outputFile), data, 0o600); err != nil {
				return &WrappedError{Sentinel: ErrWriteSecretFileFailed, Err: err}
			}
			return r.printer.PrintSuccess("Secret written to: " + outputFile)
		})
	})
}

// secretValueOutput is the JSON of "secret get". Version is absent when the
// current version was read.
type secretValueOutput struct {
	Name    string `json:"name"`
	Version uint64 `json:"version,omitempty"`
	Value   []byte `json:"value"`
}

// showValue prints a secret's value: its raw bytes and nothing else, or
// base64 in JSON.
func (r *secretRun) showValue(version uint64, data []byte) error {
	var writeErr error
	err := r.show(secretValueOutput{Name: r.name, Version: version, Value: data}, func() {
		_, writeErr = os.Stdout.Write(data)
	})
	return errors.Join(err, writeErr)
}

func secretList(ctx context.Context, r *secretRun) error {
	return r.call(ctx, ErrListSecretsFailed, func(conn client.SecretsConn) error {
		resp, err := conn.CredentialList(ctx, &client.SecretsListRequest{})
		if err != nil {
			return err
		}
		names := slices.Sorted(slices.Values(resp.Names))
		if names == nil {
			names = []string{}
		}
		return r.show(map[string][]string{"names": names}, func() {
			for _, name := range names {
				r.printer.println(name)
			}
		})
	})
}

func secretVersions(ctx context.Context, r *secretRun) error {
	return r.call(ctx, ErrListSecretVersionsFailed, func(conn client.SecretsConn) error {
		resp, err := conn.CredentialListVersions(ctx, &client.SecretsListVersionsRequest{Name: r.name})
		if err != nil {
			return err
		}
		return r.show(resp, func() {
			for _, v := range resp.Versions {
				r.printer.printf("%d", v.Version)
				if v.IsCurrent {
					r.printer.printf("  current")
				}
				r.printer.printTime("  created ", v.CreatedAtUnix)
				r.printer.printTime("  readable until ", v.GraceUntilUnix)
				r.printer.println()
			}
		})
	})
}

// printTime prints label and a Unix time, or nothing for 0.
func (p *Printer) printTime(label string, unix int64) {
	if unix != 0 {
		p.printf("%s%s", label, time.Unix(unix, 0).UTC().Format(time.RFC3339))
	}
}

func secretDescribe(ctx context.Context, r *secretRun) error {
	return r.call(ctx, ErrDescribeSecretFailed, func(conn client.SecretsConn) error {
		resp, err := conn.CredentialDescribe(ctx, &client.SecretsDescribeRequest{Name: r.name})
		if err != nil {
			return err
		}
		return r.show(resp, func() {
			r.printer.printf("Name:            %s\n", resp.Name)
			r.printer.printf("Current version: %d\n", resp.CurrentVersion)
			if resp.DeletedAt != nil {
				r.printer.printf("Deleted at:      %s\n", resp.DeletedAt.UTC().Format(time.RFC3339))
			}
			if len(resp.Destroyed) != 0 {
				r.printer.printf("Destroyed:       %s\n", joinVersions(resp.Destroyed))
			}
			for _, key := range slices.Sorted(maps.Keys(resp.Metadata)) {
				r.printer.printf("Metadata:        %s=%s\n", key, resp.Metadata[key])
			}
		})
	})
}

func secretMetadata(ctx context.Context, r *secretRun) error {
	pairs := r.flags.StringArray("set")
	clearAll := r.flags.Bool("clear")
	if err := r.flags.Err(); err != nil {
		return err
	}
	if clearAll == (len(pairs) != 0) {
		return ErrSecretMetadataFlags
	}
	metadata := make(map[string]string, len(pairs))
	for _, pair := range pairs {
		key, value, ok := strings.Cut(pair, "=")
		if _, twice := metadata[key]; !ok || key == "" || twice {
			return &WrappedDetailError{Sentinel: ErrSecretMetadataPair, Detail: pair}
		}
		metadata[key] = value
	}
	err := r.call(ctx, ErrSetSecretMetadataFailed, func(conn client.SecretsConn) error {
		return conn.CredentialSetMetadata(ctx, &client.SecretsSetMetadataRequest{Name: r.name, Metadata: metadata})
	})
	if err != nil {
		return err
	}
	return r.printer.PrintSuccess("Set metadata of secret: " + r.name)
}

func secretDelete(ctx context.Context, r *secretRun) error {
	err := r.call(ctx, ErrDeleteSecretFailed, func(conn client.SecretsConn) error {
		return conn.CredentialSoftDelete(ctx, &client.SecretsSoftDeleteRequest{Name: r.name})
	})
	if err != nil {
		return err
	}
	return r.printer.PrintSuccess("Deleted secret: " + r.name)
}

func secretUndelete(ctx context.Context, r *secretRun) error {
	err := r.call(ctx, ErrUndeleteSecretFailed, func(conn client.SecretsConn) error {
		return conn.CredentialUndelete(ctx, &client.SecretsUndeleteRequest{Name: r.name})
	})
	if err != nil {
		return err
	}
	return r.printer.PrintSuccess("Undeleted secret: " + r.name)
}

func secretDestroy(ctx context.Context, r *secretRun) error {
	raw := r.flags.StringSlice("version")
	all := r.flags.Bool("all")
	yes := r.flags.Bool("yes")
	if err := r.flags.Err(); err != nil {
		return err
	}
	// A request without versions destroys every one, so an empty list must
	// come from --all and from nothing else.
	if all == (len(raw) != 0) {
		return ErrSecretDestroyFlags
	}
	question := fmt.Sprintf("Destroy every version of secret %q?", r.name)
	var versions []uint64
	for _, s := range raw {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil || v == 0 {
			return &WrappedDetailError{Sentinel: ErrSecretVersionInvalid, Detail: s}
		}
		versions = append(versions, v)
	}
	if !all {
		question = fmt.Sprintf("Destroy version %s of secret %q?", joinVersions(versions), r.name)
	}
	if err := confirmSecret(yes, question); err != nil {
		return err
	}
	err := r.call(ctx, ErrDestroySecretFailed, func(conn client.SecretsConn) error {
		return conn.CredentialDestroyVersions(ctx, &client.SecretsDestroyVersionsRequest{Name: r.name, Versions: versions})
	})
	if err != nil {
		return err
	}
	if all {
		return r.printer.PrintSuccess("Destroyed every version of secret: " + r.name)
	}
	return r.printer.PrintSuccess("Destroyed version " + joinVersions(versions) + " of secret: " + r.name)
}

func secretPurge(ctx context.Context, r *secretRun) error {
	yes := r.flags.Bool("yes")
	if err := r.flags.Err(); err != nil {
		return err
	}
	if err := confirmSecret(yes, fmt.Sprintf("Remove secret %q and all its versions?", r.name)); err != nil {
		return err
	}
	err := r.call(ctx, ErrPurgeSecretFailed, func(conn client.SecretsConn) error {
		return conn.CredentialDelete(ctx, r.name)
	})
	if err != nil {
		return err
	}
	return r.printer.PrintSuccess("Purged secret: " + r.name)
}

func secretRotate(ctx context.Context, r *secretRun) error {
	file := r.flags.String("file")
	grace := r.flags.Duration("grace-period")
	if err := r.flags.Err(); err != nil {
		return err
	}
	// The request carries whole seconds: a part of one would be lost, and
	// 500ms would wipe the version before at once.
	if grace < 0 || grace%time.Second != 0 {
		return &WrappedDetailError{Sentinel: ErrSecretGracePeriodInvalid, Detail: grace.String()}
	}
	value, err := readSecretValue(file)
	if err != nil {
		return err
	}
	defer secure.Wipe(value)
	return r.call(ctx, ErrRotateSecretFailed, func(conn client.SecretsConn) error {
		resp, err := conn.CredentialRotate(ctx, &client.SecretsRotateRequest{
			Name: r.name, NewValue: value, GracePeriodSeconds: int64(grace / time.Second),
		})
		if err != nil {
			return err
		}
		return r.show(resp, func() {
			r.printer.printf("Rotated secret %s: version %d to %d", r.name, resp.PreviousVersion, resp.NewVersion)
			r.printer.printTime(", old version readable until ", resp.GraceUntilUnix)
			r.printer.println()
		})
	})
}

func secretRotationPolicyGet(ctx context.Context, r *secretRun) error {
	return r.call(ctx, ErrGetSecretRotationPolicyFailed, func(conn client.SecretsConn) error {
		resp, err := conn.CredentialRotationPolicy(ctx, r.name)
		if err != nil {
			return err
		}
		return r.show(resp, func() {
			r.printer.printf("Name:            %s\n", resp.Name)
			r.printer.printf("Enabled:         %t\n", resp.Enabled)
			r.printer.printf("Interval:        %s\n", resp.Interval)
			r.printer.printf("Retain versions: %d\n", resp.RetainVersions)
			if resp.NextRotation != "" {
				r.printer.printf("Next rotation:   %s\n", resp.NextRotation)
			}
		})
	})
}

func secretRotationPolicySet(ctx context.Context, r *secretRun) error {
	interval := r.flags.String("interval")
	retain := r.flags.Int("retain")
	disable := r.flags.Bool("disable")
	if err := r.flags.Err(); err != nil {
		return err
	}
	// A disabled policy needs no interval; one that is given must still be
	// valid.
	if !disable || interval != "" {
		if d, err := time.ParseDuration(interval); err != nil || d <= 0 {
			return &WrappedDetailError{Sentinel: ErrSecretIntervalInvalid, Detail: strconv.Quote(interval)}
		}
	}
	if retain < 0 {
		return &WrappedDetailError{Sentinel: ErrSecretRetainInvalid, Detail: strconv.Itoa(retain)}
	}
	err := r.call(ctx, ErrSetSecretRotationPolicyFailed, func(conn client.SecretsConn) error {
		return conn.CredentialSetRotationPolicy(ctx, &client.SecretsSetRotationPolicyRequest{
			Name: r.name, Enabled: !disable, Interval: interval, RetainVersions: retain,
		})
	})
	if err != nil {
		return err
	}
	return r.printer.PrintSuccess("Set rotation policy of secret: " + r.name)
}

// joinVersions lists version numbers for a message.
func joinVersions(versions []uint64) string {
	parts := make([]string, len(versions))
	for i, v := range versions {
		parts[i] = strconv.FormatUint(v, 10)
	}
	return strings.Join(parts, ", ")
}

func init() {
	secretPutCmd.Flags().String("file", "", "read the value from a file, every byte kept")

	secretGetCmd.Flags().Uint("version", 0, "version to read (0 is the current one)")
	secretGetCmd.Flags().String("output-file", "", "write the raw value to a file (mode 0600)")

	secretMetadataCmd.Flags().StringArray("set", nil, "key=value pair to keep (repeat for more)")
	secretMetadataCmd.Flags().Bool("clear", false, "remove all metadata")

	secretDestroyCmd.Flags().StringSlice("version", nil, "version to destroy (repeat for more)")
	secretDestroyCmd.Flags().Bool("all", false, "destroy every version")
	secretDestroyCmd.Flags().Bool("yes", false, "do not ask")

	secretPurgeCmd.Flags().Bool("yes", false, "do not ask")

	secretRotateCmd.Flags().String("file", "", "read the new value from a file, every byte kept")
	secretRotateCmd.Flags().Duration("grace-period", 0, "how long the version before stays readable, in whole seconds")

	secretRotationPolicySetCmd.Flags().String("interval", "", "time between rotations, such as 720h")
	secretRotationPolicySetCmd.Flags().Int("retain", 0, "number of earlier versions to keep")
	secretRotationPolicySetCmd.Flags().Bool("disable", false, "stop scheduled rotation")

	secretRotationPolicyCmd.AddCommand(secretRotationPolicyGetCmd, secretRotationPolicySetCmd)
	secretCmd.AddCommand(
		secretPutCmd, secretGetCmd, secretListCmd, secretVersionsCmd, secretDescribeCmd,
		secretMetadataCmd, secretDeleteCmd, secretUndeleteCmd, secretDestroyCmd, secretPurgeCmd,
		secretRotateCmd, secretRotationPolicyCmd,
	)
	rootCmd.AddCommand(secretCmd)
}
