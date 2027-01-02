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
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// secretsClient is the connection the secret commands use: both clients of
// the secrets service, as client.OpenSecrets returns them.
type secretsClient interface {
	client.SecretsClient
	client.SecretsLifecycleClient
	Close() error
}

// openSecretsFn dials the secrets service. Tests replace it.
var openSecretsFn = func(ctx context.Context, cfg *client.BackendConfig) (secretsClient, error) {
	return client.OpenSecrets(ctx, cfg)
}

const (
	// secretReadChunk is the first size of the buffer a value is read into.
	secretReadChunk = 4096

	secretVersionCurrent = "current"
	secretTimeNone       = "-"
)

// secretBackendConfig maps the server, TLS and token flags to the
// configuration client.OpenSecrets dials. A scheme in --server wins over
// --transport, as it does for the other commands.
func secretBackendConfig(c *Config) (*client.BackendConfig, error) {
	cfg, err := c.backendConfig()
	if err != nil {
		return nil, err
	}
	cfg.Address = c.Server
	name := c.Protocol
	if scheme, _, ok := strings.Cut(c.Server, "://"); ok {
		name = scheme
	} else if name == "" && c.Server != "" {
		name = "http"
	}
	switch name {
	case "", "unix":
		cfg.Protocol = client.ProtocolUnix
		cfg.Address = trimPrefix(c.Server, "unix://")
	case "rest", "http", "https":
		cfg.Protocol = client.ProtocolREST
	case "grpc", "grpcs":
		cfg.Protocol = client.ProtocolGRPC
	case "mcp", "mcps":
		cfg.Protocol = client.ProtocolMCP
	case "quic":
		cfg.Protocol = client.ProtocolQUIC // OpenSecrets names why it refuses
	default:
		return nil, &WrappedDetailError{Sentinel: ErrSecretTransport, Detail: name}
	}
	return cfg, nil
}

// secretCommand is the work of one secret command on an open connection.
type secretCommand func(ctx context.Context, cmd *cobra.Command, args []string, c secretsClient) error

// runSecret connects, runs fn and reports its error after every deferred
// wipe has run, because handleError ends the process. permission is what the
// server asks for. check, when set, runs before the connection is made.
func runSecret(permission string, check func(*cobra.Command, []string) error, fn secretCommand) func(*cobra.Command, []string) {
	return func(cmd *cobra.Command, args []string) {
		err := func() error {
			if err := checkSecretOutput(getConfig().OutputFormat); err != nil {
				return err
			}
			if check != nil {
				if err := check(cmd, args); err != nil {
					return err
				}
			}
			ctx := context.Background()
			cfg, err := secretBackendConfig(getConfig())
			if err != nil {
				return err
			}
			c, err := openSecretsFn(ctx, cfg)
			if err != nil {
				return secretError(err, permission)
			}
			defer closeQuietly(c)
			return secretError(fn(ctx, cmd, args, c), permission)
		}()
		if errors.Is(err, errSecretAborted) {
			fmt.Fprintln(os.Stderr, "Aborted")
			return
		}
		if err != nil {
			handleError(err)
		}
	}
}

// checkSecretOutput refuses an unknown output format before anything is done,
// so that no secret is changed or printed by a command that then fails.
func checkSecretOutput(format string) error {
	switch OutputFormat(format) {
	case OutputFormatJSON, OutputFormatTable, OutputFormatText:
		return nil
	}
	return &WrappedDetailError{Sentinel: ErrUnknownOutputFormat, Detail: format}
}

// secretPrinter returns the printer for the command's standard output.
func secretPrinter() *Printer {
	return NewPrinter(getConfig().OutputFormat, os.Stdout)
}

// checkSecretPath refuses an empty path in flag. A shell variable that is not
// set leaves one behind, and it must not pass for an omitted flag.
func checkSecretPath(cmd *cobra.Command, flag string) error {
	fr := newFlagReader(cmd)
	path := fr.String(flag)
	if err := fr.Err(); err != nil {
		return err
	}
	if path == "" && cmd.Flags().Changed(flag) {
		return &WrappedDetailError{Sentinel: errSecretPathEmpty, Detail: "--" + flag}
	}
	return nil
}

// readSecretValue reads a value from path, from standard input when path is
// "-" or when standard input is not a terminal, and otherwise from a prompt
// that does not echo. The bytes are not changed. The caller wipes them.
func readSecretValue(path string) ([]byte, error) {
	var (
		value []byte
		err   error
	)
	switch {
	case path != "" && path != "-":
		value, err = readSecretFile(path)
	case path == "-" || !isTerminalFn(secretStdinFd()):
		value, err = readSecretBytes(secretStdin)
		if err != nil {
			err = &WrappedError{Sentinel: ErrReadSecretFailed, Err: err}
		}
	default:
		value, err = promptSecretBytes()
	}
	if err != nil {
		return nil, err
	}
	if len(value) == 0 {
		return nil, ErrSecretValueEmpty
	}
	return value, nil
}

// readSecretFile reads the value from the file at path.
func readSecretFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, &WrappedError{Sentinel: ErrReadSecretFileFailed, Err: err}
	}
	defer closeQuietly(f)
	value, err := readSecretBytes(f)
	if err != nil {
		return nil, &WrappedError{Sentinel: ErrReadSecretFileFailed, Err: err}
	}
	return value, nil
}

// promptSecretBytes asks for the value on the terminal without echo.
func promptSecretBytes() ([]byte, error) {
	if _, err := fmt.Fprint(os.Stderr, "Secret value: "); err != nil {
		return nil, &WrappedError{Sentinel: ErrReadSecretFailed, Err: err}
	}
	value, err := readPasswordFn(secretStdinFd())
	if _, perr := fmt.Fprintln(os.Stderr); perr != nil && err == nil {
		err = perr
	}
	if err != nil {
		secure.Wipe(value)
		return nil, &WrappedError{Sentinel: ErrReadSecretFailed, Err: err}
	}
	return value, nil
}

// readSecretBytes reads r to its end. Unlike io.ReadAll it wipes each buffer
// it outgrows, so the value it returns is the only copy.
func readSecretBytes(r io.Reader) ([]byte, error) {
	buf := make([]byte, 0, secretReadChunk)
	for {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), 2*cap(buf))
			copy(grown, buf)
			secure.Wipe(buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			secure.Wipe(buf)
			return nil, err
		}
	}
}

// confirmSecret asks before a step that cannot be undone. --force skips the
// question; without a terminal and without --force the step is refused.
func confirmSecret(cmd *cobra.Command, question string) error {
	fr := newFlagReader(cmd)
	force := fr.Bool("force")
	if err := fr.Err(); err != nil {
		return err
	}
	if force {
		return nil
	}
	if !isTerminalFn(secretStdinFd()) {
		return ErrSecretConfirmNoTerminal
	}
	if _, err := fmt.Fprintf(os.Stderr, "%s [y/N]: ", question); err != nil {
		return err
	}
	answer, err := bufio.NewReader(secretStdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(answer), "y") {
		return errSecretAborted
	}
	return nil
}

// secretVersions returns the versions --versions names, each at least 1.
func secretVersions(cmd *cobra.Command) ([]uint64, error) {
	fr := newFlagReader(cmd)
	numbers := fr.IntSlice("versions")
	if err := fr.Err(); err != nil {
		return nil, err
	}
	versions := make([]uint64, 0, len(numbers))
	for _, n := range numbers {
		if n < 1 {
			return nil, &WrappedDetailError{Sentinel: ErrSecretInvalidVersion, Detail: strconv.Itoa(n)}
		}
		versions = append(versions, uint64(n))
	}
	return versions, nil
}

// secretVersionList renders version numbers as "1, 2".
func secretVersionList(versions []uint64) string {
	parts := make([]string, len(versions))
	for i, v := range versions {
		parts[i] = strconv.FormatUint(v, 10)
	}
	return strings.Join(parts, ", ")
}

// secretUnixTime renders a Unix time in seconds, or "-" when it is unset.
func secretUnixTime(seconds int64) string {
	if seconds == 0 {
		return secretTimeNone
	}
	return time.Unix(seconds, 0).UTC().Format(time.RFC3339)
}

var secretCmd = &cobra.Command{
	Use:   "secret",
	Short: "Manage the secrets of your tenant",
	Long: `Store, read and rotate the named, versioned secrets of the secrets service.

The commands run over unix, rest, grpc and mcp. The caller's tenant picks the
store. Over rest and mcp a client certificate (--tls-cert, --tls-key) is the
only credential; a session token (--token) works over unix and grpc.

The credentials xkmsd itself uses to open its key backends are managed with
"xkmsctl credential", not here.`,
}

// secretValueHelp says how put and rotate take a value.
const secretValueHelp = `The value is read from --file, from standard input ("--file -", or whenever
standard input is not a terminal), or from a prompt that does not echo. There
is no argument and no flag for the value itself: it would be left in the shell
history and the process list.

The bytes are stored as they are. A newline at the end of a file or of standard
input is part of the value; use printf '%s' rather than echo to leave it out.
The Enter that ends the prompt is not part of the value.`

var secretPutCmd = &cobra.Command{
	Use:   "put <name>",
	Short: "Store a secret",
	Long: `Store a secret under a name.

` + secretValueHelp,
	Args: cobra.ExactArgs(1),
	Run: runSecret("credentials:store", func(cmd *cobra.Command, _ []string) error {
		return checkSecretPath(cmd, "file")
	}, func(ctx context.Context, cmd *cobra.Command, args []string, c secretsClient) error {
		fr := newFlagReader(cmd)
		file := fr.String("file")
		if err := fr.Err(); err != nil {
			return err
		}
		value, err := readSecretValue(file)
		if err != nil {
			return err
		}
		defer secure.Wipe(value)
		if err := c.CredentialStore(ctx, args[0], value); err != nil {
			return err
		}
		return secretPrinter().PrintSuccess(fmt.Sprintf("Secret '%s' stored", args[0]))
	}),
}

// checkSecretGet refuses a version number the service does not have and an
// empty path, which would send the value to standard output.
func checkSecretGet(cmd *cobra.Command, _ []string) error {
	fr := newFlagReader(cmd)
	version := fr.Uint("version")
	if err := fr.Err(); err != nil {
		return err
	}
	if version == 0 && cmd.Flags().Changed("version") {
		return &WrappedDetailError{Sentinel: ErrSecretInvalidVersion, Detail: "0"}
	}
	return checkSecretPath(cmd, "out-file")
}

var secretGetCmd = &cobra.Command{
	Use:   "get <name>",
	Short: "Read a secret",
	Long: `Read the current version of a secret, or the one --version names.

The value goes to standard output byte for byte, with no newline added. With
--output json it is base64-encoded in the field "value". With --out-file it goes
to a file of mode 0600 and nothing of it is printed; an existing file is
replaced, whatever its mode was.`,
	Args: cobra.ExactArgs(1),
	Run:  secretGetRun,
}

// secretGetRun needs another permission when it reads a named version.
func secretGetRun(cmd *cobra.Command, args []string) {
	permission := "credentials:retrieve"
	if cmd.Flags().Changed("version") {
		permission = "credentials:retrieve_version"
	}
	runSecret(permission, checkSecretGet, secretGet)(cmd, args)
}

func secretGet(ctx context.Context, cmd *cobra.Command, args []string, c secretsClient) error {
	name := args[0]
	fr := newFlagReader(cmd)
	version := uint64(fr.Uint("version"))
	outFile := fr.String("out-file")
	if err := fr.Err(); err != nil {
		return err
	}
	var (
		value *client.SecretsBuffer
		err   error
	)
	if version == 0 {
		value, err = c.CredentialRetrieveBuffer(ctx, name)
	} else {
		value, err = c.CredentialRetrieveVersionBuffer(ctx, &client.SecretsRetrieveVersionRequest{Name: name, Version: version})
	}
	if err != nil {
		return explainSecretGone(ctx, c, name, version, err)
	}
	defer value.Destroy()

	if outFile != "" {
		if err := value.WithBytes(func(b []byte) error {
			return fsutil.WriteFileAtomic(outFile, b, 0o600)
		}); err != nil {
			return &WrappedError{Sentinel: ErrWriteSecretFileFailed, Err: err}
		}
		return secretPrinter().PrintSuccess(fmt.Sprintf("Secret '%s' written to %s", name, outFile))
	}
	return value.WithBytes(func(b []byte) error {
		if getConfig().OutputFormat != string(OutputFormatJSON) {
			_, err := os.Stdout.Write(b)
			return err
		}
		out := map[string]any{"name": name, "value": b}
		if version != 0 {
			out["version"] = version
		}
		return secretPrinter().PrintJSON(out)
	})
}

// explainSecretGone tells a deleted secret and a destroyed version apart from
// one that never was. The service's answer does not name the reason on every
// transport; the record does. When it cannot be read, err stands.
func explainSecretGone(ctx context.Context, c secretsClient, name string, version uint64, err error) error {
	if !secretNotFound(err) && !secretRefusedByState(err) {
		return err
	}
	record, derr := c.CredentialDescribe(ctx, &client.SecretsDescribeRequest{Name: name})
	if derr != nil || record == nil {
		return err
	}
	if record.DeletedAt != nil {
		return &WrappedDetailError{Sentinel: ErrSecretDeleted, Detail: name}
	}
	if version == 0 {
		version = record.CurrentVersion
	}
	if slices.Contains(record.Destroyed, version) {
		return &WrappedDetailError{Sentinel: ErrSecretVersionDestroyed, Detail: fmt.Sprintf("%s version %d", name, version)}
	}
	return err
}

var secretListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the names of the secrets",
	Long:  `List the names of the secrets. No value is printed.`,
	Args:  cobra.NoArgs,
	Run: runSecret("credentials:list", nil, func(ctx context.Context, _ *cobra.Command, _ []string, c secretsClient) error {
		resp, err := c.CredentialList(ctx, &client.SecretsListRequest{})
		if err != nil {
			return err
		}
		printer := secretPrinter()
		if getConfig().OutputFormat == string(OutputFormatJSON) {
			return printer.PrintJSON(map[string]any{"names": append([]string{}, resp.Names...), "total": len(resp.Names)})
		}
		if len(resp.Names) == 0 {
			printer.println("No secrets found")
		}
		for _, name := range resp.Names {
			printer.println(name)
		}
		return printer.Err()
	}),
}

var secretVersionsCmd = &cobra.Command{
	Use:   "versions <name>",
	Short: "List the versions of a secret",
	Long: `List the versions of a secret that can be read: the current one, and each
older one until its grace period ends. No value is printed.`,
	Args: cobra.ExactArgs(1),
	Run: runSecret("credentials:list_versions", nil, func(ctx context.Context, _ *cobra.Command, args []string, c secretsClient) error {
		resp, err := c.CredentialListVersions(ctx, &client.SecretsListVersionsRequest{Name: args[0]})
		if err != nil {
			return err
		}
		printer := secretPrinter()
		if getConfig().OutputFormat == string(OutputFormatJSON) {
			return printer.PrintJSON(resp)
		}
		printer.printf("%-9s %-9s %-22s %s\n", "VERSION", "STATE", "CREATED", "READABLE UNTIL")
		for _, v := range resp.Versions {
			state := "previous"
			if v.IsCurrent {
				state = secretVersionCurrent
			}
			printer.printf("%-9d %-9s %-22s %s\n", v.Version, state, secretUnixTime(v.CreatedAtUnix), secretUnixTime(v.GraceUntilUnix))
		}
		return printer.Err()
	}),
}

var secretDescribeCmd = &cobra.Command{
	Use:   "describe <name>",
	Short: "Show the state and metadata of a secret",
	Long: `Show the current version of a secret, whether it is deleted, which versions are
destroyed, and its metadata. No value is printed.`,
	Args: cobra.ExactArgs(1),
	Run: runSecret("credentials:list_versions", nil, func(ctx context.Context, _ *cobra.Command, args []string, c secretsClient) error {
		resp, err := c.CredentialDescribe(ctx, &client.SecretsDescribeRequest{Name: args[0]})
		if err != nil {
			return err
		}
		printer := secretPrinter()
		if getConfig().OutputFormat == string(OutputFormatJSON) {
			return printer.PrintJSON(resp)
		}
		printer.printf("Name:            %s\n", resp.Name)
		printer.printf("Current version: %d\n", resp.CurrentVersion)
		if resp.DeletedAt != nil {
			printer.printf("Deleted:         %s\n", resp.DeletedAt.UTC().Format(time.RFC3339))
		}
		if len(resp.Destroyed) > 0 {
			printer.printf("Destroyed:       %s\n", secretVersionList(resp.Destroyed))
		}
		keys := make([]string, 0, len(resp.Metadata))
		for key := range resp.Metadata {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for i, key := range keys {
			if i == 0 {
				printer.println("Metadata:")
			}
			printer.printf("  %s=%s\n", key, resp.Metadata[key])
		}
		return printer.Err()
	}),
}

// secretMetadata returns the metadata --set and --clear ask for.
func secretMetadata(cmd *cobra.Command) (map[string]string, error) {
	fr := newFlagReader(cmd)
	pairs := fr.StringArray("set")
	clearAll := fr.Bool("clear")
	if err := fr.Err(); err != nil {
		return nil, err
	}
	if clearAll == (len(pairs) > 0) {
		return nil, ErrSecretMetadataFlags
	}
	metadata := make(map[string]string, len(pairs))
	for _, pair := range pairs {
		key, value, ok := strings.Cut(pair, "=")
		if !ok || key == "" {
			return nil, &WrappedDetailError{Sentinel: ErrSecretMetadataPair, Detail: pair}
		}
		metadata[key] = value
	}
	return metadata, nil
}

var secretMetadataCmd = &cobra.Command{
	Use:   "metadata <name>",
	Short: "Replace the metadata of a secret",
	Long: `Replace the metadata of a secret with the pairs --set names, or remove it with
--clear. Pairs that are not named are dropped. Metadata is not secret:
"xkmsctl secret describe" prints it. Do not put a value into it.`,
	Args: cobra.ExactArgs(1),
	Run: runSecret("credentials:store", func(cmd *cobra.Command, _ []string) error {
		_, err := secretMetadata(cmd)
		return err
	}, func(ctx context.Context, cmd *cobra.Command, args []string, c secretsClient) error {
		metadata, err := secretMetadata(cmd)
		if err != nil {
			return err
		}
		if err := c.CredentialSetMetadata(ctx, &client.SecretsSetMetadataRequest{Name: args[0], Metadata: metadata}); err != nil {
			return err
		}
		return secretPrinter().PrintSuccess(fmt.Sprintf("Metadata of secret '%s' replaced", args[0]))
	}),
}

var secretDeleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Delete a secret so that it can be restored",
	Long: `Mark a secret deleted. Reads are refused and every version is kept, until
"xkmsctl secret undelete" restores it. "xkmsctl secret purge" removes it for good.`,
	Args: cobra.ExactArgs(1),
	Run: runSecret("credentials:delete", nil, func(ctx context.Context, _ *cobra.Command, args []string, c secretsClient) error {
		if err := c.CredentialSoftDelete(ctx, &client.SecretsSoftDeleteRequest{Name: args[0]}); err != nil {
			return err
		}
		return secretPrinter().PrintSuccess(fmt.Sprintf("Secret '%s' deleted; undelete restores it", args[0]))
	}),
}

var secretUndeleteCmd = &cobra.Command{
	Use:   "undelete <name>",
	Short: "Restore a deleted secret",
	Long:  `Make a secret that "xkmsctl secret delete" marked readable again.`,
	Args:  cobra.ExactArgs(1),
	Run: runSecret("credentials:delete", nil, func(ctx context.Context, _ *cobra.Command, args []string, c secretsClient) error {
		if err := c.CredentialUndelete(ctx, &client.SecretsUndeleteRequest{Name: args[0]}); err != nil {
			return err
		}
		return secretPrinter().PrintSuccess(fmt.Sprintf("Secret '%s' restored", args[0]))
	}),
}

var secretDestroyCmd = &cobra.Command{
	Use:   "destroy <name>",
	Short: "Wipe versions of a secret for good",
	Long: `Wipe the value of the versions --versions names, or of every version when it
names none. The version numbers and the name stay. This cannot be undone.

The command asks first. --force skips the question; without a terminal and
without --force nothing is destroyed.`,
	Args: cobra.ExactArgs(1),
	Run: runSecret("credentials:delete", func(cmd *cobra.Command, args []string) error {
		versions, err := secretVersions(cmd)
		if err != nil {
			return err
		}
		what := "every version"
		if len(versions) > 0 {
			what = "version " + secretVersionList(versions)
		}
		return confirmSecret(cmd, fmt.Sprintf("Destroy %s of secret '%s'? This cannot be undone.", what, args[0]))
	}, func(ctx context.Context, cmd *cobra.Command, args []string, c secretsClient) error {
		versions, err := secretVersions(cmd)
		if err != nil {
			return err
		}
		if err := c.CredentialDestroyVersions(ctx, &client.SecretsDestroyVersionsRequest{Name: args[0], Versions: versions}); err != nil {
			return err
		}
		what := "Every version"
		if len(versions) > 0 {
			what = "Version " + secretVersionList(versions)
		}
		return secretPrinter().PrintSuccess(fmt.Sprintf("%s of secret '%s' destroyed", what, args[0]))
	}),
}

var secretPurgeCmd = &cobra.Command{
	Use:   "purge <name>",
	Short: "Remove a secret and all of its versions for good",
	Long: `Remove the record of a secret: its name, its metadata and every version. This
cannot be undone.

The command asks first. --force skips the question; without a terminal and
without --force nothing is removed.`,
	Args: cobra.ExactArgs(1),
	Run: runSecret("credentials:delete", func(cmd *cobra.Command, args []string) error {
		return confirmSecret(cmd, fmt.Sprintf("Remove secret '%s' and all of its versions? This cannot be undone.", args[0]))
	}, func(ctx context.Context, _ *cobra.Command, args []string, c secretsClient) error {
		if err := c.CredentialDelete(ctx, args[0]); err != nil {
			return err
		}
		return secretPrinter().PrintSuccess(fmt.Sprintf("Secret '%s' purged", args[0]))
	}),
}

// secretGrace returns --grace-period in whole seconds.
func secretGrace(cmd *cobra.Command) (int64, error) {
	fr := newFlagReader(cmd)
	grace := fr.Duration("grace-period")
	if err := fr.Err(); err != nil {
		return 0, err
	}
	if grace < 0 || grace%time.Second != 0 {
		return 0, &WrappedDetailError{Sentinel: ErrSecretInvalidGrace, Detail: grace.String()}
	}
	return int64(grace / time.Second), nil
}

var secretRotateCmd = &cobra.Command{
	Use:   "rotate <name>",
	Short: "Give a secret a new value and a new version",
	Long: `Store a new value as the next version of a secret. The version before it can be
read with "get --version" for --grace-period and is wiped after it, or at once
when there is none.

` + secretValueHelp,
	Args: cobra.ExactArgs(1),
	Run: runSecret("credentials:rotate", func(cmd *cobra.Command, _ []string) error {
		if _, err := secretGrace(cmd); err != nil {
			return err
		}
		return checkSecretPath(cmd, "file")
	}, func(ctx context.Context, cmd *cobra.Command, args []string, c secretsClient) error {
		fr := newFlagReader(cmd)
		file := fr.String("file")
		if err := fr.Err(); err != nil {
			return err
		}
		grace, err := secretGrace(cmd)
		if err != nil {
			return err
		}
		value, err := readSecretValue(file)
		if err != nil {
			return err
		}
		defer secure.Wipe(value)
		resp, err := c.CredentialRotate(ctx, &client.SecretsRotateRequest{Name: args[0], NewValue: value, GracePeriodSeconds: grace})
		if err != nil {
			return explainSecretGone(ctx, c, args[0], 0, err)
		}
		printer := secretPrinter()
		if getConfig().OutputFormat == string(OutputFormatJSON) {
			return printer.PrintJSON(resp)
		}
		printer.printf("Secret '%s' rotated from version %d to %d\n", resp.Name, resp.PreviousVersion, resp.NewVersion)
		if resp.GraceUntilUnix != 0 {
			printer.printf("Version %d can be read until %s\n", resp.PreviousVersion, secretUnixTime(resp.GraceUntilUnix))
		}
		return printer.Err()
	}),
}

var secretRotationPolicyCmd = &cobra.Command{
	Use:   "rotation-policy",
	Short: "Read or set the scheduled rotation of a secret",
}

var secretRotationPolicyGetCmd = &cobra.Command{
	Use:   "get <name>",
	Short: "Show the rotation policy of a secret",
	Args:  cobra.ExactArgs(1),
	Run: runSecret("credentials:rotate", nil, func(ctx context.Context, _ *cobra.Command, args []string, c secretsClient) error {
		resp, err := c.CredentialRotationPolicy(ctx, args[0])
		if err != nil {
			return err
		}
		printer := secretPrinter()
		if getConfig().OutputFormat == string(OutputFormatJSON) {
			return printer.PrintJSON(resp)
		}
		printer.printf("Name:            %s\n", resp.Name)
		printer.printf("Enabled:         %t\n", resp.Enabled)
		if resp.Enabled {
			printer.printf("Interval:        %s\n", resp.Interval)
			printer.printf("Retain versions: %d\n", resp.RetainVersions)
		}
		if resp.NextRotation != "" {
			printer.printf("Next rotation:   %s\n", resp.NextRotation)
		}
		return printer.Err()
	}),
}

// secretPolicy returns the policy the flags of rotation-policy set describe.
func secretPolicy(cmd *cobra.Command, name string) (*client.SecretsSetRotationPolicyRequest, error) {
	fr := newFlagReader(cmd)
	interval := fr.String("interval")
	retain := fr.Int("retain-versions")
	disable := fr.Bool("disable")
	if err := fr.Err(); err != nil {
		return nil, err
	}
	if disable {
		if interval != "" {
			return nil, ErrSecretPolicyFlags
		}
		return &client.SecretsSetRotationPolicyRequest{Name: name}, nil
	}
	if interval == "" {
		return nil, ErrSecretPolicyFlags
	}
	every, err := time.ParseDuration(interval)
	if err != nil || every <= 0 {
		return nil, &WrappedDetailError{Sentinel: ErrSecretInvalidInterval, Detail: interval}
	}
	if retain < 1 {
		return nil, &WrappedDetailError{Sentinel: ErrSecretInvalidRetain, Detail: strconv.Itoa(retain)}
	}
	return &client.SecretsSetRotationPolicyRequest{Name: name, Enabled: true, Interval: every.String(), RetainVersions: retain}, nil
}

var secretRotationPolicySetCmd = &cobra.Command{
	Use:   "set <name>",
	Short: "Set or disable the rotation policy of a secret",
	Long: `Set how often a secret is rotated on a schedule and how many versions, the
current one included, are kept; or turn scheduled rotation off with --disable.

The server makes no values of its own: a scheduled rotation takes its value from
a source the program that hosts the node supplies. Without one, use
"xkmsctl secret rotate".`,
	Args: cobra.ExactArgs(1),
	Run: runSecret("credentials:rotate", func(cmd *cobra.Command, args []string) error {
		_, err := secretPolicy(cmd, args[0])
		return err
	}, func(ctx context.Context, cmd *cobra.Command, args []string, c secretsClient) error {
		policy, err := secretPolicy(cmd, args[0])
		if err != nil {
			return err
		}
		if err := c.CredentialSetRotationPolicy(ctx, policy); err != nil {
			return err
		}
		if !policy.Enabled {
			return secretPrinter().PrintSuccess(fmt.Sprintf("Scheduled rotation of secret '%s' disabled", args[0]))
		}
		return secretPrinter().PrintSuccess(fmt.Sprintf("Rotation policy of secret '%s' set to every %s", args[0], policy.Interval))
	}),
}

func init() {
	const fileUsage = `read the value from this file, or from standard input with "-"`
	secretPutCmd.Flags().String("file", "", fileUsage)
	secretRotateCmd.Flags().String("file", "", fileUsage)
	secretRotateCmd.Flags().Duration("grace-period", 0, "how long the previous version can still be read, for example 24h")
	secretGetCmd.Flags().Uint("version", 0, "version to read (default: the current one)")
	secretGetCmd.Flags().String("out-file", "", "write the value to this file with mode 0600 instead of standard output")
	secretMetadataCmd.Flags().StringArray("set", nil, "metadata pair key=value (repeatable)")
	secretMetadataCmd.Flags().Bool("clear", false, "remove all metadata")
	secretDestroyCmd.Flags().IntSlice("versions", nil, "versions to destroy, for example 1,2 (default: every version)")
	for _, cmd := range []*cobra.Command{secretDestroyCmd, secretPurgeCmd} {
		cmd.Flags().BoolP("force", "f", false, "Skip confirmation prompt")
	}
	secretRotationPolicySetCmd.Flags().String("interval", "", "time between rotations, for example 720h")
	secretRotationPolicySetCmd.Flags().Int("retain-versions", 1, "how many versions to keep, the current one included")
	secretRotationPolicySetCmd.Flags().Bool("disable", false, "turn scheduled rotation off")

	secretRotationPolicyCmd.AddCommand(secretRotationPolicyGetCmd, secretRotationPolicySetCmd)
	secretCmd.AddCommand(secretPutCmd, secretGetCmd, secretListCmd, secretVersionsCmd, secretDescribeCmd,
		secretMetadataCmd, secretDeleteCmd, secretUndeleteCmd, secretDestroyCmd, secretPurgeCmd,
		secretRotateCmd, secretRotationPolicyCmd)
	rootCmd.AddCommand(secretCmd)
}
