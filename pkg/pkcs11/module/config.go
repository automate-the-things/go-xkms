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

// Package module provides a PKCS#11 module client that connects to the
// go-xkms server via gRPC. It implements the PKCS#11 interface by
// delegating cryptographic operations to a remote xkms service.
package module

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// Default configuration values
const (
	// DefaultConfigPath is the default path to the configuration file.
	DefaultConfigPath = "/etc/xkms/pkcs11.conf"

	// DefaultTimeout is the default timeout for gRPC operations.
	DefaultTimeout = 30 * time.Second

	// DefaultTarget is the default gRPC target address.
	DefaultTarget = "unix:///var/run/xkms/xkms.sock"

	// DefaultBackend is the default cryptographic backend to use.
	DefaultBackend = "software"
)

// Environment variable names
const (
	EnvTarget         = "XKMS_PKCS11_TARGET"
	EnvTLSEnabled     = "XKMS_PKCS11_TLS_ENABLED"
	EnvTLSCert        = "XKMS_PKCS11_TLS_CERT"
	EnvTLSKey         = "XKMS_PKCS11_TLS_KEY"
	EnvTLSCA          = "XKMS_PKCS11_TLS_CA"
	EnvTimeout        = "XKMS_PKCS11_TIMEOUT"
	EnvDefaultBackend = "XKMS_PKCS11_DEFAULT_BACKEND"
	EnvSOPIN          = "XKMS_PKCS11_SO_PIN"
	EnvUserPIN        = "XKMS_PKCS11_USER_PIN"
	EnvTokenLabel     = "XKMS_PKCS11_TOKEN_LABEL"
	EnvAutoInitToken  = "XKMS_PKCS11_AUTO_INIT_TOKEN"
	EnvStorageType    = "XKMS_PKCS11_STORAGE_TYPE"
	EnvStoragePath    = "XKMS_PKCS11_STORAGE_PATH"
	EnvPIVBackends    = "XKMS_PKCS11_PIV_BACKENDS"

	// EnvAllowInsecureTransport is the environment variable name for the
	// AllowInsecureTransport opt-out. See the field doc comment for details.
	EnvAllowInsecureTransport = "XKMS_PKCS11_ALLOW_INSECURE_TRANSPORT"
)

// Storage type constants
const (
	StorageTypeMemory = "memory"
	StorageTypeFile   = "file"
	// StorageTypeRemote persists token and object state in xkmsd over the active
	// transport (gRPC/REST/QUIC/Unix). The module keeps no local on-disk state.
	StorageTypeRemote = "remote"
)

// TLSConfig contains TLS/mTLS configuration for secure gRPC connections.
type TLSConfig struct {
	// Enabled controls whether TLS is used for the gRPC connection.
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`

	// CertFile is the path to the client certificate file (PEM format).
	// Required for mTLS authentication.
	CertFile string `yaml:"cert_file" json:"cert_file" mapstructure:"cert_file"`

	// KeyFile is the path to the client private key file (PEM format).
	// Required for mTLS authentication.
	KeyFile string `yaml:"key_file" json:"key_file" mapstructure:"key_file"`

	// CAFile is the path to the CA certificate file (PEM format).
	// Used to verify the server's certificate.
	CAFile string `yaml:"ca_file" json:"ca_file" mapstructure:"ca_file"`
}

// Config contains the PKCS#11 module client configuration.
// It specifies how to connect to the go-xkms gRPC server.
type Config struct {
	// Target is the gRPC target address.
	// Formats:
	//   - unix:///path/to/socket (Unix domain socket)
	//   - dns:///host:port (DNS-based TCP connection)
	//   - host:port (direct TCP connection)
	Target string `yaml:"target" json:"target" mapstructure:"target"`

	// TLS contains TLS configuration for secure connections.
	TLS TLSConfig `yaml:"tls" json:"tls" mapstructure:"tls"`

	// AllowInsecureTransport explicitly opts out of the mandatory-TLS guard
	// enforced by Validate for non-local (non unix://) targets. It is false
	// by default: the gRPC transport falls back to plaintext credentials
	// when TLS is disabled, and PKCS#11 traffic can include raw exported key
	// material, so a remote target without TLS is refused unless this field
	// is deliberately set. This exists only for test/dev use against a
	// loopback or containerized xkms server -- it must never be set in a
	// production configuration. Settable via the allow_insecure_transport
	// config key or the XKMS_PKCS11_ALLOW_INSECURE_TRANSPORT environment
	// variable.
	AllowInsecureTransport bool `yaml:"allow_insecure_transport" json:"allow_insecure_transport" mapstructure:"allow_insecure_transport"`

	// Timeout is the timeout for gRPC operations.
	Timeout time.Duration `yaml:"timeout" json:"timeout" mapstructure:"timeout"`

	// DefaultBackend is the default cryptographic backend to use for key operations.
	// Common values: "software", "tpm2", "pkcs11"
	DefaultBackend string `yaml:"default_backend" json:"default_backend" mapstructure:"default_backend"`

	// Token configuration for auto-initialization (useful for testing)

	// AutoInitToken enables automatic token initialization on module load.
	// When true, the token will be initialized with SOPIN, UserPIN, and TokenLabel.
	AutoInitToken bool `yaml:"auto_init_token" json:"auto_init_token" mapstructure:"auto_init_token"`

	// SOPIN is the Security Officer PIN for token initialization.
	// Only used when AutoInitToken is true.
	SOPIN string `yaml:"so_pin" json:"so_pin" mapstructure:"so_pin"`

	// UserPIN is the user PIN for token initialization.
	// Only used when AutoInitToken is true.
	UserPIN string `yaml:"user_pin" json:"user_pin" mapstructure:"user_pin"`

	// TokenLabel is the label for the token.
	// Only used when AutoInitToken is true.
	TokenLabel string `yaml:"token_label" json:"token_label" mapstructure:"token_label"`

	// Storage configuration for persistent state

	// StorageType specifies the storage backend type.
	// Supported values: "memory" (default), "file", "remote"
	StorageType string `yaml:"storage_type" json:"storage_type" mapstructure:"storage_type"`

	// StoragePath is the path for file-based storage.
	// Required when StorageType is "file".
	StoragePath string `yaml:"storage_path" json:"storage_path" mapstructure:"storage_path"`

	// TenantID scopes remote storage records to a tenant. Empty is the system
	// scope. Only used when StorageType is "remote"; the server may further
	// scope by the module's authenticated identity.
	TenantID string `yaml:"tenant_id" json:"tenant_id" mapstructure:"tenant_id"`

	// PIV configuration

	// PIVBackends lists backends to discover PIV certificates from during initialization.
	// When set, LoadPIVObjects is called for each backend after the module initializes,
	// creating PKCS#11 objects (certificate, public key, private key) for each occupied
	// PIV slot.
	PIVBackends []string `yaml:"piv_backends" json:"piv_backends" mapstructure:"piv_backends"`
}

// DefaultConfig returns a Config with sensible default values.
// It shares its default Target, Timeout, DefaultBackend, and StorageType
// values with SetDefaults, which is the single source of truth for them.
func DefaultConfig() *Config {
	cfg := &Config{}
	cfg.SetDefaults()
	return cfg
}

// SetDefaults sets default values for any zero-valued fields: Target,
// Timeout, DefaultBackend, and StorageType. This allows partial
// configuration -- for example &Config{Target: "..."} constructed directly
// by a caller -- while ensuring every field SetDefaults governs ends up
// with a valid, non-zero value. TLS and AllowInsecureTransport are left
// untouched: their zero values (disabled/false) are already the secure
// default, and setting them here would defeat the mandatory-TLS guard in
// Validate.
func (c *Config) SetDefaults() {
	if c.Target == "" {
		c.Target = DefaultTarget
	}
	if c.Timeout == 0 {
		c.Timeout = DefaultTimeout
	}
	if c.DefaultBackend == "" {
		c.DefaultBackend = DefaultBackend
	}
	if c.StorageType == "" {
		c.StorageType = StorageTypeMemory
	}
}

// Validate validates the configuration and returns an error if invalid.
// This should be called after SetDefaults() or after all fields are configured.
func (c *Config) Validate() error {
	if c == nil {
		return ErrNilConfig
	}

	if c.Target == "" {
		return ErrEmptyTarget
	}

	// Validate target format
	if err := validateTarget(c.Target); err != nil {
		return err
	}

	// Validate TLS configuration
	if c.TLS.Enabled {
		if err := c.validateTLS(); err != nil {
			return err
		}
	} else if !isLocalTarget(c.Target) && !c.AllowInsecureTransport {
		// A non-local target with TLS disabled sends every PKCS#11 operation,
		// including raw exported key material, over a plaintext channel (the
		// gRPC transport falls back to insecure.NewCredentials()). Refuse it
		// unless the operator has deliberately opted out via
		// AllowInsecureTransport.
		return &errs.Detail{Err: ErrInsecureRemoteTarget, Detail: safeTarget(c.Target)}
	}

	// Validate timeout
	if c.Timeout < 0 {
		return ErrInvalidTimeout
	}

	// Validate storage configuration
	if err := c.validateStorage(); err != nil {
		return err
	}

	// Validate the shape of the configured backend names.
	if err := c.validateBackends(); err != nil {
		return err
	}

	return nil
}

// isLocalTarget reports whether target addresses a local Unix domain socket
// (unix:///path/to/socket). A unix:// target never leaves the host, so the
// mandatory-TLS guard in Validate does not apply to it.
func isLocalTarget(target string) bool {
	return strings.HasPrefix(target, "unix://")
}

// hiddenText stands in an error for the part of a target that is not shown.
const hiddenText = "(hidden)"

// hiddenErrorText replaces the whole text of an error that may repeat a hidden
// part: one too short to be told from a piece of another word, or one in a
// spelling that is not known.
const hiddenErrorText = "the error is not shown, because a hidden part of the target may be in it"

// minHiddenLength is the number of characters from which a hidden part is
// replaced where it stands. A shorter one, such as the user name "a", also
// matches inside other words, and the mangled word would then reveal it.
const minHiddenLength = 3

// An error text is searched for hidden parts while the module's lock is held,
// so the work is bounded: by the length in bytes of the target and of the text,
// and by the layers of percent encoding that are decoded. A text beyond either
// bound is not shown.
const (
	maxRedactedLength = 4096
	maxSpellingLayers = 8
)

// healthPath is the path a transport's health check adds to the target.
const healthPath = "/health"

// cutScheme splits target after "://". Without a valid scheme all of it is the
// address.
func cutScheme(target string) (scheme, address string) {
	name, address, found := strings.Cut(target, "://")
	if !found || name == "" || strings.ContainsFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("+-.", r)
	}) {
		return "", target
	}
	return name + "://", address
}

// safeTarget returns target without its user information, query and fragment,
// for an error, a log line or String. A unix:// target is a URI like the
// others. Only a target that is itself a file path, "/run/xkms.sock", has none
// of the three and is returned as it is; one that starts with "//" is not a
// path. When it is not clear where the credentials end, for example because a
// password holds a "/" or the path of a unix:// target an "@", only the scheme
// is returned.
//
// It does not use net/url, which refuses a target without a scheme and reads
// the user information of dns:///user@host:port as part of the path.
func safeTarget(target string) string {
	if strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") {
		return target
	}
	scheme, address := cutScheme(target)
	unclear := scheme
	if unclear == "" {
		unclear = hiddenText
	}

	trimmed := strings.TrimLeft(address, "/")
	slashes := address[:len(address)-len(trimmed)]
	host, rest := trimmed, ""
	if end := strings.IndexAny(trimmed, "/?#"); end >= 0 {
		host, rest = trimmed[:end], trimmed[end:]
	}
	if strings.Contains(rest, "@") {
		return unclear
	}
	host = host[strings.LastIndex(host, "@")+1:]
	if !isPlainHost(host) {
		return unclear
	}
	if end := strings.IndexAny(rest, "?#"); end >= 0 {
		rest = rest[:end]
	}
	return scheme + slashes + host + rest
}

// isPlainHost reports whether host is a host name or address with an optional
// numeric port, and so not a user name and password.
func isPlainHost(host string) bool {
	bracketed := strings.HasPrefix(host, "[")
	if host == "" || (!bracketed && strings.ContainsAny(host, `%\ `)) {
		return false
	}
	if !strings.Contains(host, ":") || (bracketed && strings.HasSuffix(host, "]")) {
		return true
	}
	_, port, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}
	_, err = strconv.ParseUint(port, 10, 16)
	return err == nil
}

// hideTarget returns err with the credentials of target removed from its text,
// and what a redirect chose. A transport reports the address it dialed, whole or
// in part. The cause stays reachable for errors.Is and errors.As.
func hideTarget(target string, err error) error {
	safe := safeTarget(target)
	_, address := cutScheme(target)
	address = strings.TrimLeft(address, "/")
	if safe == target {
		address = "" // the target holds nothing to hide, a dialed URL may
	}
	suppressed := func() error {
		text := hiddenErrorText
		if cause := fixedCause(err); cause != "" {
			text += ": " + cause
		}
		return &hiddenTargetError{text: text, err: err}
	}
	if len(target) > maxRedactedLength || len(err.Error()) > maxRedactedLength {
		return suppressed()
	}
	_, safeAddress := cutScheme(safe)
	safeAddress = strings.TrimLeft(safeAddress, "/")
	unclear := safeAddress == "" || safeAddress == hiddenText
	if unclear {
		safeAddress = hiddenText
	}

	// Go quotes the URL in the text of a url.Error, so each form is also
	// replaced as strconv.Quote writes it.
	quoted := func(form string) string {
		text := strconv.Quote(form)
		return text[1 : len(text)-1]
	}
	hidden := make(map[string]string)
	if address != "" { // an empty key would match everywhere
		hidden[quoted(target)], hidden[quoted(address)] = quoted(safe), quoted(safeAddress)
		hidden[target] = safe
		hidden[address] = safeAddress
	}
	// A url.Error names the URL it dialed, in the spelling of net/url, so that
	// URL is replaced as a whole.
	var dialed *url.Error
	for chain := err; errors.As(chain, &dialed); chain = dialed.Err {
		if _, known := hidden[dialed.URL]; known || dialed.URL == "" || dialed.URL == safe || len(dialed.URL) > maxRedactedLength {
			continue
		}
		scheme, _ := cutScheme(dialed.URL)
		shown := scheme + hiddenText
		// A redirect chooses the path, and may copy a hidden part into it, so
		// only the path the health check itself asks for is shown.
		_, reached := cutScheme(safeTarget(dialed.URL))
		switch {
		case unclear:
		case reached == safeAddress, reached == safeAddress+healthPath:
			shown = scheme + reached
		case strings.HasPrefix(reached, safeAddress+"/"):
			shown = scheme + safeAddress + "/" + hiddenText
		}
		hidden[dialed.URL], hidden[quoted(dialed.URL)] = shown, quoted(shown)
	}

	var secrets []string // each hidden part, spelled as plainSpelling does
	decoded := true      // whether plainSpelling decoded every hidden part
	hideDecoded := func(part string, unescape func(string) (string, error)) {
		plain, unescapeErr := unescape(part)
		if unescapeErr != nil {
			plain = part
		}
		secret, complete := plainSpelling(part)
		decoded = decoded && complete
		if strings.TrimSpace(secret) != "" {
			secrets = append(secrets, secret)
		}
		forms := []string{
			part, plain, url.User(plain).String(), url.QueryEscape(plain),
			(&url.URL{Fragment: plain}).EscapedFragment(),
		}
		// net/url reports an invalid escape as the "%" and up to two more bytes.
		for i := range len(part) {
			if part[i] == '%' {
				forms = append(forms, part[i:min(i+3, len(part))])
			}
		}
		for _, form := range forms {
			for _, text := range []string{form, quoted(form)} {
				if _, known := hidden[text]; !known && text != "" {
					hidden[text] = hiddenText
				}
			}
		}
	}
	hide := func(part string) { hideDecoded(part, url.PathUnescape) }
	// In a query "+" stands for a space, or for itself when the reader decodes
	// it like a path.
	hideQuery := func(part string) {
		hide(part)
		hideDecoded(part, url.QueryUnescape)
	}
	isSeparator := func(r rune) bool { return strings.ContainsRune(":@/?#&", r) }

	// No part of an unclear address is shown, so none may stay in the text.
	if unclear {
		hide(address)
		for _, part := range strings.FieldsFunc(address, isSeparator) {
			hide(part)
		}
	}
	if user := strings.LastIndex(address, "@"); user >= 0 {
		info := address[:user]
		hide(info)
		_, password, _ := strings.Cut(info, ":")
		hide(password)
		for _, part := range strings.FieldsFunc(info, isSeparator) {
			hide(part)
		}
	}
	if query := strings.IndexAny(address, "?#"); query >= 0 {
		hideQuery(address[query+1:])
		for _, part := range strings.FieldsFunc(address[query+1:], isSeparator) {
			hideQuery(part)
			_, value, _ := strings.Cut(part, "=")
			hideQuery(value)
		}
	}

	if !decoded {
		return suppressed()
	}
	text, clean := replaceHidden(err.Error(), hidden, secrets)
	if !clean {
		return suppressed()
	}
	if text == err.Error() {
		return err
	}
	return &hiddenTargetError{text: text, err: err}
}

// fixedCause returns the text of a cause of err that is the same for every
// target and so repeats no part of one, or "" when err has none.
func fixedCause(err error) string {
	for _, cause := range []error{context.DeadlineExceeded, context.Canceled, os.ErrDeadlineExceeded} {
		if errors.Is(err, cause) {
			return cause.Error()
		}
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	return ""
}

// plainSpelling returns text without the escapes of a URL and of a quoted
// string, however often they were applied, so that two spellings of the same
// text compare equal. What is not an escape is kept. complete is false, and
// plain empty, when text has more than maxSpellingLayers layers of escapes.
func plainSpelling(text string) (plain string, complete bool) {
	unquoted := strings.NewReplacer("\\", "", "+", " ")
	text = unquoted.Replace(text)
	// The pass after the last layer finds nothing left to decode.
	for range maxSpellingLayers + 1 {
		next := unquoted.Replace(decodeLayer(text))
		if next == text {
			// An escape may stand for a character that a quoted string escapes.
			quoted := strconv.Quote(text)
			return strings.ReplaceAll(quoted[1:len(quoted)-1], `\`, ""), true
		}
		text = next
	}
	return "", false
}

// decodeLayer decodes the percent escapes of text once.
func decodeLayer(text string) string {
	var plain strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '%' && i+2 < len(text) {
			if value, err := strconv.ParseUint(text[i+1:i+3], 16, 8); err == nil {
				plain.WriteByte(byte(value))
				i += 2
				continue
			}
		}
		plain.WriteByte(text[i])
	}
	return plain.String()
}

// replaceHidden returns text with each key of hidden replaced by its value.
// clean is false when the rest of text may still hold a hidden part: a key
// shorter than minHiddenLength, which cannot be told from a piece of another
// word, or one of secrets in a spelling that is no key of hidden. It is also
// false when plainSpelling cannot decode the text or a key completely.
func replaceHidden(text string, hidden map[string]string, secrets []string) (replaced string, clean bool) {
	// Longest first: strings.NewReplacer takes the first match in this order.
	parts := slices.SortedFunc(maps.Keys(hidden), func(a, b string) int { return len(b) - len(a) })
	var short, pairs, cuts []string
	plainForms := make(map[string]string, len(parts))
	for _, part := range parts {
		if utf8.RuneCountInString(part) < minHiddenLength {
			short = append(short, part)
			continue
		}
		plain, complete := plainSpelling(part)
		if !complete {
			return "", false
		}
		plainForms[part] = plain
		pairs = append(pairs, part, hidden[part])
		cuts = append(cuts, part, "\x00") // keeps the text on both sides apart
	}
	rest := strings.NewReplacer(cuts...).Replace(text)
	if _, complete := plainSpelling(rest); !complete {
		return "", false
	}
	// Only the forms that hold the whole secret are cut before the search for it:
	// one that holds a piece would tear another spelling of the secret apart.
	remains := func(secret string) bool {
		var forms []string
		for _, form := range parts {
			if plain, long := plainForms[form]; long && strings.Contains(plain, secret) {
				forms = append(forms, form, "\x00")
			}
		}
		plain, complete := plainSpelling(strings.NewReplacer(forms...).Replace(text))
		return !complete || strings.Contains(plain, secret)
	}
	slices.Sort(secrets)
	secrets = slices.Compact(secrets)
	if slices.ContainsFunc(short, func(part string) bool { return strings.Contains(rest, part) }) ||
		slices.ContainsFunc(secrets, remains) {
		return "", false
	}
	return strings.NewReplacer(pairs...).Replace(text), true
}

// hiddenTargetError is an error whose text no longer holds the credentials of
// the target.
type hiddenTargetError struct {
	text string
	err  error
}

// Error implements the error interface.
func (e *hiddenTargetError) Error() string { return e.text }

// Unwrap returns the original error, whose own text still holds them.
func (e *hiddenTargetError) Unwrap() error { return e.err }

// validateBackends checks that DefaultBackend and every entry of PIVBackends
// names something. It deliberately does not decide whether the named backend
// exists.
//
// It used to. It checked each name against the registry this binary's build
// tags populate (backend.go), which knows software, tpm2, pkcs11, quantum,
// awskms, gcpkms and azurekv — and, because the shared library is built with no
// build tags at all, in practice knows only software. The xkms daemon on the
// other end additionally serves pkcs8, vault, symmetric, frost and phone, and
// registers backends from its own runtime configuration rather than from this
// binary's tags. So XKMS_PKCS11_DEFAULT_BACKEND=vault failed C_Initialize with
// CKR_GENERAL_ERROR against a daemon with vault working perfectly, and so did
// tpm2, and the operator was told the backend "was not compiled in" by a
// process that does not host backends at all.
//
// The module is a client. Which backends are serviceable is a property of the
// service, discoverable only after connecting — and Validate runs before
// Connect, by design, so that a misconfigured endpoint is refused before any
// dialling happens. A client that adjudicates its server's capabilities from
// its own link-time contents will be wrong in both directions: it rejects
// backends the service has, and it accepts backends the service lacks (a
// tpm2-tagged build with no TPM configured on the daemon). The authoritative
// refusal is the daemon's, arrives naming the backend, and reaches the
// application through FromError's status translation.
//
// The in-process case (the xkey shared library, which injects an embedded
// transport instead of dialling) is not an exception: there the backends come
// from the xkms service singleton's registry, populated from the user's
// configuration at runtime, which this package's build tags likewise do not
// describe.
//
// What remains is the one thing a configuration can be wrong about locally: a
// name that is blank. An empty backend name identifies nothing, and every
// request built from it would ask the service to resolve "".
func (c *Config) validateBackends() error {
	if err := validateBackendName("default_backend", c.DefaultBackend); err != nil {
		return err
	}
	for i, name := range c.PIVBackends {
		if err := validateBackendName(fmt.Sprintf("piv_backends[%d]", i), name); err != nil {
			return err
		}
	}
	return nil
}

// validateBackendName rejects a blank backend name, reporting the
// configuration field it came from so the operator can find it.
func validateBackendName(field, name string) error {
	if strings.TrimSpace(name) != "" {
		return nil
	}
	return &errs.Detail{Err: ErrEmptyBackendName, Detail: field}
}

// validateStorage validates the storage configuration.
func (c *Config) validateStorage() error {
	switch c.StorageType {
	case StorageTypeMemory:
		// Memory storage requires no additional configuration
		return nil
	case StorageTypeFile:
		if c.StoragePath == "" {
			return ErrStoragePathRequired
		}
		return nil
	case StorageTypeRemote:
		// Remote storage needs no local path; it needs a token label to
		// namespace records and a transport (validated by validateTarget).
		if c.TokenLabel == "" {
			return ErrRemoteTokenRequired
		}
		return nil
	case "":
		// Empty storage type defaults to memory
		return nil
	default:
		return &errs.Detail{Err: ErrInvalidStorageType, Detail: c.StorageType}
	}
}

// validateTLS validates the TLS configuration when TLS is enabled.
func (c *Config) validateTLS() error {
	// If mTLS is configured (cert and key provided), validate both are present
	if c.TLS.CertFile != "" || c.TLS.KeyFile != "" {
		if c.TLS.CertFile == "" {
			return ErrMissingTLSCert
		}
		if c.TLS.KeyFile == "" {
			return ErrMissingTLSKey
		}

		// Verify cert file exists
		if _, err := os.Stat(c.TLS.CertFile); os.IsNotExist(err) {
			return &errs.Detail{Err: ErrTLSCertNotFound, Detail: c.TLS.CertFile}
		}

		// Verify key file exists
		if _, err := os.Stat(c.TLS.KeyFile); os.IsNotExist(err) {
			return &errs.Detail{Err: ErrTLSKeyNotFound, Detail: c.TLS.KeyFile}
		}
	}

	// Verify CA file exists if specified
	if c.TLS.CAFile != "" {
		if _, err := os.Stat(c.TLS.CAFile); os.IsNotExist(err) {
			return &errs.Detail{Err: ErrTLSCANotFound, Detail: c.TLS.CAFile}
		}
	}

	return nil
}

// validateTarget validates the gRPC target format.
func validateTarget(target string) error {
	// Unix socket format: unix:///path/to/socket
	if strings.HasPrefix(target, "unix://") {
		path := strings.TrimPrefix(target, "unix://")
		if path == "" {
			return &errs.Detail{Err: ErrInvalidTarget, Detail: "empty socket path"}
		}
		return nil
	}

	// DNS format: dns:///host:port
	if strings.HasPrefix(target, "dns://") {
		addr := strings.TrimPrefix(target, "dns://")
		addr = strings.TrimPrefix(addr, "/")
		if addr == "" {
			return &errs.Detail{Err: ErrInvalidTarget, Detail: "empty DNS address"}
		}
		return nil
	}

	// REST / QUIC formats: rest://host:port, quic://host:port. Both dial a
	// host:port after the scheme, so the address is validated the same way.
	for _, scheme := range []string{"rest://", "quic://"} {
		if strings.HasPrefix(target, scheme) {
			addr := strings.TrimPrefix(target, scheme)
			if _, _, err := net.SplitHostPort(addr); err != nil {
				return &errs.Detail{Err: ErrInvalidTarget, Detail: "invalid host:port after " + scheme}
			}
			return nil
		}
	}

	// MCP is an AI/LLM-oriented transport, not a cryptographic data plane, so a
	// target that names it is refused rather than dialed.
	if strings.HasPrefix(target, "mcp://") {
		return &errs.Detail{Err: ErrMCPTargetNotSupported, Detail: safeTarget(target)}
	}

	// Direct host:port format, including bracketed IPv6 literals such as
	// [::1]:8443. net.SplitHostPort understands the bracket syntax and
	// rejects an unbracketed address with more than one colon as ambiguous.
	if strings.Contains(target, ":") {
		host, portStr, err := net.SplitHostPort(target)
		if err != nil {
			return &errs.Detail{Err: ErrInvalidTarget, Detail: "invalid host:port format"}
		}
		if host == "" {
			return &errs.Detail{Err: ErrInvalidTarget, Detail: "empty host"}
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return &errs.Detail{Err: ErrInvalidTarget, Detail: "invalid port number"}
		}
		return nil
	}

	return &errs.Detail{Err: ErrInvalidTarget, Detail: "unrecognized format"}
}

// LoadFromEnv loads configuration from environment variables.
// Environment variables take precedence over default values.
func LoadFromEnv() *Config {
	cfg := DefaultConfig()

	if target := os.Getenv(EnvTarget); target != "" {
		cfg.Target = target
	}

	if tlsEnabled := os.Getenv(EnvTLSEnabled); tlsEnabled != "" {
		cfg.TLS.Enabled = parseBool(tlsEnabled)
	}

	if tlsCert := os.Getenv(EnvTLSCert); tlsCert != "" {
		cfg.TLS.CertFile = tlsCert
	}

	if tlsKey := os.Getenv(EnvTLSKey); tlsKey != "" {
		cfg.TLS.KeyFile = tlsKey
	}

	if tlsCA := os.Getenv(EnvTLSCA); tlsCA != "" {
		cfg.TLS.CAFile = tlsCA
	}

	if allowInsecure := os.Getenv(EnvAllowInsecureTransport); allowInsecure != "" {
		cfg.AllowInsecureTransport = parseBool(allowInsecure)
	}

	if timeout := os.Getenv(EnvTimeout); timeout != "" {
		if d, err := time.ParseDuration(timeout); err == nil {
			cfg.Timeout = d
		}
	}

	if backend := os.Getenv(EnvDefaultBackend); backend != "" {
		cfg.DefaultBackend = backend
	}

	// Token initialization settings
	if autoInit := os.Getenv(EnvAutoInitToken); autoInit != "" {
		cfg.AutoInitToken = parseBool(autoInit)
	}

	if soPin := os.Getenv(EnvSOPIN); soPin != "" {
		cfg.SOPIN = soPin
	}

	if userPin := os.Getenv(EnvUserPIN); userPin != "" {
		cfg.UserPIN = userPin
	}

	if tokenLabel := os.Getenv(EnvTokenLabel); tokenLabel != "" {
		cfg.TokenLabel = tokenLabel
	}

	// Storage configuration
	if storageType := os.Getenv(EnvStorageType); storageType != "" {
		cfg.StorageType = storageType
	}

	if storagePath := os.Getenv(EnvStoragePath); storagePath != "" {
		cfg.StoragePath = storagePath
	}

	// PIV configuration
	if pivBackends := os.Getenv(EnvPIVBackends); pivBackends != "" {
		cfg.PIVBackends = parsePIVBackends(pivBackends)
	}

	return cfg
}

// checkConfigFilePermissions refuses to load a configuration file that is
// readable by users other than its owner. LoadFromFile's INI format accepts
// so_pin and user_pin in cleartext (see setField), so a group- or
// world-readable config file leaks a credential to every other account on
// the host.
func checkConfigFilePermissions(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return &errs.Detail{Err: ErrConfigFileOpen, Detail: fmt.Sprintf("%v", err)}
	}
	if perm := info.Mode().Perm(); perm&0077 != 0 {
		return &errs.Detail{
			Err:    ErrConfigFilePermissions,
			Detail: fmt.Sprintf("%s has mode %04o, must not be group- or world-readable", path, perm),
		}
	}
	return nil
}

// LoadFromFile loads configuration from an INI-format file.
// File format:
//
//	target = unix:///var/run/xkms/xkms.sock
//	tls_enabled = false
//	tls_cert = /path/to/cert.pem
//	tls_key = /path/to/key.pem
//	tls_ca = /path/to/ca.pem
//	timeout = 30s
//	default_backend = software
//	piv_backends = tpm2,pkcs11
func LoadFromFile(path string) (*Config, error) {
	if err := checkConfigFilePermissions(path); err != nil {
		return nil, err
	}

	// #nosec G304 - Config file path is provided by admin/user
	file, err := os.Open(path)
	if err != nil {
		return nil, &errs.Detail{Err: ErrConfigFileOpen, Detail: fmt.Sprintf("%v", err)}
	}
	defer func() {
		if cerr := file.Close(); cerr != nil {
			slog.Debug("pkcs11/module: failed to close config file", "path", path, "error", cerr)
		}
	}()

	cfg := DefaultConfig()
	scanner := bufio.NewScanner(file)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		// Parse key = value
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			return nil, &errs.Detail{Err: ErrConfigFileParse, Detail: fmt.Sprintf("line %d: invalid format", lineNum)}
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])

		// Remove surrounding quotes if present
		value = trimQuotes(value)

		if err := cfg.setField(key, value); err != nil {
			return nil, &errs.Detail{Err: ErrConfigFileParse, Detail: fmt.Sprintf("line %d: %v", lineNum, err)}
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, &errs.Detail{Err: ErrConfigFileRead, Detail: fmt.Sprintf("%v", err)}
	}

	return cfg, nil
}

// setField sets a configuration field from an INI key-value pair.
func (c *Config) setField(key, value string) error {
	switch strings.ToLower(key) {
	case "target":
		c.Target = value
	case "tls_enabled":
		c.TLS.Enabled = parseBool(value)
	case "tls_cert":
		c.TLS.CertFile = value
	case "tls_key":
		c.TLS.KeyFile = value
	case "tls_ca":
		c.TLS.CAFile = value
	case "allow_insecure_transport":
		c.AllowInsecureTransport = parseBool(value)
	case "timeout":
		d, err := time.ParseDuration(value)
		if err != nil {
			return &errs.Message{Msg: fmt.Sprintf("invalid timeout duration: %v", err)}
		}
		c.Timeout = d
	case "default_backend":
		c.DefaultBackend = value
	case "auto_init_token":
		c.AutoInitToken = parseBool(value)
	case "so_pin":
		c.SOPIN = value
	case "user_pin":
		c.UserPIN = value
	case "token_label":
		c.TokenLabel = value
	case "storage_type":
		c.StorageType = value
	case "storage_path":
		c.StoragePath = value
	case "piv_backends":
		c.PIVBackends = parsePIVBackends(value)
	default:
		// The key is not repeated: in "user_pin: a=b" it holds part of the value.
		return &errs.Message{Msg: "unknown configuration key"}
	}
	return nil
}

// Load loads configuration with the following precedence (highest first):
// 1. Environment variables
// 2. Configuration file (if exists)
// 3. Default values
func Load() (*Config, error) {
	return LoadWithPath(DefaultConfigPath)
}

// LoadWithPath loads configuration from the specified file path,
// with environment variables taking precedence.
func LoadWithPath(path string) (*Config, error) {
	// Start with defaults
	cfg := DefaultConfig()

	// Load from file if it exists. Only a file that is certainly absent means the
	// defaults: any other failed lookup may hide the operator's target, so
	// LoadFromFile reports it.
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		fileCfg, err := LoadFromFile(path)
		if err != nil {
			return nil, err
		}
		cfg = fileCfg
	}

	// Apply environment variable overrides
	applyEnvOverrides(cfg)

	// Set any remaining defaults
	cfg.SetDefaults()

	// Validate the final configuration
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// applyEnvOverrides applies environment variable overrides to the configuration.
func applyEnvOverrides(cfg *Config) {
	if target := os.Getenv(EnvTarget); target != "" {
		cfg.Target = target
	}

	if tlsEnabled := os.Getenv(EnvTLSEnabled); tlsEnabled != "" {
		cfg.TLS.Enabled = parseBool(tlsEnabled)
	}

	if tlsCert := os.Getenv(EnvTLSCert); tlsCert != "" {
		cfg.TLS.CertFile = tlsCert
	}

	if tlsKey := os.Getenv(EnvTLSKey); tlsKey != "" {
		cfg.TLS.KeyFile = tlsKey
	}

	if tlsCA := os.Getenv(EnvTLSCA); tlsCA != "" {
		cfg.TLS.CAFile = tlsCA
	}

	if allowInsecure := os.Getenv(EnvAllowInsecureTransport); allowInsecure != "" {
		cfg.AllowInsecureTransport = parseBool(allowInsecure)
	}

	if timeout := os.Getenv(EnvTimeout); timeout != "" {
		if d, err := time.ParseDuration(timeout); err == nil {
			cfg.Timeout = d
		}
	}

	if backend := os.Getenv(EnvDefaultBackend); backend != "" {
		cfg.DefaultBackend = backend
	}

	// Token initialization settings
	if autoInit := os.Getenv(EnvAutoInitToken); autoInit != "" {
		cfg.AutoInitToken = parseBool(autoInit)
	}

	if soPin := os.Getenv(EnvSOPIN); soPin != "" {
		cfg.SOPIN = soPin
	}

	if userPin := os.Getenv(EnvUserPIN); userPin != "" {
		cfg.UserPIN = userPin
	}

	if tokenLabel := os.Getenv(EnvTokenLabel); tokenLabel != "" {
		cfg.TokenLabel = tokenLabel
	}

	// Storage configuration
	if storageType := os.Getenv(EnvStorageType); storageType != "" {
		cfg.StorageType = storageType
	}

	if storagePath := os.Getenv(EnvStoragePath); storagePath != "" {
		cfg.StoragePath = storagePath
	}

	// PIV configuration
	if pivBackends := os.Getenv(EnvPIVBackends); pivBackends != "" {
		cfg.PIVBackends = parsePIVBackends(pivBackends)
	}
}

// String returns a string representation of the config with sensitive data masked.
func (c *Config) String() string {
	tlsStatus := "disabled"
	if c.TLS.Enabled {
		tlsStatus = "enabled"
	}

	return fmt.Sprintf("PKCS11ModuleConfig{Target: %s, TLS: %s, Timeout: %s, DefaultBackend: %s}",
		safeTarget(c.Target), tlsStatus, c.Timeout, c.DefaultBackend)
}

// parseBool parses a boolean value from a string.
// Accepts: true, false, 1, 0, yes, no (case-insensitive)
func parseBool(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "true", "1", "yes", "on":
		return true
	default:
		return false
	}
}

// trimQuotes removes surrounding single or double quotes from a string.
func trimQuotes(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') ||
			(s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// parsePIVBackends parses a comma-separated list of backend names.
func parsePIVBackends(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	backends := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			backends = append(backends, trimmed)
		}
	}
	return backends
}
