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

package client

import "time"

// ACMEConfig is the top-level ACME configuration that contains both
// server and client configurations. This maps to the "acme:" YAML section.
type ACMEConfig struct {
	// Server contains ACME server configuration
	Server *ACMEServerConfig `yaml:"server" json:"server" mapstructure:"server"`

	// Client contains ACME client configuration
	Client *ACMEClientConfig `yaml:"client" json:"client" mapstructure:"client"`
}

// ACMEServerConfig contains ACME server configuration.
type ACMEServerConfig struct {
	// DirectoryURL is the ACME directory endpoint
	DirectoryURL string `yaml:"directory" json:"directory" mapstructure:"directory"`

	// TermsOfService is the path to the terms of service
	TermsOfService string `yaml:"terms-of-service" json:"terms_of_service" mapstructure:"terms-of-service"`

	// Challenges is the list of supported challenge types
	Challenges []string `yaml:"challenges" json:"challenges" mapstructure:"challenges"`
}

// ACMEClientConfig contains configuration for the ACME client.
type ACMEClientConfig struct {
	// DirectoryURL is the ACME directory endpoint
	DirectoryURL string `yaml:"directory" json:"directory" mapstructure:"directory"`

	// Timeout for HTTP requests
	Timeout time.Duration `yaml:"timeout" json:"timeout" mapstructure:"timeout"`

	// SystemCertPool controls whether to include the OS system certificate pool.
	// If true, the client uses x509.SystemCertPool() as the base, then adds
	// any TrustedRoots and/or fetched CA bundles on top.
	// If false, the client uses an empty pool with only explicitly provided
	// TrustedRoots and/or fetched CA bundles (for isolated/private CA environments).
	SystemCertPool bool `yaml:"system-cert-pool" json:"system_cert_pool" mapstructure:"system-cert-pool"`

	// RequireHTTPS refuses a directory URL, request or redirect that is not
	// https, so the trusted roots always authenticate the server.
	RequireHTTPS bool `yaml:"require-https" json:"require_https" mapstructure:"require-https"`

	// RequestServerBundle indicates whether to request the server's CA bundle
	RequestServerBundle bool `yaml:"request-server-bundle" json:"request_server_bundle" mapstructure:"request-server-bundle"`

	// TrustedRoots contains PEM-encoded trusted root CA certificates
	TrustedRoots []string `yaml:"trusted-roots" json:"trusted_roots" mapstructure:"trusted-roots"`

	// RetryAttempts specifies the number of retry attempts for failed requests
	RetryAttempts int `yaml:"retry-attempts" json:"retry_attempts" mapstructure:"retry-attempts"`

	// RetryDelay specifies the delay between retry attempts
	RetryDelay time.Duration `yaml:"retry-delay" json:"retry_delay" mapstructure:"retry-delay"`

	// MaxRetryDelay specifies the maximum delay for exponential backoff
	MaxRetryDelay time.Duration `yaml:"max-retry-delay" json:"max_retry_delay" mapstructure:"max-retry-delay"`
}

// ACMECrossSignConfig contains cross-signing configuration.
type ACMECrossSignConfig struct {
	// DirectoryURL is the ACME directory endpoint of the cross-signing CA
	DirectoryURL string `yaml:"directory" json:"directory" mapstructure:"directory"`

	// ChallengeType is the challenge type for cross-signing
	ChallengeType string `yaml:"challenge" json:"challenge" mapstructure:"challenge"`

	// TrustedRoots contains PEM-encoded trusted root CA certificates
	TrustedRoots []string `yaml:"trusted-roots" json:"trusted_roots" mapstructure:"trusted-roots"`

	// RequestServerBundle indicates whether to request the server's CA bundle
	RequestServerBundle bool `yaml:"request-server-bundle" json:"request_server_bundle" mapstructure:"request-server-bundle"`
}

// ToConfig returns the settings as the Config the ACME client takes. The
// conversion compiles only while both types have the same fields, so a setting
// added to Config cannot be dropped here.
func (c *ACMEClientConfig) ToConfig() *Config {
	config := Config(*c)
	return &config
}
