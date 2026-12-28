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

package xkms

import "github.com/jeremyhahn/go-xkms/pkg/cloudidentity"

// Cloud credential sources, re-exported so a host supplies or consumes a cloud
// account's credential without a provider SDK type.
type (
	// CredentialSource supplies the credential of one cloud account.
	CredentialSource = cloudidentity.Source

	// CloudCredential authenticates requests to one cloud account: an AWS key
	// triple or a bearer token. Its owner calls Zero when done with it.
	CloudCredential = cloudidentity.Credential

	// CloudProvider names the cloud provider a credential is for: "aws",
	// "gcp", "azure" or "cloudflare".
	CloudProvider = cloudidentity.Provider

	// CloudAuthError reports that a provider refused to authenticate a cloud
	// account, and names the account.
	CloudAuthError = cloudidentity.AuthError
)

var (
	// ErrCloudAuthentication matches every *CloudAuthError.
	ErrCloudAuthentication = cloudidentity.ErrAuthentication

	// ErrNoCredentialSource reports that no credential source is configured.
	ErrNoCredentialSource = cloudidentity.ErrNoSource
)

// FederationConfig describes how one cloud account gets its credentials by its
// provider's federation.
type FederationConfig = cloudidentity.FederationConfig

// NewFederationCredentialSource returns a CredentialSource that exchanges the
// X.509 identity of a cloud account for a short-lived credential of AWS, GCP
// or Azure, and exchanges again before it expires. A refusal by the provider
// is a *CloudAuthError.
func NewFederationCredentialSource(cfg FederationConfig) (CredentialSource, error) {
	return cloudidentity.NewFederationSource(cfg)
}
