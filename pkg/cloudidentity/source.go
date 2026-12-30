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

// Package cloudidentity is the provider-neutral source of a cloud account's
// credential. A cloud key backend, secret backend or DNS-01 provider takes a
// Source and asks it for a credential; it reads none from configuration.
//
// The package imports no provider SDK. The identity of a machine
// (NewInstanceSource) is read as the provider's own page describes it:
//
//   - AWS: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-security-credentials.html
//   - GCP: https://cloud.google.com/compute/docs/access/authenticate-workloads
//   - Azure: https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-use-vm-token
package cloudidentity

import (
	"bytes"
	"context"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Provider names the cloud provider a credential is for.
type Provider string

// The providers a credential source serves.
const (
	ProviderAWS        Provider = "aws"
	ProviderGCP        Provider = "gcp"
	ProviderAzure      Provider = "azure"
	ProviderCloudflare Provider = "cloudflare"
)

// Credential authenticates requests to one cloud account: an AWS key triple
// (KeyID, Secret and the session token in Token), or a bearer token in Token.
//
// Secret and Token print redacted and are left out of the JSON encoding.
type Credential struct {
	// Provider is the provider that accepts the credential.
	Provider Provider

	// Account names the cloud account the credential authenticates to.
	Account string

	// KeyID is the AWS access key ID; empty for a bearer token.
	KeyID string

	// Secret is the AWS secret access key; empty for a bearer token.
	Secret types.SecretBytes `json:"-"`

	// Token is the AWS session token, or the bearer token.
	Token types.SecretBytes `json:"-"`

	// Expires is when the provider stops accepting the credential. Zero
	// means the source knows no expiry.
	Expires time.Time
}

// Zero wipes the credential's secret material. What names the credential
// (the provider, the account, the key ID and the expiry) stays.
func (c *Credential) Zero() {
	if c == nil {
		return
	}
	c.Secret.Wipe()
	c.Token.Wipe()
}

// clone returns a copy that shares no secret memory with c.
func (c *Credential) clone() *Credential {
	out := *c
	out.Secret = bytes.Clone(c.Secret)
	out.Token = bytes.Clone(c.Token)
	return &out
}

// usable reports whether the provider still accepts the credential for
// longer than margin from now.
func (c *Credential) usable(margin time.Duration) bool {
	return c.Expires.IsZero() || time.Until(c.Expires) > margin
}

// Source supplies the credential of one cloud account.
type Source interface {
	// Credential returns a credential for scope, the provider's name for what
	// a bearer token may reach; an AWS source ignores it. The caller owns the
	// returned credential and calls Zero once it is done with it. A provider
	// that refuses the exchange is reported as an *AuthError.
	//
	// It is safe for concurrent use.
	Credential(ctx context.Context, scope string) (*Credential, error)
}
