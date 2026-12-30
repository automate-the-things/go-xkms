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

//go:build azurekv

package azurekv

import (
	"context"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// tokenCredential is the azcore.TokenCredential over Config.Credentials. The
// SDK keeps a token until shortly before it expires, and asks again for each
// request when the token has no expiry.
type tokenCredential struct {
	source cloudidentity.Source
}

// GetToken asks the source for a bearer token of the scope Key Vault named in
// its challenge.
func (c *tokenCredential) GetToken(ctx context.Context, options policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if len(options.Scopes) != 1 {
		return azcore.AccessToken{}, &errs.Message{Msg: fmt.Sprintf(
			"an Azure token is for one scope, got %d", len(options.Scopes))}
	}

	cred, err := c.source.Credential(ctx, options.Scopes[0])
	if err != nil {
		return azcore.AccessToken{}, &errs.Wrapped{Msg: "failed to get the Azure credential", Err: err}
	}
	if cred == nil {
		return azcore.AccessToken{}, &errs.Message{Msg: "the credential source returned no Azure credential"}
	}
	defer cred.Zero()

	if cred.Provider != cloudidentity.ProviderAzure {
		return azcore.AccessToken{}, &errs.Message{Msg: fmt.Sprintf(
			"the credential of account %q is for provider %q, not %q", cred.Account, cred.Provider, cloudidentity.ProviderAzure)}
	}
	if len(cred.Token) == 0 {
		return azcore.AccessToken{}, &errs.Message{Msg: fmt.Sprintf(
			"the Azure credential of account %q has no token", cred.Account)}
	}

	return azcore.AccessToken{Token: string(cred.Token), ExpiresOn: cred.Expires}, nil
}
