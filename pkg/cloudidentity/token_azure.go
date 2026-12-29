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

package cloudidentity

import (
	"context"
	"net/url"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// azureLoginURL is the Microsoft Entra authority of the public cloud.
const azureLoginURL = "https://login.microsoftonline.com/"

// azureToken trades the stored client secret for an access token with the
// client credentials grant (RFC 6749, section 4.4).
func (s *storeSource) azureToken(ctx context.Context, scope string) (*Credential, error) {
	if err := s.requireScope(scope); err != nil {
		return nil, err
	}
	var key struct {
		TenantID     string            `json:"tenant_id"`
		ClientID     string            `json:"client_id"`
		ClientSecret types.SecretBytes `json:"client_secret"`
	}
	defer key.ClientSecret.Wipe()
	if err := s.read(ctx, &key); err != nil {
		return nil, err
	}
	if key.TenantID == "" || key.ClientID == "" || len(key.ClientSecret) == 0 {
		return nil, s.malformed("tenant_id, client_id and client_secret are required")
	}
	return s.requestToken(ctx, azureLoginURL+url.PathEscape(key.TenantID)+"/oauth2/v2.0/token", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {key.ClientID},
		"client_secret": {string(key.ClientSecret)},
		"scope":         {scope},
	})
}
