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

//go:build awskms

package awskms

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// credentialSourceName is the origin the AWS SDK records for a credential of
// Config.Credentials.
const credentialSourceName = "go-xkms cloudidentity.Source"

// sourceProvider is the aws.CredentialsProvider over Config.Credentials. It
// holds nothing between calls: caching is the source's, which alone knows when
// a credential was replaced.
type sourceProvider struct {
	source cloudidentity.Source
}

// Retrieve asks the source for the AWS key triple. A credential that could not
// sign a request is an error, so that no request goes out without one.
func (p *sourceProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {
	cred, err := p.source.Credential(ctx, "")
	if err != nil {
		return aws.Credentials{}, &errs.Wrapped{Msg: "failed to get the AWS credential", Err: err}
	}
	if cred == nil {
		return aws.Credentials{}, &errs.Message{Msg: "the credential source returned no AWS credential"}
	}
	defer cred.Zero()

	if cred.Provider != cloudidentity.ProviderAWS {
		return aws.Credentials{}, &errs.Message{Msg: fmt.Sprintf(
			"the credential of account %q is for provider %q, not %q", cred.Account, cred.Provider, cloudidentity.ProviderAWS)}
	}
	if cred.KeyID == "" || len(cred.Secret) == 0 {
		return aws.Credentials{}, &errs.Message{Msg: fmt.Sprintf(
			"the AWS credential of account %q has no access key", cred.Account)}
	}

	return aws.Credentials{
		AccessKeyID:     cred.KeyID,
		SecretAccessKey: string(cred.Secret),
		SessionToken:    string(cred.Token),
		Source:          credentialSourceName,
		CanExpire:       !cred.Expires.IsZero(),
		Expires:         cred.Expires,
	}, nil
}
