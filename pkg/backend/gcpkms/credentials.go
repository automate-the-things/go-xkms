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

//go:build gcpkms

package gcpkms

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

const (
	// tokenScope is the OAuth scope of a Cloud KMS bearer token.
	tokenScope = "https://www.googleapis.com/auth/cloudkms"

	// tokenTimeout bounds one request to the credential source. An
	// oauth2.TokenSource gets no context, so the deadline of the KMS call that
	// needs the token does not reach the source.
	tokenTimeout = time.Minute
)

// tokenSource is the oauth2.TokenSource over Config.Credentials. It holds
// nothing between calls: caching is the source's.
type tokenSource struct {
	source  cloudidentity.Source
	timeout time.Duration
}

// Token asks the source for a bearer token. Every failure is a *tokenError.
func (s *tokenSource) Token() (*oauth2.Token, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	cred, err := s.source.Credential(ctx, tokenScope)
	if err != nil {
		return nil, &tokenError{err: &errs.Wrapped{Msg: "failed to get the GCP credential", Err: err}}
	}
	if cred == nil {
		return nil, &tokenError{err: &errs.Message{Msg: "the credential source returned no GCP credential"}}
	}
	defer cred.Zero()

	if cred.Provider != cloudidentity.ProviderGCP {
		return nil, &tokenError{err: &errs.Message{Msg: fmt.Sprintf(
			"the credential of account %q is for provider %q, not %q", cred.Account, cred.Provider, cloudidentity.ProviderGCP)}}
	}
	if len(cred.Token) == 0 {
		return nil, &tokenError{err: &errs.Message{Msg: fmt.Sprintf(
			"the GCP credential of account %q has no token", cred.Account)}}
	}

	return &oauth2.Token{
		AccessToken: string(cred.Token),
		TokenType:   "Bearer",
		Expiry:      cred.Expires,
	}, nil
}

// tokenError carries a credential failure through the Google client. gRPC
// keeps an error that has a status and turns any other into text, and the
// client's auth library replaces an error that unwraps to an
// *oauth2.RetrieveError with its own; either would lose the
// *cloudidentity.AuthError that names the account.
type tokenError struct {
	err error
}

func (e *tokenError) Error() string { return e.err.Error() }

// GRPCStatus reports the failed call as unauthenticated.
func (e *tokenError) GRPCStatus() *status.Status {
	return status.New(codes.Unauthenticated, e.err.Error())
}

// Is matches what the credential failure matches.
func (e *tokenError) Is(target error) bool { return errors.Is(e.err, target) }

// As finds what the credential failure wraps, except an *oauth2.RetrieveError.
// There is no Unwrap, which would show it.
func (e *tokenError) As(target any) bool {
	if _, ok := target.(**oauth2.RetrieveError); ok {
		return false
	}
	return errors.As(e.err, target)
}
