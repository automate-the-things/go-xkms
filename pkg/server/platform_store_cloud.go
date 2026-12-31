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

//go:build awskms || gcpkms || azurekv

package server

import (
	"context"
	"fmt"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// The two origins of a cloud platform sealer's credential, replaced in tests.
var (
	newPlatformInstanceSource = cloudidentity.NewInstanceSource
	readPlatformPreseal       = (*presealReader).read
)

// platformSealerSource returns the credential source that setting, the
// credential_source of strategy id's backends section, names for provider. The
// platform store opens before the credential service, so the source is the
// identity the provider gives the machine or a secret of the pre-barrier
// store, the same one the node seal of that section takes. There is no
// default: any other value stops the start.
func (s *Server) platformSealerSource(id seal.StrategyID, provider cloudidentity.Provider, setting string) (cloudidentity.Source, error) {
	const instance, presealed = "instance", "preseal"
	section := "backends." + string(id)
	switch setting {
	case instance:
		return newPlatformInstanceSource(provider, section)
	case presealed:
		return cloudidentity.NewStoreSource(&platformPresealReader{store: s.presealReader(), strategy: string(id)},
			provider, section, "platform/"+string(id)+"-credential")
	default:
		return nil, &ErrPlatformStoreStrategyUnavailable{
			Strategy: string(id),
			Reason:   fmt.Sprintf("%s.credential_source must be %q or %q, got %q", section, instance, presealed, setting),
		}
	}
}

// platformPresealReader reads a cloud platform sealer's credential from the
// pre-barrier store, which it opens for each read and keeps nothing of
// (presealReader).
type platformPresealReader struct {
	store    *presealReader
	strategy string
}

// RetrieveCredentialBuffer implements cloudidentity.CredentialReader.
func (r *platformPresealReader) RetrieveCredentialBuffer(ctx context.Context, name string) (*secure.Buffer, error) {
	secret, err := readPlatformPreseal(r.store, ctx, name)
	defer secure.Wipe(secret)
	if err != nil {
		return nil, &ErrPlatformStoreStrategyUnavailable{
			Strategy: r.strategy,
			Reason:   "releasing " + strconv.Quote(name) + " from the pre-barrier secret store",
			Err:      err,
		}
	}
	return secure.NewBufferFromBytes(secret)
}
