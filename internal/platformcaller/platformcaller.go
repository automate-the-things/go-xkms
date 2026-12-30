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

// Package platformcaller opens an in-process client that calls the key
// service for the platform. The key service refuses a context with no
// identity (#2664); a host that owns the in-process service and acts for the
// platform -- xkmsctl's embedded transport, the offline PKCS#11 module and
// the sign server -- binds an explicit system-tenant identity through this
// package, and keeps an identity already on a call's context.
//
// Only this repository's own code can import this package, and the embedded
// transport exports no way to give it a default caller, so an outside module
// cannot open a client that calls as the platform by default. That is not a
// barrier: auth.WithIdentity is exported, so any code linked into a process
// that holds the service can bind a system-tenant identity on a call's
// context. Keeping the platform hosts on this one constructor makes them easy
// to find and review; it does not stop other code in the same process.
package platformcaller

import (
	"errors"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/internal/platformcaller/defaultcaller"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// errEmptySubject is returned when the caller is given no subject.
var errEmptySubject = errors.New("platform caller subject is required")

// Identity returns the system-tenant identity subject calls the key service
// as.
func Identity(subject string) *auth.Identity {
	return &auth.Identity{Subject: subject, TenantID: qrdbsdk.SystemTenantID}
}

// NewEmbedded opens an embedded client over service whose calls run as the
// system-tenant identity subject when a call's context carries none. An
// identity already on the context is kept.
func NewEmbedded(service embedded.XKMSServicer, subject string) (transport.Client, error) {
	if subject == "" {
		return nil, errEmptySubject
	}
	if service == nil {
		return nil, embedded.ErrNilService
	}
	client, err := embedded.New(service)
	if err != nil {
		return nil, err
	}
	if err := defaultcaller.Bind(client, Identity(subject)); err != nil {
		return nil, err
	}
	return client, nil
}
