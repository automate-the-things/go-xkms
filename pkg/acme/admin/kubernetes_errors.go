// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package admin

import (
	"errors"
	"strings"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// invalidInputPrefix begins the text of every refusal of malformed input
// (wrapInputError).
const invalidInputPrefix = "admin: invalid input - "

// kubernetesClusterRefusals lists the refusals of a Kubernetes cluster CA
// operation. Their text holds nothing but what the caller may read.
var kubernetesClusterRefusals = []error{
	ErrKubernetesNotBuiltIn,
	ErrKubernetesClusterExists,
	ErrKubernetesClusterNotFound,
	ErrKubernetesClusterInterrupted,
	ErrKubernetesKeyAlgorithmNotAllowed,
	ErrTenantRootCANotFound,
	ErrTenantNotFound,
	ErrTenantCAKeysNotConfigured,
	ErrIssuerPolicyNotConfigured,
}

// KubernetesClusterRefusal returns the refusal err carries, for a transport
// to answer with its text: one of the errors above, or the
// *caerrors.TrustedCAError of malformed input. It returns nil for any other
// error, a storage or key backend failure for example, whose text stays on
// the server.
func KubernetesClusterRefusal(err error) error {
	for _, refusal := range kubernetesClusterRefusals {
		if errors.Is(err, refusal) {
			return refusal
		}
	}
	var malformed *caerrors.TrustedCAError
	if errors.As(err, &malformed) && malformed.Type == caerrors.Malformed {
		return malformed
	}
	return nil
}

// KubernetesClusterErrorFromMessage returns the refusal whose text is msg, as
// a problem detail, a gRPC status message or MCP error data carries it, or nil
// when msg is no refusal of a Kubernetes cluster CA operation.
func KubernetesClusterErrorFromMessage(msg string) error {
	for _, refusal := range kubernetesClusterRefusals {
		if msg == refusal.Error() {
			return refusal
		}
	}
	// REST answers a missing and a foreign tenant with one text of its own.
	if msg == tenantNotFoundDetail {
		return ErrTenantNotFound
	}
	if strings.HasPrefix(msg, invalidInputPrefix) {
		return caerrors.MalformedError("%s", msg)
	}
	return nil
}

// IsKubernetesClusterUnserved reports whether err says that this server makes
// no Kubernetes cluster CAs at all: it was built without them, or runs
// without a key store or an issuer policy for new CAs.
func IsKubernetesClusterUnserved(err error) bool {
	return errors.Is(err, ErrKubernetesNotBuiltIn) ||
		errors.Is(err, ErrTenantCAKeysNotConfigured) ||
		errors.Is(err, ErrIssuerPolicyNotConfigured)
}
