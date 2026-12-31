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

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// phoneTypedBackend reports itself as a phone whose RSA keys sign with
// scheme.
type phoneTypedBackend struct {
	Backend
	scheme x509.SignatureAlgorithm
}

type phoneTypedProvider struct{ types.KeyProvider }

func (phoneTypedProvider) Type() types.BackendType { return types.BackendTypePhone }

func (b *phoneTypedBackend) KeyProvider() types.KeyProvider {
	return phoneTypedProvider{b.Backend.KeyProvider()}
}

func (b *phoneTypedBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	listed, err := b.Backend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	keys := make([]*types.KeyAttributes, 0, len(listed))
	for _, attrs := range listed {
		if attrs.KeyAlgorithm == x509.RSA {
			key := *attrs
			key.SignatureAlgorithm = b.scheme
			attrs = &key
		}
		keys = append(keys, attrs)
	}
	return keys, nil
}

// TestSign_PhoneSchemeChangeBeforeAdmissionSpendsNoUse checks that the options
// are checked again on the version that is admitted: a key that comes to sign
// with another scheme after Sign's first check refuses the request before its
// one use is counted.
func TestSign_PhoneSchemeChangeBeforeAdmissionSpendsNoUse(t *testing.T) {
	svc, _ := policyKVService(t)
	ctx := ctxFor("")
	genKey(t, svc, "", "signer", "rsa", 0)
	phone := &phoneTypedBackend{Backend: svc.backends["software"], scheme: x509.SHA256WithRSA}
	svc.backends["software"] = phone
	signWithPadding := func(padding string) error {
		_, err := svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("message"), Padding: padding})
		return err
	}
	require.NoError(t, signWithPadding(""))
	_, err := svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{Backend: "software", KeyID: "signer", Policy: &transport.KeyPolicy{MaxUsageCount: 1}})
	require.NoError(t, err)

	held := false
	testHookSignBeforeAdmit = func() {
		testHookSignBeforeAdmit = nil
		held = true
		phone.scheme = x509.SHA384WithRSAPSS
		rotate(t, svc, "", "signer")
	}
	t.Cleanup(func() { testHookSignBeforeAdmit = nil })
	require.ErrorIs(t, signWithPadding(""), backend.ErrInvalidAlgorithm)
	assert.True(t, held, "Sign refused the request before the scheme changed")

	require.NoError(t, signWithPadding("pss"), "the refused request spent the key's one use")
	require.Error(t, signWithPadding("pss"), "the one use is spent")
}
