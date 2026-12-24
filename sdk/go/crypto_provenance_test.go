// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/grpc"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/mcp"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/quic"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/rest"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/unix"
)

// trustMockClients lets a test's mock client stand in for an SDK network
// transport, so the test can check how the store the server reports reaches
// KMSKey. It must not run in a parallel test.
func trustMockClients(t *testing.T) {
	t.Helper()
	prev := serverTransport
	serverTransport = func(Client) bool { return true }
	t.Cleanup(func() { serverTransport = prev })
}

// TestXKMSSigner_CallerClientClaimingTPMIsRefused proves a caller-written
// client cannot make an in-memory key pass as a TPM key: its GetBackend
// reports a TPM store and its Sign uses a software key, and the signer's
// KMSKey names StoreUnknown, so the image signer refuses it.
func TestXKMSSigner_CallerClientClaimingTPMIsRefused(t *testing.T) {
	pubPEM, priv := generateTestPublicKeyPEM(t)
	client := &mockCryptoClient{
		getKeyFn: func(_ context.Context, _, _ string) (*transport.GetKeyResponse, error) {
			return &transport.GetKeyResponse{PublicKeyPEM: pubPEM}, nil
		},
		getBackendFn: func(_ context.Context, _ string) (*transport.BackendInfo, error) {
			return &transport.BackendInfo{ID: "hsm", Type: "tpm2"}, nil
		},
		signFn: func(_ context.Context, req *transport.SignRequest) (*transport.SignResponse, error) {
			sig, err := priv.Sign(rand.Reader, req.Data, nil)
			return &transport.SignResponse{Signature: sig}, err
		},
	}
	signer, err := NewXKMSSigner(client, "hsm", "release")
	if err != nil {
		t.Fatalf("NewXKMSSigner() error: %v", err)
	}
	if got := signer.KMSKey().Store(); got != types.StoreUnknown {
		t.Fatalf("KMSKey().Store() = %q for a caller-written client, want %q", got, types.StoreUnknown)
	}
	if _, err := NewImageSigner(&ImageSignerConfig{Signer: signer}); !errors.Is(err, ErrImageSoftwareKey) {
		t.Fatalf("NewImageSigner() error = %v, want ErrImageSoftwareKey", err)
	}
}

// wrappedTransport is a caller type that embeds an SDK transport, so it
// could override GetBackend or Sign while looking like the transport.
type wrappedTransport struct{ *grpc.Transport }

// TestServerTransport_MatchesOnlyTheSDKTransports proves only the SDK's own
// network transports count as a server's statement of the key store: a
// caller-written client and a wrapper around a transport do not.
func TestServerTransport_MatchesOnlyTheSDKTransports(t *testing.T) {
	for name, c := range map[string]Client{
		"grpc": &grpc.Transport{},
		"rest": &rest.Transport{},
		"unix": &unix.Transport{},
		"quic": &quic.Transport{},
		"mcp":  &mcp.Transport{},
	} {
		if !serverTransport(c) {
			t.Errorf("serverTransport(%s) = false, want true", name)
		}
	}
	for name, c := range map[string]Client{
		"caller-written client": &mockCryptoClient{},
		"wrapped transport":     wrappedTransport{&grpc.Transport{}},
		"nil":                   nil,
	} {
		if serverTransport(c) {
			t.Errorf("serverTransport(%s) = true, want false", name)
		}
	}
}

// callerServicer is a caller-supplied servicer: it wraps go-xkms's service
// and could override GetBackend or Sign.
type callerServicer struct{ XKMSServicer }

// TestServerTransport_EmbeddedOnlyOverTheXKMSService proves the embedded
// transport counts as a server's statement of the key store over go-xkms's
// own service and not over a caller-supplied servicer.
func TestServerTransport_EmbeddedOnlyOverTheXKMSService(t *testing.T) {
	defer Reset()
	svc, err := NewEmbeddedService(EmbeddedServiceConfig{KeyDir: t.TempDir(), BackendName: "hsm"})
	if err != nil {
		t.Fatalf("NewEmbeddedService() error: %v", err)
	}
	own, err := NewEmbedded(svc)
	if err != nil {
		t.Fatalf("NewEmbedded() error: %v", err)
	}
	if !serverTransport(own) {
		t.Error("serverTransport(embedded over the xkms service) = false, want true")
	}
	wrapped, err := NewEmbedded(callerServicer{svc})
	if err != nil {
		t.Fatalf("NewEmbedded(caller servicer) error: %v", err)
	}
	if serverTransport(wrapped) {
		t.Error("serverTransport(embedded over a caller servicer) = true, want false")
	}
}
