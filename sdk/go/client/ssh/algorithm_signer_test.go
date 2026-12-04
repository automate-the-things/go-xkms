// Copyright (c) 2026 Jeremy Hahn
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

package ssh_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	gossh "golang.org/x/crypto/ssh"
	googlegrpc "google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// sha2OnlyAlgorithms is the client-auth set an OpenSSH server without ssh-rsa accepts.
var sha2OnlyAlgorithms = []string{gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSASHA512}

// fipsSSHConfig pins the handshake to FIPS-approved primitives so the test runs in every mode.
func fipsSSHConfig() gossh.Config {
	return gossh.Config{
		KeyExchanges: []string{gossh.KeyExchangeECDHP256},
		Ciphers:      []string{gossh.CipherAES128GCM},
		MACs:         []string{gossh.HMACSHA256},
	}
}

// startSHA2OnlyServer runs an in-process x/crypto/ssh server that accepts only
// userKey, offered with one of the given algorithms; it returns the address and
// the host key.
func startSHA2OnlyServer(t *testing.T, userKey gossh.PublicKey, algorithms []string) (string, gossh.PublicKey) {
	t.Helper()
	hostPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	hostSigner, err := gossh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	cfg := &gossh.ServerConfig{
		Config:                  fipsSSHConfig(),
		PublicKeyAuthAlgorithms: algorithms,
		PublicKeyCallback: func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if bytes.Equal(key.Marshal(), userKey.Marshal()) {
				return &gossh.Permissions{}, nil
			}
			return nil, errors.New("unknown public key")
		},
	}
	cfg.AddHostKey(hostSigner)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = lis.Close() })
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				sc, chans, reqs, err := gossh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go gossh.DiscardRequests(reqs)
				for nc := range chans {
					_ = nc.Reject(gossh.Prohibited, "no channels")
				}
				_ = sc.Close()
			}(conn)
		}
	}()
	return lis.Addr().String(), hostSigner.PublicKey()
}

// remoteSignerClients returns one client per remote transport, each backed by
// a server that signs with the embedded keystore.
func remoteSignerClients(t *testing.T) map[string]sdkssh.Client {
	t.Helper()
	_, rc, cleanup := newRESTFixture(t)
	t.Cleanup(cleanup)
	return map[string]sdkssh.Client{
		"rest":     rc,
		"grpc":     newGRPCSSHFixture(t),
		"mcp":      newMCPSSHFixture(t),
		"quic":     newQUICSSHFixture(t),
		"embedded": newClient(t),
	}
}

// newQUICSSHFixture serves the REST SSH handlers over HTTP/3 and returns a QUIC client to them.
func newQUICSSHFixture(t *testing.T) sdkssh.Client {
	t.Helper()
	embedded := newClient(t)
	handlers, err := rest.NewSSHHandlers(embedded, nil)
	if err != nil {
		t.Fatalf("NewSSHHandlers: %v", err)
	}
	r := chi.NewRouter()
	handlers.Register(r)
	serverTLS, clientTLS := newLoopbackTLS(t)
	baseURL := startHTTP3(t, serverTLS, r)
	client, err := sdkssh.NewQUIC(sdkssh.QUICOptions{BaseURL: baseURL, TLSConfig: clientTLS})
	if err != nil {
		t.Fatalf("NewQUIC: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestRemoteSigners_RSAAuthenticatesToSHA2OnlyServer asserts each remote
// signer is an ssh.AlgorithmSigner whose RSA key signs with the requested
// SHA-2 algorithm and authenticates to a server that refuses ssh-rsa.
func TestRemoteSigners_RSAAuthenticatesToSHA2OnlyServer(t *testing.T) {
	for transport, client := range remoteSignerClients(t) {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			genned, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
				Scope: "user", Owner: "alice", Name: "rsa-" + transport, Algorithm: "rsa", RSABits: 2048,
			})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			signer, err := client.Keys().Signer(ctx, sdkssh.GetKeyRequest{
				Scope: "user", Owner: "alice", Name: genned.Name,
			})
			if err != nil {
				t.Fatalf("Signer: %v", err)
			}
			algSigner, ok := signer.(gossh.AlgorithmSigner)
			if !ok {
				t.Fatalf("%s signer %T does not implement ssh.AlgorithmSigner", transport, signer)
			}

			data := []byte("session-identifier")
			for _, alg := range sha2OnlyAlgorithms {
				sig, err := algSigner.SignWithAlgorithm(rand.Reader, data, alg)
				if err != nil {
					t.Fatalf("SignWithAlgorithm(%s): %v", alg, err)
				}
				if sig.Format != alg {
					t.Errorf("SignWithAlgorithm(%s) format = %q", alg, sig.Format)
				}
				if err := signer.PublicKey().Verify(data, sig); err != nil {
					t.Errorf("SignWithAlgorithm(%s) does not verify: %v", alg, err)
				}

				addr, hostKey := startSHA2OnlyServer(t, signer.PublicKey(), []string{alg})
				conn, err := gossh.Dial("tcp", addr, &gossh.ClientConfig{
					Config:          fipsSSHConfig(),
					User:            "alice",
					Auth:            []gossh.AuthMethod{gossh.PublicKeys(signer)},
					HostKeyCallback: gossh.FixedHostKey(hostKey),
					Timeout:         10 * time.Second,
				})
				if err != nil {
					t.Fatalf("auth with %s to a SHA-2-only server: %v", alg, err)
				}
				_ = conn.Close()
			}
		})
	}
}

// TestRemoteSigners_UnusableAlgorithmIsTypedError asserts an algorithm the
// key cannot sign with is refused with a typed error, never a default-algorithm signature.
func TestRemoteSigners_UnusableAlgorithmIsTypedError(t *testing.T) {
	for transport, client := range remoteSignerClients(t) {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			genned, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
				Scope: "user", Owner: "alice", Name: "rsa-" + transport, Algorithm: "rsa", RSABits: 2048,
			})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			signer, err := client.Keys().Signer(ctx, sdkssh.GetKeyRequest{
				Scope: "user", Owner: "alice", Name: genned.Name,
			})
			if err != nil {
				t.Fatalf("Signer: %v", err)
			}
			algSigner, ok := signer.(gossh.AlgorithmSigner)
			if !ok {
				t.Fatalf("%s signer %T does not implement ssh.AlgorithmSigner", transport, signer)
			}
			sig, err := algSigner.SignWithAlgorithm(rand.Reader, []byte("data"), gossh.KeyAlgoED25519)
			if sig != nil {
				t.Errorf("unusable algorithm returned a signature with format %q", sig.Format)
			}
			var unsupported *sdkssh.UnsupportedSignatureAlgorithmError
			if !errors.As(err, &unsupported) {
				t.Fatalf("expected *UnsupportedSignatureAlgorithmError, got %T: %v", err, err)
			}
			if unsupported.Algorithm != gossh.KeyAlgoED25519 {
				t.Errorf("error algorithm = %q", unsupported.Algorithm)
			}
		})
	}
}

func TestRemoteSigners_Ed25519RefusesRSASHA2(t *testing.T) {
	for transport, client := range remoteSignerClients(t) {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			genned, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
				Scope: "user", Owner: "alice", Name: "ed25519-" + transport, Algorithm: "ed25519",
			})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			signer, err := client.Keys().Signer(ctx, sdkssh.GetKeyRequest{
				Scope: "user", Owner: "alice", Name: genned.Name,
			})
			if err != nil {
				t.Fatalf("Signer: %v", err)
			}
			algSigner, ok := signer.(gossh.AlgorithmSigner)
			if !ok {
				t.Fatalf("%s signer %T does not implement ssh.AlgorithmSigner", transport, signer)
			}
			data := []byte("data")
			sig, err := algSigner.SignWithAlgorithm(rand.Reader, data, gossh.KeyAlgoED25519)
			if err != nil {
				t.Fatalf("SignWithAlgorithm(%s): %v", gossh.KeyAlgoED25519, err)
			}
			if sig.Format != gossh.KeyAlgoED25519 {
				t.Errorf("format = %q", sig.Format)
			}
			if err := signer.PublicKey().Verify(data, sig); err != nil {
				t.Errorf("signature does not verify: %v", err)
			}
			sig, err = algSigner.SignWithAlgorithm(rand.Reader, data, gossh.KeyAlgoRSASHA256)
			if sig != nil {
				t.Errorf("unusable algorithm returned a signature with format %q", sig.Format)
			}
			var unsupported *sdkssh.UnsupportedSignatureAlgorithmError
			if !errors.As(err, &unsupported) {
				t.Fatalf("expected *UnsupportedSignatureAlgorithmError, got %T: %v", err, err)
			}
			if unsupported.Algorithm != gossh.KeyAlgoRSASHA256 {
				t.Errorf("error algorithm = %q", unsupported.Algorithm)
			}
		})
	}
}

// TestSignServers_RefuseUnusableAlgorithmOnTheWire asserts the REST and gRPC
// sign handlers refuse a requested algorithm the key cannot use rather than
// signing with the key's default.
func TestSignServers_RefuseUnusableAlgorithmOnTheWire(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	digest := []byte("data")

	t.Run("rest", func(t *testing.T) {
		baseURL, client, cleanup := newRESTFixture(t)
		defer cleanup()
		if _, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
			Scope: "user", Owner: "alice", Name: "ed", Algorithm: "ed25519",
		}); err != nil {
			t.Fatalf("Generate: %v", err)
		}
		body, err := json.Marshal(map[string]any{"digest": digest, "algorithm": gossh.KeyAlgoRSASHA256})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		resp, err := http.Post(baseURL+"/xkms/v1/ssh/keys/user/alice/ed/sign", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("POST sign: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
		}
	})

	t.Run("grpc", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		newGRPCSSHServerFixture(t, lis)
		conn, err := googlegrpc.NewClient(lis.Addr().String(), googlegrpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatalf("grpc client: %v", err)
		}
		defer func() { _ = conn.Close() }()
		svc := pb.NewKeystoreServiceClient(conn)
		ref := &pb.SSHKeyRef{Scope: "user", Owner: "alice", Name: "ed"}
		if _, err := svc.SSHGenerateKey(ctx, &pb.SSHGenerateKeyRequest{Scope: "user", Owner: "alice", Name: "ed", Algorithm: "ed25519"}); err != nil {
			t.Fatalf("SSHGenerateKey: %v", err)
		}
		_, err = svc.SSHSign(ctx, &pb.SSHSignRequest{Key: ref, Digest: digest, Algorithm: gossh.KeyAlgoRSASHA256})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("SSHSign code = %v (%v), want InvalidArgument", status.Code(err), err)
		}
	})
}
