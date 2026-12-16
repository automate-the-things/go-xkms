// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package grpc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
	"google.golang.org/grpc"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// replacedKeyService serves the public key a signer was created for, then
// answers every sign with the status sshStatus sends for the refusal of the
// key now stored under that name.
type replacedKeyService struct {
	pb.UnimplementedKeystoreServiceServer
	line    string
	refusal error
}

func (s *replacedKeyService) SSHExportPublic(context.Context, *pb.SSHKeyRef) (*pb.SSHPublicKeyResponse, error) {
	return &pb.SSHPublicKeyResponse{Line: s.line}, nil
}

func (s *replacedKeyService) SSHSign(context.Context, *pb.SSHSignRequest) (*pb.SSHSignResponse, error) {
	return nil, sshStatus(s.refusal)
}

// A signer created for an RSA key whose name now holds an Ed25519 key gets
// the server's refusal, with the server's key type, as the typed error.
func TestSSHStatus_RefusalOfReplacedKeyReachesClientTyped(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pub, err := gossh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	svc := &replacedKeyService{
		line: strings.TrimRight(string(gossh.MarshalAuthorizedKey(pub)), "\n"),
		refusal: &sdkssh.UnsupportedSignatureAlgorithmError{
			Algorithm: gossh.KeyAlgoRSASHA512, KeyType: gossh.KeyAlgoED25519,
		},
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer()
	pb.RegisterKeystoreServiceServer(srv, svc)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
		<-done
	})

	client, err := sdkssh.NewGRPC(sdkssh.GRPCOptions{Endpoint: lis.Addr().String()})
	if err != nil {
		t.Fatalf("NewGRPC: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	signer, err := client.Keys().Signer(context.Background(), sdkssh.GetKeyRequest{Scope: "user", Owner: "alice", Name: "sign"})
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	_, err = signer.(gossh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, []byte("digest"), gossh.KeyAlgoRSASHA512)
	var refusal *sdkssh.UnsupportedSignatureAlgorithmError
	if !errors.As(err, &refusal) {
		t.Fatalf("error = %v (%T), want *UnsupportedSignatureAlgorithmError", err, err)
	}
	if refusal.Algorithm != gossh.KeyAlgoRSASHA512 || refusal.KeyType != gossh.KeyAlgoED25519 {
		t.Fatalf("refusal = {%q, %q}, want {%q, %q}", refusal.Algorithm, refusal.KeyType, gossh.KeyAlgoRSASHA512, gossh.KeyAlgoED25519)
	}
}
