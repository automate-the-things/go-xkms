// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

package ssh_test

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// refusalLookalike is an invalid-argument message from a call that is not a
// signature, whose text ends in the signature-algorithm refusal; only a sign
// call may decode a refusal.
const refusalLookalike = `invalid algorithm "x": sdk/ssh: signature algorithm rsa-sha2-512 is not usable with a ssh-rsa key`

func assertInvalidRequestNotRefusal(t *testing.T, err error) {
	t.Helper()
	var refusal *sdkssh.UnsupportedSignatureAlgorithmError
	if errors.As(err, &refusal) {
		t.Fatalf("Generate error decoded as a signature-algorithm refusal: %v", err)
	}
	var invalid *sdkssh.InvalidRequestError
	if !errors.As(err, &invalid) {
		t.Fatalf("Generate error = %T %v, want *InvalidRequestError", err, err)
	}
}

func TestGRPCKeys_GenerateErrorIsNotAlgorithmRefusal(t *testing.T) {
	fake := &fakeKeystore{err: status.Error(codes.InvalidArgument, refusalLookalike)}
	client := newGRPCFixture(t, fake)
	_, err := client.Keys().Generate(context.Background(), sdkssh.GenerateRequest{Name: "k", Algorithm: "x"})
	assertInvalidRequestNotRefusal(t, err)
}

func TestMCPKeys_GenerateErrorIsNotAlgorithmRefusal(t *testing.T) {
	srv := newFakeMCPServer(t)
	srv.fail("ssh.keys.generate", qrdbsdk.MCPCodeInvalidArgument, refusalLookalike)
	client := newMCPFixture(t, srv)
	_, err := client.Keys().Generate(context.Background(), sdkssh.GenerateRequest{Name: "k", Algorithm: "x"})
	assertInvalidRequestNotRefusal(t, err)
}
