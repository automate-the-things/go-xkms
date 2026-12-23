package main

import (
	"encoding/json"
	"errors"
	"maps"
	"testing"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

// TestExportArtifactRoundTripsToImport: the file "key export" writes keeps
// the import token and the backend metadata, and "key import" of that file
// sends both, so an exported key is importable (Codex P1, PR #2324 round 9).
func TestExportArtifactRoundTripsToImport(t *testing.T) {
	resp := &client.ExportKeyResponse{
		KeyID:              "k1",
		WrappedKeyMaterial: []byte("wrapped"),
		Algorithm:          "RSAES_OAEP_SHA_256",
		ImportToken:        []byte("token"),
		Metadata:           map[string]string{"key_type": "aes"},
	}
	wrapped, err := exportedWrappedMaterial(resp, client.WrappingAlgorithm("RSAES_OAEP_SHA_256"))
	if err != nil {
		t.Fatal(err)
	}

	data, err := json.Marshal(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	var file client.WrappedKeyMaterial
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}

	req := importKeyRequest("software", "k2", &file, importKeySpec{})
	if string(req.WrappedKeyMaterial) != "wrapped" || string(req.ImportToken) != "token" {
		t.Errorf("import request material %q token %q; want the exported ones", req.WrappedKeyMaterial, req.ImportToken)
	}
	if !maps.Equal(req.Metadata, resp.Metadata) {
		t.Errorf("import request metadata %v; want %v", req.Metadata, resp.Metadata)
	}
	if req.Algorithm != "RSAES_OAEP_SHA_256" || req.Backend != "software" || req.KeyID != "k2" {
		t.Errorf("import request %+v", req)
	}
}

// TestExportArtifactRefusesEmptyCiphertext: an export answer without
// ciphertext is refused before any file is written (go-xkms#3282).
func TestExportArtifactRefusesEmptyCiphertext(t *testing.T) {
	_, err := exportedWrappedMaterial(&client.ExportKeyResponse{KeyID: "k1", ImportToken: []byte("t")}, client.WrappingAlgorithm("RSAES_OAEP_SHA_256"))
	if !errors.Is(err, ErrEmptyExportedKey) || !errors.Is(err, ErrExportKeyFailed) {
		t.Fatalf("err = %v; want ErrEmptyExportedKey under ErrExportKeyFailed", err)
	}
}

// TestWrapArtifactKeepsWrapResult: the file "key wrap" writes keeps the
// wrap result's token, algorithm and metadata, distinct from the request's,
// and "key unwrap" of that file sends them back (go-xkms#3282).
func TestWrapArtifactKeepsWrapResult(t *testing.T) {
	params := &client.ImportParameters{
		WrappingPublicKey: []byte("pub-der"),
		ImportToken:       []byte("params-token"),
		Algorithm:         client.WrappingAlgorithm("RSAES_OAEP_SHA_256"),
		KeySpec:           "AES_256",
	}
	resp := &client.WrapKeyResponse{
		WrappedKeyMaterial: []byte("wrapped"),
		Algorithm:          "RSA_AES_KEY_WRAP_SHA_256",
		ImportToken:        []byte("backend-token"),
		Metadata:           map[string]string{"hash_function": "sha256", "duplication": "tpm2"},
	}
	data, err := json.Marshal(wrapResultFile(resp, params))
	if err != nil {
		t.Fatal(err)
	}
	var file client.WrappedKeyMaterial
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if string(file.ImportToken) != "backend-token" || file.Algorithm != "RSA_AES_KEY_WRAP_SHA_256" || !maps.Equal(file.Metadata, resp.Metadata) {
		t.Fatalf("wrap file %+v; want the wrap result's token, algorithm and metadata", file)
	}

	req := unwrapRequest("software", &file, params)
	if string(req.ImportToken) != "backend-token" || !maps.Equal(req.Metadata, resp.Metadata) {
		t.Errorf("unwrap request token %q metadata %v; want the file's", req.ImportToken, req.Metadata)
	}
	if string(req.WrappedKeyMaterial) != "wrapped" || req.KeySpec != "AES_256" || string(req.WrappingPublicKey) != "pub-der" || req.Backend != "software" {
		t.Errorf("unwrap request %+v", req)
	}

	// A backend that returns no token or algorithm leaves the parameters'.
	fallback := wrapResultFile(&client.WrapKeyResponse{WrappedKeyMaterial: []byte("w")}, params)
	if string(fallback.ImportToken) != "params-token" || fallback.Algorithm != params.Algorithm {
		t.Errorf("fallback file %+v; want the parameters' token and algorithm", fallback)
	}
}
