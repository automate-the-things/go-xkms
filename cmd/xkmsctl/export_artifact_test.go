package main

import (
	"encoding/json"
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
	wrapped := exportedWrappedMaterial(resp, client.WrappingAlgorithm("RSAES_OAEP_SHA_256"))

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
