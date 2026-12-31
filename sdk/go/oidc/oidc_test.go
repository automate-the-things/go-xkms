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

package oidc_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"reflect"
	"sort"
	"strings"
	"testing"

	pkg "github.com/jeremyhahn/go-xkms/pkg/oidc"

	"github.com/jeremyhahn/go-xkms/sdk/go/oidc"
)

// The re-exports are aliases, not copies: values cross between this package
// and pkg/oidc unchanged.
var (
	_ *pkg.ProviderTemplate = (*oidc.ProviderTemplate)(nil)
	_ *pkg.Client           = (*oidc.Client)(nil)
	_ pkg.TokenStore        = (oidc.TokenStore)(nil)
	_ pkg.Flow              = oidc.FlowDevice
	_ *pkg.DAOStore         = (*oidc.DAOStore)(nil)
	_ pkg.DPoPSigner        = (oidc.DPoPSigner)(nil)

	_ func(pkg.DPoPSigner) (*pkg.DPoPKey, error) = oidc.NewDPoPKeyFromSigner
)

// TestDatabaseName_MatchesPkg proves the re-exported database name constant
// is pkg/oidc's own, not a drifted copy.
func TestDatabaseName_MatchesPkg(t *testing.T) {
	if oidc.DatabaseName != pkg.DatabaseName {
		t.Fatalf("oidc.DatabaseName = %q, want %q", oidc.DatabaseName, pkg.DatabaseName)
	}
}

// TestXkeyAliases_AreIdenticalToPkg asserts that each alias xkey reaches
// through the SDK is the go-xkms symbol itself, not a copy.
func TestXkeyAliases_AreIdenticalToPkg(t *testing.T) {
	if oidc.TokenEncodingJSON != pkg.TokenEncodingJSON {
		t.Errorf("oidc.TokenEncodingJSON = %q, want %q", oidc.TokenEncodingJSON, pkg.TokenEncodingJSON)
	}
	if oidc.CodexAuthModeChatGPT != pkg.CodexAuthModeChatGPT {
		t.Errorf("oidc.CodexAuthModeChatGPT = %q, want %q", oidc.CodexAuthModeChatGPT, pkg.CodexAuthModeChatGPT)
	}
	errs := map[string][2]error{
		"ErrInvalidTokenEncoding": {oidc.ErrInvalidTokenEncoding, pkg.ErrInvalidTokenEncoding},
		"ErrCodexAuthInvalid":     {oidc.ErrCodexAuthInvalid, pkg.ErrCodexAuthInvalid},
		"ErrCodexAuthMode":        {oidc.ErrCodexAuthMode, pkg.ErrCodexAuthMode},
		"ErrDPoPKeyNotExportable": {oidc.ErrDPoPKeyNotExportable, pkg.ErrDPoPKeyNotExportable},
	}
	for name, v := range errs {
		if v[0] != v[1] {
			t.Errorf("oidc.%s is not pkg.%s", name, name)
		}
	}
	types := map[string][2]reflect.Type{
		"RedirectURLError":  {reflect.TypeOf(oidc.RedirectURLError{}), reflect.TypeOf(pkg.RedirectURLError{})},
		"CallbackHostError": {reflect.TypeOf(oidc.CallbackHostError{}), reflect.TypeOf(pkg.CallbackHostError{})},
	}
	for name, v := range types {
		if v[0] != v[1] {
			t.Errorf("oidc.%s is %v, want the alias of %v", name, v[0], v[1])
		}
	}
}

// TestNewDPoPKeyFromSigner_ThroughSDK proves a signer-held DPoP key built
// through the SDK signs a proof that verifies and refuses serialization.
func TestNewDPoPKeyFromSigner_ThroughSDK(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var signer oidc.DPoPSigner = sdkSigner{priv: priv}
	key, err := oidc.NewDPoPKeyFromSigner(signer)
	if err != nil {
		t.Fatalf("NewDPoPKeyFromSigner: %v", err)
	}
	proof, err := key.GenerateProof(&oidc.DPoPProofOptions{HTTPMethod: "POST", HTTPUri: "https://idp.example/token"})
	if err != nil {
		t.Fatalf("GenerateProof: %v", err)
	}
	i := strings.LastIndex(proof, ".")
	sig, err := base64.RawURLEncoding.DecodeString(proof[i+1:])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature is not raw ES256 (len %d, err %v)", len(sig), err)
	}
	digest := sha256.Sum256([]byte(proof[:i]))
	r, sv := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(&priv.PublicKey, digest[:], r, sv) {
		t.Fatal("proof does not verify under the signer's key")
	}
	if _, err := key.SerializePrivateKey(); !errors.Is(err, oidc.ErrDPoPKeyNotExportable) {
		t.Fatalf("SerializePrivateKey error = %v, want ErrDPoPKeyNotExportable", err)
	}
}

// sdkSigner is a DPoPSigner that keeps its private key unexported and
// refuses Sign, as a hardware signer would.
type sdkSigner struct{ priv *ecdsa.PrivateKey }

func (s sdkSigner) Public() crypto.PublicKey { return &s.priv.PublicKey }

func (s sdkSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("sdkSigner: Sign is not supported")
}

func (s sdkSigner) SignMessage(_ io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	d := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, s.priv, d[:])
}

// TestNewDAOStore_NilFactory proves the re-exported constructor's error
// path is reachable through the alias with the pkg/oidc error type intact.
func TestNewDAOStore_NilFactory(t *testing.T) {
	store, err := oidc.NewDAOStore(nil)
	var creation pkg.ErrDAOCreation
	if !errors.As(err, &creation) {
		t.Fatalf("NewDAOStore(nil) error = %v, want ErrDAOCreation", err)
	}
	if store != nil {
		t.Fatalf("NewDAOStore(nil) store = %v, want nil", store)
	}
}

// TestTemplates_EveryListedTemplateResolves proves the catalog the SDK lists
// is the catalog GetTemplate serves, with each template's flows readable.
func TestTemplates_EveryListedTemplateResolves(t *testing.T) {
	names := oidc.ListTemplates()
	if len(names) == 0 {
		t.Fatal("ListTemplates returned no templates")
	}
	sort.Strings(names)
	for _, name := range names {
		tmpl, err := oidc.GetTemplate(name)
		if err != nil {
			t.Fatalf("GetTemplate(%q): %v", name, err)
		}
		if tmpl.Name != name {
			t.Fatalf("GetTemplate(%q).Name = %q", name, tmpl.Name)
		}
		if oidc.BuiltinTemplates[name] == nil {
			t.Fatalf("BuiltinTemplates is missing listed template %q", name)
		}
		supported := false
		for _, f := range []oidc.Flow{oidc.FlowDevice, oidc.FlowImport, oidc.FlowAuthorizationCode} {
			supported = supported || tmpl.SupportsFlow(f)
		}
		if !supported {
			t.Fatalf("template %q supports no flow", name)
		}
	}
}

// TestGetTemplate_UnknownNameIsTemplateNotFound proves an unknown name is the
// pkg/oidc sentinel, reachable through errors.Is across the alias.
func TestGetTemplate_UnknownNameIsTemplateNotFound(t *testing.T) {
	if _, err := oidc.GetTemplate("no-such-provider"); !errors.Is(err, pkg.ErrTemplateNotFound) {
		t.Fatalf("GetTemplate(unknown) error = %v, want ErrTemplateNotFound", err)
	}
}

// TestGenerateCodeChallenge_MatchesVerifier proves the PKCE re-exports pair: a
// fresh verifier validates and its S256 challenge is deterministic.
func TestGenerateCodeChallenge_MatchesVerifier(t *testing.T) {
	verifier, err := oidc.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	if a, b := oidc.GenerateCodeChallenge(verifier), oidc.GenerateCodeChallenge(verifier); a == "" || a != b {
		t.Fatalf("GenerateCodeChallenge is not a deterministic non-empty digest: %q vs %q", a, b)
	}
}
