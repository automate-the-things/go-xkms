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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	client "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/cryptoagility"
	"github.com/jeremyhahn/go-xkms/sdk/go/statekey"
)

// refusingKeyService fails every call, so a test can tell whether the
// command reached go-xkms.
type refusingKeyService struct{ calls int }

var errKeyServiceDown = errors.New("key service down")

func (r *refusingKeyService) Algorithms(context.Context) (*client.AlgorithmsResponse, error) {
	r.calls++
	return nil, errKeyServiceDown
}

func (r *refusingKeyService) CryptoPolicyGet(context.Context, *client.CryptoPolicyRequest) (*client.CryptoPolicy, error) {
	r.calls++
	return nil, errKeyServiceDown
}

func (r *refusingKeyService) GetKey(context.Context, string, string) (*transport.GetKeyResponse, error) {
	r.calls++
	return nil, errKeyServiceDown
}

func (r *refusingKeyService) Encrypt(context.Context, *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	r.calls++
	return nil, errKeyServiceDown
}

func (r *refusingKeyService) Decrypt(context.Context, *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	r.calls++
	return nil, errKeyServiceDown
}

func TestKeyStateProviderRegistered(t *testing.T) {
	cmd, _, err := keyCmd.Find([]string{"state-provider"})
	if err != nil || cmd != keyStateProviderCmd {
		t.Fatalf("key state-provider is not registered: %v", err)
	}
	flag := keyStateProviderCmd.Flags().Lookup("data-key")
	if flag == nil || flag.DefValue != "" {
		t.Fatalf("--data-key default = %v, want none, which leaves the choice to the policy", flag)
	}
	if err := keyStateProviderCmd.Args(keyStateProviderCmd, nil); err == nil {
		t.Fatal("state-provider accepted no key id")
	}
}

func TestServeStateKeyWrapsRefusal(t *testing.T) {
	svc := &refusingKeyService{}
	var out bytes.Buffer
	err := serveStateKey(context.Background(), svc, statekey.Config{KeyID: "tofu-state"}, strings.NewReader("null"), &out)
	if !errors.Is(err, ErrStateKeyProviderFailed) || !errors.Is(err, errKeyServiceDown) {
		t.Fatalf("err = %v, want ErrStateKeyProviderFailed wrapping the key service error", err)
	}
	if svc.calls != 1 {
		t.Fatalf("key service calls = %d, want 1", svc.calls)
	}
	if strings.Contains(out.String(), "keys") {
		t.Fatalf("a refusal wrote keys: %q", out.String())
	}
}

func TestServeStateKeyRefusesUnknownDataKey(t *testing.T) {
	svc := &refusingKeyService{}
	var out bytes.Buffer
	err := serveStateKey(context.Background(), svc, statekey.Config{KeyID: "tofu-state", DataKey: "DES"}, strings.NewReader("null"), &out)
	if !errors.Is(err, ErrStateKeyProviderFailed) || !errors.Is(err, statekey.ErrUnknownDataKey) {
		t.Fatalf("err = %v, want ErrUnknownDataKey", err)
	}
	if svc.calls != 0 || out.Len() != 0 {
		t.Fatalf("an unknown data key reached go-xkms (%d calls) or wrote %q", svc.calls, out.String())
	}
}

// headerOnly is all a run without an answer writes to stdout.
const headerOnly = `{"magic":"OpenTofu-External-Key-Provider","version":1}` + "\n"

// unreachableConfig names an xkmsd socket that does not exist.
func unreachableConfig(t *testing.T) *Config {
	t.Helper()
	cfg := NewConfig()
	cfg.Protocol = "unix"
	cfg.Server = filepath.Join(t.TempDir(), "xkmsd.sock")
	return cfg
}

const (
	storedMetadata      = `{"external_data":{"version":1,"key_id":"tofu-state","key_version":1,"data_key":"AES-256-GCM","ciphertext":"AAAA"}}`
	unversionedMetadata = `{"external_data":{"version":1,"key_id":"tofu-state","data_key":"AES-256-GCM","ciphertext":"AAAA"}}`
)

func TestStateKeyProviderRefusesInputBeforeItConnects(t *testing.T) {
	for name, input := range map[string]string{
		"metadata without a key version": unversionedMetadata,
		"truncated input":                `{"external_data":`,
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := runStateKeyProvider(context.Background(), unreachableConfig(t),
				statekey.Config{KeyID: "tofu-state"}, strings.NewReader(input), &out)
			if !errors.Is(err, ErrStateKeyProviderFailed) || !errors.Is(err, statekey.ErrMalformedInput) {
				t.Fatalf("err = %v, want ErrMalformedInput", err)
			}
			if errors.Is(err, ErrConnectFailed) || errors.Is(err, ErrCreateClientFailed) {
				t.Fatalf("err = %v: the command connected before it read its input", err)
			}
			if out.String() != headerOnly {
				t.Fatalf("stdout = %q, want only the header", out.String())
			}
		})
	}
}

func TestStateKeyProviderReportsUnreachableServer(t *testing.T) {
	for name, input := range map[string]string{"no metadata": "null", "stored metadata": storedMetadata} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := runStateKeyProvider(context.Background(), unreachableConfig(t),
				statekey.Config{KeyID: "tofu-state"}, strings.NewReader(input), &out)
			if !errors.Is(err, ErrConnectFailed) || errors.Is(err, ErrStateKeyProviderFailed) {
				t.Fatalf("err = %v, want ErrConnectFailed and no refusal", err)
			}
			if out.String() != headerOnly {
				t.Fatalf("stdout = %q, want only the header", out.String())
			}
		})
	}
}

func TestStateKeyProviderReportsFailedClient(t *testing.T) {
	errFactory := errors.New("no client")
	cfg := &Config{ClientFactory: func(*Config) (client.Client, error) { return nil, errFactory }}
	var out bytes.Buffer
	err := runStateKeyProvider(context.Background(), cfg, statekey.Config{KeyID: "tofu-state"}, strings.NewReader("null"), &out)
	if !errors.Is(err, ErrCreateClientFailed) || !errors.Is(err, errFactory) {
		t.Fatalf("err = %v, want ErrCreateClientFailed", err)
	}
	if out.String() != headerOnly {
		t.Fatalf("stdout = %q, want only the header", out.String())
	}
}

// wrappingClient wraps under one AES-256-GCM key: a ciphertext is its
// plaintext, and it decrypts only under the additional data it was made with.
type wrappingClient struct {
	mockBackendsClient
	connects, closes int
	bound            map[string][]byte
	allowed          []string                        // for state data keys
	policies         map[string]*client.CryptoPolicy // by scope
}

func (c *wrappingClient) Algorithms(context.Context) (*client.AlgorithmsResponse, error) {
	return &client.AlgorithmsResponse{Allowed: &types.AllowedAlgorithms{
		Uses: []types.AllowedUse{{Use: string(cryptoagility.UseStateDataKey), Allowed: c.allowed}},
	}}, nil
}

func (c *wrappingClient) CryptoPolicyGet(_ context.Context, req *client.CryptoPolicyRequest) (*client.CryptoPolicy, error) {
	return c.policies[req.Scope], nil
}

func (c *wrappingClient) Connect(context.Context) error {
	c.connects++
	return c.connectErr
}

func (c *wrappingClient) Close() error {
	c.closes++
	return nil
}

func (c *wrappingClient) GetKey(context.Context, string, string) (*client.GetKeyResponse, error) {
	return &client.GetKeyResponse{KeyInfo: client.KeyInfo{Algorithm: "aes256-gcm"}}, nil
}

func (c *wrappingClient) Encrypt(_ context.Context, req *client.EncryptRequest) (*client.EncryptResponse, error) {
	c.bound[string(req.Plaintext)] = bytes.Clone(req.AdditionalData)
	return &client.EncryptResponse{Ciphertext: bytes.Clone(req.Plaintext), KeyVersion: 1}, nil
}

func (c *wrappingClient) Decrypt(_ context.Context, req *client.DecryptRequest) (*client.DecryptResponse, error) {
	if aad, ok := c.bound[string(req.Ciphertext)]; !ok || !bytes.Equal(aad, req.AdditionalData) {
		return nil, errors.New("keystore: decryption failed")
	}
	return &client.DecryptResponse{Plaintext: bytes.Clone(req.Ciphertext)}, nil
}

func TestStateKeyProviderConnectsOnceAndCloses(t *testing.T) {
	cl := &wrappingClient{bound: map[string][]byte{}, allowed: []string{statekey.DefaultDataKey}}
	cfg := &Config{ClientFactory: func(*Config) (client.Client, error) { return cl, nil }}
	input := "null"
	var previous statekey.Output
	for run := 1; run <= 2; run++ {
		var out bytes.Buffer
		if err := runStateKeyProvider(context.Background(), cfg, statekey.Config{KeyID: "tofu-state"}, strings.NewReader(input), &out); err != nil {
			t.Fatalf("run %d: %v", run, err)
		}
		if cl.connects != run || cl.closes != run {
			t.Fatalf("run %d: %d connects and %d closes in total, want %d of each", run, cl.connects, cl.closes, run)
		}
		header, body, _ := strings.Cut(out.String(), "\n")
		if header+"\n" != headerOnly {
			t.Fatalf("run %d: header = %q", run, header)
		}
		var answer statekey.Output
		if err := json.Unmarshal([]byte(body), &answer); err != nil {
			t.Fatalf("run %d: decode the answer: %v", run, err)
		}
		if !bytes.Equal(answer.Keys.DecryptionKey, previous.Keys.EncryptionKey) {
			t.Fatalf("run %d: the stored metadata did not give back the data key", run)
		}
		previous = answer
		meta, err := json.Marshal(answer.Meta)
		if err != nil {
			t.Fatal(err)
		}
		input = string(meta)
	}
}

// The command asks go-xkms for the policy: it answers with what the policy
// allows, refuses a --data-key outside it, and opens a retired name.
func TestStateKeyProviderFollowsThePolicy(t *testing.T) {
	cl := &wrappingClient{
		bound:   map[string][]byte{},
		allowed: []string{"AES-192-GCM"},
		policies: map[string]*client.CryptoPolicy{
			"operator": {Scope: "operator"},
			"tenant": {Scope: "tenant", Revision: 1, Policy: &client.CryptoPolicyDocument{Uses: []client.CryptoPolicyUse{{
				Use:     string(cryptoagility.UseStateDataKey),
				Retired: []client.CryptoPolicyRetirement{{Name: "AES-256-GCM", VerifyUntil: time.Now().Add(time.Hour)}},
			}}}},
		},
	}
	cfg := &Config{ClientFactory: func(*Config) (client.Client, error) { return cl, nil }}
	run := func(dataKey, input string) (string, error) {
		var out bytes.Buffer
		err := runStateKeyProvider(context.Background(), cfg, statekey.Config{KeyID: "tofu-state", DataKey: dataKey}, strings.NewReader(input), &out)
		return out.String(), err
	}

	out, err := run("AES-256-GCM", "null")
	if !errors.Is(err, ErrStateKeyProviderFailed) || !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) || out != headerOnly {
		t.Fatalf("--data-key outside the policy: err = %v, stdout %q, want ErrNoAllowedAlgorithm and only the header", err, out)
	}

	cl.allowed = []string{"AES-256-GCM"}
	out, err = run("", "null")
	if err != nil {
		t.Fatal(err)
	}
	var first, second statekey.Output
	if err := json.Unmarshal([]byte(strings.TrimPrefix(out, headerOnly)), &first); err != nil {
		t.Fatal(err)
	}
	meta, err := json.Marshal(first.Meta)
	if err != nil {
		t.Fatal(err)
	}
	cl.allowed = []string{"AES-192-GCM"}
	out, err = run("", string(meta))
	if err != nil {
		t.Fatalf("a retired name before its date: %v", err)
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(out, headerOnly)), &second); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(second.Keys.DecryptionKey, first.Keys.EncryptionKey) || second.Meta.ExternalData.DataKey != "AES-192-GCM" {
		t.Fatalf("answer under %s, want the stored data key back and AES-192-GCM", second.Meta.ExternalData.DataKey)
	}
}

func TestStateKeyProviderClosesAfterFailedConnect(t *testing.T) {
	cl := &wrappingClient{mockBackendsClient: mockBackendsClient{connectErr: errKeyServiceDown}}
	cfg := &Config{ClientFactory: func(*Config) (client.Client, error) { return cl, nil }}
	var out bytes.Buffer
	err := runStateKeyProvider(context.Background(), cfg, statekey.Config{KeyID: "tofu-state"}, strings.NewReader("null"), &out)
	if !errors.Is(err, ErrConnectFailed) || !errors.Is(err, errKeyServiceDown) {
		t.Fatalf("err = %v, want ErrConnectFailed", err)
	}
	if cl.connects != 1 || cl.closes != 1 {
		t.Fatalf("%d connects and %d closes, want one of each", cl.connects, cl.closes)
	}
}
