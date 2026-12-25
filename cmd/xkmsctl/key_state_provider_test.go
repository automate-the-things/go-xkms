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
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/statekey"
)

// refusingKeyService fails every call, so a test can tell whether the
// command reached go-xkms.
type refusingKeyService struct{ calls int }

var errKeyServiceDown = errors.New("key service down")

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
	if flag == nil || flag.DefValue != statekey.DefaultDataKey {
		t.Fatalf("--data-key default = %v, want %s", flag, statekey.DefaultDataKey)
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
