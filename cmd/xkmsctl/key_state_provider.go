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
	"context"
	"io"
	"os"

	"github.com/spf13/cobra"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/statekey"
)

// keyStateProviderCmd is OpenTofu's external key provider: OpenTofu runs it
// and reads the state and plan data keys from its stdout.
var keyStateProviderCmd = &cobra.Command{
	Use:   "state-provider <key-id>",
	Short: "Serve OpenTofu state and plan keys as an external key provider",
	Long: `Serve OpenTofu's external key-provider protocol over a go-xkms key.

OpenTofu runs this command, writes null or the metadata it stored with the
state to stdin and reads the keys from stdout. Each run makes a fresh random
data key and wraps it with <key-id> inside go-xkms; the wrapped key travels in
the metadata, the key-encryption key never leaves go-xkms. Stored metadata is
unwrapped under the key version it names, so rotating <key-id> in go-xkms
needs no change to the stack.

<key-id> must authenticate additional data, as an AES-GCM key does. Every new
wrap is checked by decrypting it, so the caller needs permission to encrypt and
to decrypt with <key-id>, also for the first state file. A key that does not
authenticate the additional data, such as an RSA key, and stored metadata or a
wrap without a key version are refused. Any refusal writes no keys and exits 1.

--data-key names the data key OpenTofu's aes_gcm method uses: AES-128-GCM,
AES-192-GCM or AES-256-GCM (the default).

Example OpenTofu configuration:
  key_provider "external" "xkms" {
    command = ["xkmsctl", "key", "state-provider", "tofu-state", "--backend", "software"]
  }
  method "aes_gcm" "xkms" {
    keys = key_provider.external.xkms
  }`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		fr := newFlagReader(cmd)
		dataKey := fr.String("data-key")
		if err := fr.Err(); err != nil {
			handleError(err)
			return
		}
		cfg := getConfig()
		keyCfg := statekey.Config{Backend: cfg.Backend, KeyID: args[0], DataKey: dataKey}
		if err := runStateKeyProvider(context.Background(), cfg, keyCfg, os.Stdin, os.Stdout); err != nil {
			handleError(err)
		}
	},
}

// runStateKeyProvider answers one OpenTofu key-provider call with the go-xkms
// client cfg names. It connects only when the input needs a key operation, so
// refused input is reported as such also while go-xkms cannot be reached. A
// failed connection is returned as it is, not as a refusal.
func runStateKeyProvider(ctx context.Context, cfg *Config, keyCfg statekey.Config, in io.Reader, out io.Writer) error {
	svc := &lazyKeyService{create: cfg.CreateClient}
	defer closeQuietly(svc)
	err := serveStateKey(ctx, svc, keyCfg, in, out)
	if svc.err != nil {
		return svc.err
	}
	return err
}

// serveStateKey answers one OpenTofu key-provider call and wraps a refusal
// in ErrStateKeyProviderFailed.
func serveStateKey(ctx context.Context, svc statekey.KeyService, cfg statekey.Config, in io.Reader, out io.Writer) error {
	if err := statekey.Run(ctx, svc, cfg, in, out); err != nil {
		return &WrappedError{Sentinel: ErrStateKeyProviderFailed, Err: err}
	}
	return nil
}

// lazyKeyService is a statekey.KeyService that creates and connects its
// go-xkms client at the first key operation, once: a failed connection is not
// tried again. It is not safe for concurrent use.
type lazyKeyService struct {
	create func() (client.Client, error)
	cl     client.Client
	err    error
}

// connected returns the connected client, or the error that connecting gave.
func (s *lazyKeyService) connected(ctx context.Context) (client.Client, error) {
	if s.cl != nil || s.err != nil {
		return s.cl, s.err
	}
	cl, err := s.create()
	if err != nil {
		s.err = &WrappedError{Sentinel: ErrCreateClientFailed, Err: err}
		return nil, s.err
	}
	if err := cl.Connect(ctx); err != nil {
		closeQuietly(cl)
		s.err = &WrappedError{Sentinel: ErrConnectFailed, Err: err}
		return nil, s.err
	}
	s.cl = cl
	return s.cl, nil
}

func (s *lazyKeyService) GetKey(ctx context.Context, backend, keyID string) (*client.GetKeyResponse, error) {
	cl, err := s.connected(ctx)
	if err != nil {
		return nil, err
	}
	return cl.GetKey(ctx, backend, keyID)
}

func (s *lazyKeyService) Encrypt(ctx context.Context, req *client.EncryptRequest) (*client.EncryptResponse, error) {
	cl, err := s.connected(ctx)
	if err != nil {
		return nil, err
	}
	return cl.Encrypt(ctx, req)
}

func (s *lazyKeyService) Decrypt(ctx context.Context, req *client.DecryptRequest) (*client.DecryptResponse, error) {
	cl, err := s.connected(ctx)
	if err != nil {
		return nil, err
	}
	return cl.Decrypt(ctx, req)
}

// Close closes the client when one is connected.
func (s *lazyKeyService) Close() error {
	if s.cl == nil {
		return nil
	}
	return s.cl.Close()
}

func init() {
	keyCmd.AddCommand(keyStateProviderCmd)
	keyStateProviderCmd.Flags().String("data-key", statekey.DefaultDataKey, "Data key algorithm: AES-128-GCM, AES-192-GCM or AES-256-GCM")
}
