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

//go:build kubernetes

// Command xkms-kubernetes-kms serves the Kubernetes KMS v2 interface on a
// private Unix socket. The API server's data-key seeds are sealed under a
// key of the caller's tenant in go-xkms, reached over gRPC with mutual TLS;
// the tenant comes from the client certificate, so the plugin reaches only
// that tenant's keys.
//
// Usage:
//
//	xkms-kubernetes-kms -config /etc/xkms/kubernetes-kms.yaml
//
// With -check-stored it serves nothing: it reads an etcd listing of the
// stored Secrets, checks that this configuration reads every record (and,
// with -want-key-id, that each is sealed under that key_id), and exits.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"gopkg.in/yaml.v3"
	kmsapi "k8s.io/kms/apis/v2"
	"k8s.io/kms/pkg/service"

	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/kmsplugin"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/socket"
	sdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// defaultTimeout bounds one call to go-xkms when the configuration sets
// none.
const defaultTimeout = 10 * time.Second

// shutdownGrace is how long in-flight calls may finish after a stop signal.
const shutdownGrace = 5 * time.Second

// Config is the plugin's one configuration file.
type Config struct {
	// Server is the host:port of xkmsd's gRPC listener.
	Server string `yaml:"server"`

	// TLS names the client certificate, its key and the CA that signed
	// the server's certificate. The certificate decides the tenant.
	TLS TLSConfig `yaml:"tls"`

	// Backend names the go-xkms backend holding the keys; empty selects
	// the server's only backend, and is refused when it has several.
	Backend string `yaml:"backend,omitempty"`

	// EncryptKey names the key that encrypts (and decrypts).
	EncryptKey string `yaml:"encrypt_key"`

	// DecryptKeys names older keys that may still decrypt.
	DecryptKeys []string `yaml:"decrypt_keys,omitempty"`

	// Socket is the path of the KMS v2 Unix socket.
	Socket string `yaml:"socket"`

	// Timeout bounds one call to go-xkms (a Go duration); empty is 10s.
	Timeout string `yaml:"timeout,omitempty"`
}

// TLSConfig names the files of the mutual TLS client.
type TLSConfig struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
	CA   string `yaml:"ca"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stderr)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "xkms-kubernetes-kms:", err)
		os.Exit(1)
	}
}

// run loads the configuration named by -config, connects to go-xkms and
// serves the KMS v2 socket until ctx is done.
func run(ctx context.Context, args []string, logOut io.Writer) error {
	fs := flag.NewFlagSet("xkms-kubernetes-kms", flag.ContinueOnError)
	fs.SetOutput(logOut)
	path := fs.String("config", "", "path of the configuration file")
	checkStored := fs.String("check-stored", "", "check the records of an `etcdctl get /registry/secrets/ --prefix -w json` listing against this configuration, print the result and exit")
	provider := fs.String("provider", "xkms", "with -check-stored: the name of the plugin's kms provider in the API server's configuration")
	wantKeyID := fs.String("want-key-id", "", "with -check-stored: every record must be sealed under this key_id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("-config is required")
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		return err
	}
	timeout := defaultTimeout
	if cfg.Timeout != "" {
		if timeout, err = time.ParseDuration(cfg.Timeout); err != nil || timeout <= 0 {
			return fmt.Errorf("config: timeout %q is not a positive duration", cfg.Timeout)
		}
	}
	logger := slog.New(slog.NewTextHandler(logOut, nil))

	client, err := sdk.New(&sdk.BackendConfig{
		Protocol:    sdk.ProtocolGRPC,
		Address:     cfg.Server,
		TLSCertFile: cfg.TLS.Cert,
		TLSKeyFile:  cfg.TLS.Key,
		TLSCAFile:   cfg.TLS.CA,
	})
	if err != nil {
		return fmt.Errorf("go-xkms client: %w", err)
	}
	defer func() { _ = client.Close() }()
	if err := client.Connect(ctx); err != nil {
		return fmt.Errorf("connect to go-xkms at %s: %w", cfg.Server, err)
	}

	backend, err := resolveBackend(ctx, client, cfg.Backend)
	if err != nil {
		return err
	}

	svc, err := kmsplugin.New(kmsplugin.Config{
		Client:      client,
		Backend:     backend,
		EncryptKey:  cfg.EncryptKey,
		DecryptKeys: cfg.DecryptKeys,
	})
	if err != nil {
		return err
	}
	if *checkStored != "" {
		return checkStoredRecords(ctx, svc, *checkStored, *provider, *wantKeyID, logOut)
	}

	l, err := socket.Listen(cfg.Socket)
	if err != nil {
		return err
	}
	srv := grpc.NewServer()
	kmsapi.RegisterKeyManagementServiceServer(srv, service.NewGRPCService(cfg.Socket, timeout, svc))

	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	logger.Info("serving the KMS v2 socket", "socket", cfg.Socket, "server", cfg.Server, "backend", backend, "encrypt_key", cfg.EncryptKey)

	select {
	case err := <-served:
		_ = l.Close()
		return fmt.Errorf("serve %s: %w", cfg.Socket, err)
	case <-ctx.Done():
	}
	stopped := make(chan struct{})
	go func() { srv.GracefulStop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(shutdownGrace):
		srv.Stop()
		<-stopped
	}
	<-served
	_ = l.Close()
	logger.Info("stopped")
	return nil
}

// checkStoredRecords checks every record of an etcd listing of Secrets
// against the service's configuration and prints the result to out. It
// prints "check complete" only when every record reads.
func checkStoredRecords(ctx context.Context, svc *kmsplugin.Service, path, provider, wantKeyID string, out io.Writer) error {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("check-stored: %w", err)
	}
	defer func() { _ = f.Close() }()
	res, err := svc.CheckStored(ctx, f, provider, wantKeyID)
	_, _ = io.WriteString(out, res.Summary())
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "check complete: %d records, every one readable by this configuration\n", res.Records)
	return nil
}

// loadConfig reads and checks the configuration file; unknown keys are
// refused so a misspelt key never falls back to a default.
// resolveBackend returns the backend the configuration names or, when it
// names none, the server's only backend: every call to go-xkms names one.
func resolveBackend(ctx context.Context, client sdk.Client, name string) (string, error) {
	if name != "" {
		return name, nil
	}
	resp, err := client.ListBackends(ctx)
	if err != nil {
		return "", fmt.Errorf("list the go-xkms backends: %w", err)
	}
	backends := resp.Backends
	if len(backends) != 1 {
		return "", fmt.Errorf("config: backend is required: go-xkms has %d backends", len(backends))
	}
	return backends[0].ID, nil
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	missing := map[string]string{
		"server":      cfg.Server,
		"tls.cert":    cfg.TLS.Cert,
		"tls.key":     cfg.TLS.Key,
		"tls.ca":      cfg.TLS.CA,
		"encrypt_key": cfg.EncryptKey,
		"socket":      cfg.Socket,
	}
	for _, k := range []string{"server", "tls.cert", "tls.key", "tls.ca", "encrypt_key", "socket"} {
		if missing[k] == "" {
			return nil, fmt.Errorf("config %s: %s is required", path, k)
		}
	}
	return &cfg, nil
}
