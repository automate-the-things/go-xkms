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

// Command xkms-kubernetes-signer serves the Kubernetes API server's external
// service-account token signer (ExternalJWTSigner) on a private Unix socket.
// Tokens are signed inside go-xkms by a key of the caller's tenant, reached
// over gRPC with mutual TLS; the tenant comes from the client certificate,
// so the signer reaches only that tenant's keys. No key material is held or
// written by this process: it sends each token's digest to go-xkms and
// publishes the public keys go-xkms lists.
//
// Usage:
//
//	xkms-kubernetes-signer -config /etc/xkms/kubernetes-signer.yaml
package main

import (
	"bytes"
	"context"
	"encoding/json"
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
	externaljwtv1 "k8s.io/externaljwt/apis/v1"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/socket"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/tokensigner"
	sdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// shutdownGrace is how long in-flight calls may finish after a stop signal.
const shutdownGrace = 5 * time.Second

// Config is the signer's one configuration file.
type Config struct {
	// Server is the host:port of xkmsd's gRPC listener.
	Server string `yaml:"server"`

	// TLS names the client certificate, its key and the CA that signed
	// the server's certificate. The certificate decides the tenant.
	TLS TLSConfig `yaml:"tls"`

	// Backend names the go-xkms backend holding the key; empty selects the
	// server's default backend.
	Backend string `yaml:"backend,omitempty"`

	// Key names the signing key. Its versions are published as
	// "<key>/<version>".
	Key string `yaml:"key"`

	// MaxTokenLifetime is the longest token lifetime the API server may
	// request (a Go duration of whole seconds, at least 10m).
	MaxTokenLifetime string `yaml:"max_token_lifetime"`

	// Socket is the path of the ExternalJWTSigner Unix socket.
	Socket string `yaml:"socket"`

	// OperatorPolicy and TenantPolicy are optional paths of files that each
	// hold one cryptographic agility policy in its JSON form: the
	// operator's and the key's tenant's. A token is signed only under an
	// algorithm both allow for the service-account-token use. An absent
	// key limits nothing. They are kept as YAML nodes so that a key present
	// with a null value is told from an absent one (policyPath).
	OperatorPolicy yaml.Node `yaml:"operator_policy,omitempty"`
	TenantPolicy   yaml.Node `yaml:"tenant_policy,omitempty"`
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
		fmt.Fprintln(os.Stderr, "xkms-kubernetes-signer:", err)
		os.Exit(1)
	}
}

// run loads the configuration named by -config, connects to go-xkms and
// serves the signer socket until ctx is done.
func run(ctx context.Context, args []string, logOut io.Writer) error {
	fs := flag.NewFlagSet("xkms-kubernetes-signer", flag.ContinueOnError)
	fs.SetOutput(logOut)
	path := fs.String("config", "", "path of the configuration file")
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
	lifetime, err := time.ParseDuration(cfg.MaxTokenLifetime)
	if err != nil {
		return fmt.Errorf("config: max_token_lifetime %q: %w", cfg.MaxTokenLifetime, err)
	}
	operatorPath, err := policyPath("operator_policy", &cfg.OperatorPolicy)
	if err != nil {
		return fmt.Errorf("config %s: %w", *path, err)
	}
	tenantPath, err := policyPath("tenant_policy", &cfg.TenantPolicy)
	if err != nil {
		return fmt.Errorf("config %s: %w", *path, err)
	}
	operator, err := loadPolicy("operator_policy", operatorPath)
	if err != nil {
		return err
	}
	tenant, err := loadPolicy("tenant_policy", tenantPath)
	if err != nil {
		return err
	}
	// A tenant policy may only narrow the operator's. This is checked before
	// the client exists, so nothing is connected when it does not.
	if err := policystore.Within(tenant, operator); err != nil {
		return fmt.Errorf("config: tenant_policy %s against operator_policy %s: %w", tenantPath, operatorPath, err)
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

	// New reads the key's versions, so a key the tenant does not hold, or
	// one that signs with an algorithm the API server refuses, stops the
	// signer before its socket exists.
	svc, err := tokensigner.New(ctx, &tokensigner.Config{
		Client:           client,
		Backend:          cfg.Backend,
		KeyID:            cfg.Key,
		MaxTokenLifetime: lifetime,
		OperatorPolicy:   operator,
		TenantPolicy:     tenant,
	})
	if err != nil {
		return fmt.Errorf("key %s: %w", cfg.Key, err)
	}

	l, err := socket.Listen(cfg.Socket)
	if err != nil {
		return err
	}
	srv := grpc.NewServer()
	externaljwtv1.RegisterExternalJWTSignerServer(srv, svc)

	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	logger.Info("serving the ExternalJWTSigner socket", "socket", cfg.Socket, "server", cfg.Server,
		"key", cfg.Key, "max_token_lifetime", lifetime,
		"operator_policy", policyState(operatorPath), "tenant_policy", policyState(tenantPath))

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

// policyState is the start log's word for a policy key: the file it names,
// or "unset" when the key is absent and the policy limits nothing.
func policyState(path string) string {
	if path == "" {
		return "unset"
	}
	return path
}

// policyPath returns the path the configuration key key holds, or "" when
// the key is absent. A key that is present but empty or null is refused: it
// states a policy and names none, and must not start an unlimited signer.
func policyPath(key string, node *yaml.Node) (string, error) {
	if node.IsZero() {
		return "", nil
	}
	var path string
	if err := node.Decode(&path); err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	if path == "" {
		return "", fmt.Errorf("%s is present but names no file", key)
	}
	return path, nil
}

// loadPolicy reads the cryptographic agility policy in the file path names
// for the configuration key key. An empty path is an absent key: no policy,
// which limits nothing. The file holds exactly one policy in its JSON form;
// null, an unknown field, anything after the value or a policy Validate
// refuses is an error naming the key and the path.
func loadPolicy(key, path string) (*cryptoagility.Policy, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("config: %s %s: %w", key, path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p *cryptoagility.Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("config: %s %s: %w", key, path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %s %s: data after the policy", key, path)
	}
	if p == nil {
		return nil, fmt.Errorf("config: %s %s: the file holds null, not a policy", key, path)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("config: %s %s: %w", key, path, err)
	}
	return p, nil
}

// loadConfig reads and checks the configuration file; unknown keys are
// refused so a misspelt key never falls back to a default. A second YAML
// document is refused too: its settings would otherwise be ignored.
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
	var next yaml.Node
	switch err := dec.Decode(&next); {
	case err == nil:
		return nil, fmt.Errorf("config %s: more than one YAML document", path)
	case !errors.Is(err, io.EOF):
		return nil, fmt.Errorf("config %s: after the first YAML document: %w", path, err)
	}
	required := []struct{ name, value string }{
		{"server", cfg.Server},
		{"tls.cert", cfg.TLS.Cert},
		{"tls.key", cfg.TLS.Key},
		{"tls.ca", cfg.TLS.CA},
		{"key", cfg.Key},
		{"max_token_lifetime", cfg.MaxTokenLifetime},
		{"socket", cfg.Socket},
	}
	for _, r := range required {
		if r.value == "" {
			return nil, fmt.Errorf("config %s: %s is required", path, r.name)
		}
	}
	return &cfg, nil
}
