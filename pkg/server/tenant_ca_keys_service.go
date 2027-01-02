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

package server

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TenantCAKeys returns the server's one tenant CA key service: tenant root and
// intermediate CA keys and certificates, held in the server's default backend
// and addressed by tenant and CA identifier. It is built on the first call and
// the same instance is returned on every call, so ACME, the tenant admin
// service and XKMSService sign with the same keys. The backend is resolved on
// each use, so the service may be built before the backends are loaded.
func (s *Server) TenantCAKeys() *backendkms.Service {
	s.caKeyServiceOnce.Do(func() {
		s.caKeyService = backendkms.New(func() (xkms.Backend, error) {
			name, b, err := s.namedTenantCAKeyBackend()
			if err != nil {
				return nil, err
			}
			return namedKeyBackend{Backend: b, name: name, server: s}, nil
		})
	})
	return s.caKeyService
}

// namedKeyBackend is a key backend with the name it is configured under, by
// which the key service tells one backend from another of the same type.
type namedKeyBackend struct {
	xkms.Backend
	name   string
	server *Server
}

// NamedKeyBackend returns the backend and its name to the key service.
func (b namedKeyBackend) NamedKeyBackend() (string, xkms.Backend) { return b.name, b.Backend }

// KeyOwner names this server among those that share its tenant records, for the
// key service to tell on which of them a key is held: by its cluster node ID,
// which no other member has and which stays the same, or as the only one. Where
// the records are in a remote datastore, which other servers may share, it is a
// random name this server keeps under its own datastore.path. It is empty when
// there is no such path or the name cannot be kept there: nothing then tells
// this server from the others.
func (b namedKeyBackend) KeyOwner() string {
	cfg := b.server.config
	switch {
	case cfg == nil:
		return ""
	case strings.EqualFold(cfg.Datastore.Mode, "remote"):
		if cfg.Datastore.Path == "" {
			return ""
		}
		name, err := keptServerName(cfg.Datastore.Path)
		if err != nil {
			if b.server.logger != nil {
				b.server.logger.Error("This server cannot name itself as the holder of its keys", "error", err)
			}
			return ""
		}
		return "server-" + name
	case !strings.EqualFold(cfg.Datastore.Mode, "standalone"):
		return ""
	case cfg.Cluster.Enabled:
		return "node-" + strconv.FormatUint(cfg.Cluster.NodeID, 10)
	}
	return "standalone"
}

// serverNameFile holds, under datastore.path, the name of a server whose
// records are in a remote datastore.
const serverNameFile = "server-name"

// errServerName is returned when the file of a server's name holds none.
var errServerName = errors.New("the file holds no server name")

// keptServerName returns the random name kept in dir, and makes one when there
// is none. The name is complete and on disk before it is returned, and of two
// processes that make one at the same time both return the one that was first.
func keptServerName(dir string) (string, error) {
	path := filepath.Join(dir, serverNameFile)
	name, err := readServerName(path)
	if !errors.Is(err, os.ErrNotExist) {
		return name, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := makeServerName(dir, path); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	return readServerName(path)
}

// makeServerName writes a new name to a file of its own in dir and links it to
// path, which fails with os.ErrExist when a name is there already.
func makeServerName(dir, path string) (err error) {
	tmp, err := os.CreateTemp(dir, serverNameFile+"-*")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.Remove(tmp.Name())) }()
	_, err = tmp.WriteString(rand.Text() + "\n")
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Link(tmp.Name(), path)
}

// readServerName returns the name kept at path once its directory entry is on
// disk: a name that a power loss could still take away is never used.
func readServerName(path string) (string, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(string(data))
	if len(name) != len(rand.Text()) || strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
		return "", fmt.Errorf("%w: %s", errServerName, path)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return "", err
	}
	return name, nil
}

// TenantTPM returns the TPM that makes the keys of tenantID, for the key service
// to ask what keys it makes: the tenant's virtual TPM where it has one, else the
// one the backend uses. It makes no scope for a tenant that has none yet, whose
// first key does. The returned function closes the TPM. Without a TPM policy
// service it returns nil: tenants have no TPM of their own.
func (b namedKeyBackend) TenantTPM(ctx context.Context, tenantID string) (pkgtpm2.TrustedPlatformModule, func() error, error) {
	policies := b.server.TPMPolicyService()
	if policies == nil {
		return nil, nil, nil
	}
	mode, err := policies.Mode(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	switch mode {
	case tpmpolicy.ModeNone:
		return nil, nil, tpmpolicy.ErrTPMModeNone
	case tpmpolicy.ModeVTPM:
		// Only a scope that is there has this mode: it is opened, not made.
	default:
		host, ok := b.KeyProvider().(interface {
			TPM() pkgtpm2.TrustedPlatformModule
		})
		if !ok || host.TPM() == nil {
			return nil, nil, nil
		}
		return host.TPM(), func() error { return nil }, nil
	}
	scope, err := policies.ScopeTPM(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	return scope.TPM, scope.Close, nil
}
