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

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"os"
	"path/filepath"
	"sort"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
)

// offlineCARequestsDir and offlineCAIssuedDir, under the data directory, are
// the local bootstrap path of a CA waiting for its offline root (#3426): the
// daemon writes the signing request of each waiting child of the root to the
// first, and imports every certificate the operator places in the second.
//
// It is the path a fresh deployment needs when no administrator exists yet:
// first-boot creates the administrator only after the import, so the
// protected `ca requests` / `ca import` API has no authorized caller. Access
// to the data directory is the authentication, as it is for the
// administrator credential first-boot writes there. The same directory names
// serve the first node of a cluster (pkg/trust/clusterca).
const (
	offlineCARequestsDir = "offline-ca-requests"
	offlineCAIssuedDir   = "offline-ca-issued"
)

// syncOfflineCAFiles imports every certificate staged in the issued
// directory, then writes the signing request of each child still waiting to
// the requests directory. A certificate that does not import is logged and
// left in place; the operator replaces it. A no-op when the CA is not an
// offline root's hierarchy, or there is no data directory.
func (s *Server) syncOfflineCAFiles(ctx context.Context) {
	offline, ok := s.ca.(ca.OfflineRootCA)
	if !ok || s.config == nil || s.config.Datastore.Path == "" {
		return
	}
	dataDir := s.config.Datastore.Path

	issuedDir := filepath.Join(dataDir, offlineCAIssuedDir)
	entries, err := os.ReadDir(issuedDir)
	if err != nil && !os.IsNotExist(err) {
		s.logger.Warn("offline CA: issued directory unreadable", slog.String("dir", issuedDir), slog.Any("error", err))
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(issuedDir, name)
		data, err := os.ReadFile(path) // #nosec G304 - operator-staged file under the data directory
		if err != nil {
			s.logger.Warn("offline CA: staged certificate unreadable", slog.String("file", path), slog.Any("error", err))
			continue
		}
		cn, err := offline.ImportIssuedCA(ctx, data)
		if err != nil {
			s.logger.Warn("offline CA: staged certificate not imported", slog.String("file", path), slog.Any("error", err))
			continue
		}
		s.logger.Info("offline CA: staged certificate imported", slog.String("file", path), slog.String("identity", cn))
	}

	requests, err := offline.OfflineSigningRequests(ctx)
	if err != nil {
		s.logger.Warn("offline CA: signing requests unavailable", slog.Any("error", err))
		return
	}
	if len(requests) == 0 {
		return
	}
	requestsDir := filepath.Join(dataDir, offlineCARequestsDir)
	if err := os.MkdirAll(requestsDir, 0o700); err != nil {
		s.logger.Warn("offline CA: requests directory not created", slog.String("dir", requestsDir), slog.Any("error", err))
		return
	}
	for _, r := range requests {
		path := filepath.Join(requestsDir, offlineCARequestFileName(r.CommonName))
		if err := fsutil.WriteFileAtomic(path, r.CSR, 0o600); err != nil {
			s.logger.Warn("offline CA: signing request not written", slog.String("file", path), slog.Any("error", err))
		}
	}
}

// offlineCARequestFileName names the request file of an identity: its common
// name with every character other than a letter, a digit, '-' or '.'
// replaced by '_', then the first 16 hex digits of the SHA-256 of the full
// common name, so distinct names never share a file.
func offlineCARequestFileName(cn string) string {
	name := []rune(cn)
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
		default:
			name[i] = '_'
		}
	}
	sum := sha256.Sum256([]byte(cn))
	return string(name) + "-" + hex.EncodeToString(sum[:8]) + ".csr.pem"
}
