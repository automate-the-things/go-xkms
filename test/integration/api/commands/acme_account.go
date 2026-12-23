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

package commands

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"time"

	"golang.org/x/crypto/acme"
)

// acmeDirectoryURL is the RFC 8555 directory of the api stack's ACME
// protocol listener (config.test.yaml acme.https_addr and external_url). The
// runner shares the compose network with xkms-server, so the port needs no
// host mapping.
const acmeDirectoryURL = "https://xkms-server:8555/acme/directory"

// acmeAccountIDPlaceholder names the account ID registerACMEAccount returns
// for acme account get and disable.
const acmeAccountIDPlaceholder = capturePlaceholderPrefix + "acme-account-id"

// acmeRegisterTimeout bounds one account registration.
const acmeRegisterTimeout = 30 * time.Second

// prepareACMEAccount is the Prepare step of acme account get: it registers a
// fresh ACME account (RFC 8555 newAccount, no order) on the stack's ACME
// listener, so the account cells name an account that exists.
func prepareACMEAccount(ctx context.Context, r *TestRunner) (map[string]string, error) {
	id, err := RegisterACMEAccount(ctx, acmeDirectoryURL, r.TLSCACert)
	if err != nil {
		return nil, err
	}
	return map[string]string{acmeAccountIDPlaceholder: id}, nil
}

// RegisterACMEAccount registers a new ACME account with a fresh P-256 key at
// the directory directoryURL, trusting the CA certificate in caFile, and
// returns the account's numeric ID (the last segment of its account URL,
// the ID xkmsctl acme account get takes).
func RegisterACMEAccount(ctx context.Context, directoryURL, caFile string) (string, error) {
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return "", fmt.Errorf("acme account: read CA %s: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return "", fmt.Errorf("acme account: CA %s holds no PEM certificate", caFile)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("acme account: generate account key: %w", err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &acme.Client{
		Key:          key,
		DirectoryURL: directoryURL,
		HTTPClient:   &http.Client{Transport: transport},
	}
	ctx, cancel := context.WithTimeout(ctx, acmeRegisterTimeout)
	defer cancel()
	account, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	if err != nil {
		return "", fmt.Errorf("acme account: register at %s: %w", directoryURL, err)
	}
	id, err := acmeAccountIDFromURL(account.URI)
	if err != nil {
		return "", fmt.Errorf("acme account: register at %s: %w", directoryURL, err)
	}
	return id, nil
}

// acmeAccountIDFromURL returns the numeric ID that ends an account URL
// (<base>/acme/account/<id>, pkg/acme/server/handlers accountURL). Any other
// form is an error: a cell never runs with a guessed ID.
func acmeAccountIDFromURL(accountURL string) (string, error) {
	if accountURL == "" {
		return "", errors.New("account URL is empty")
	}
	u, err := url.Parse(accountURL)
	if err != nil {
		return "", fmt.Errorf("account URL %q: %w", accountURL, err)
	}
	dir, last := path.Split(u.Path)
	if path.Base(path.Clean(dir)) != "account" {
		return "", fmt.Errorf("account URL %q does not end in /account/<id>", accountURL)
	}
	if _, err := strconv.ParseUint(last, 10, 64); err != nil {
		return "", fmt.Errorf("account URL %q: ID %q is not numeric: %w", accountURL, last, err)
	}
	return last, nil
}
