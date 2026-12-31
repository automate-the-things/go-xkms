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

//go:build integration && awskms

package integration

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/stretchr/testify/require"
)

const (
	flociDefaultEndpoint = "http://localhost:4566"
	flociDefaultRegion   = "us-east-1"
	flociHealthPath      = "/_floci/health"
	flociHealthTimeout   = 5 * time.Second

	// flociCredential is the access key ID and the secret access key the
	// suite's compose file sets. The emulator accepts any value, a live
	// account does not accept this one.
	flociCredential = "test"
)

var (
	errFlociEndpointURL  = errors.New("the endpoint is not an http or https URL without user info, query or fragment")
	errFlociEndpointHost = errors.New("the endpoint's host is not loopback, localhost or floci")
	errFlociEndpointPath = errors.New("the endpoint's path has an empty or a dot segment")
	errFlociHealth       = errors.New("the endpoint does not answer as the Floci emulator")
)

// flociEndpoint returns the endpoint of the Floci emulator and the region it
// serves. The emulator tests create keys, so an endpoint that is not the
// emulator fails the test before it can send a KMS request.
func flociEndpoint(t *testing.T) (endpoint, region string) {
	t.Helper()
	endpoint, err := resolveFlociEndpoint(t.Context())
	require.NoError(t, err, "these tests run against the Floci emulator only")
	region = os.Getenv("AWS_REGION")
	if region == "" {
		region = flociDefaultRegion
	}
	return endpoint, region
}

// flociKMSClient returns a KMS client for the Floci emulator and the region
// it serves. The client is built from fixed options: it reads no credential,
// profile, service endpoint or proxy of the machine.
func flociKMSClient(t *testing.T) (*kms.Client, string) {
	t.Helper()
	endpoint, region := flociEndpoint(t)
	return kms.New(kms.Options{
		Region:       region,
		BaseEndpoint: aws.String(endpoint),
		Credentials:  credentials.NewStaticCredentialsProvider(flociCredential, flociCredential, ""),
		HTTPClient: awshttp.NewBuildableClient().WithTransportOptions(func(transport *http.Transport) {
			transport.Proxy = nil
		}),
	}), region
}

// flociForwarder starts a server on a loopback address that sends each request
// on to the endpoint without a proxy, and returns the endpoint to use in its
// place. It is for a client whose transport a test cannot set: net/http never
// sends a loopback address to a proxy, so the client needs no change to the
// environment, and every other host keeps the machine's proxy. The path and the
// signed Host header arrive as the client sent them.
func flociForwarder(t *testing.T, endpoint string) string {
	t.Helper()
	target, err := checkFlociURL(endpoint)
	require.NoError(t, err)
	transport := &http.Transport{DisableCompression: true}
	t.Cleanup(transport.CloseIdleConnections)
	srv := httptest.NewServer(&httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host = target.Scheme, target.Host
		},
		Transport: transport,
	})
	t.Cleanup(srv.Close)
	return srv.URL + target.EscapedPath()
}

// resolveFlociEndpoint picks the endpoint from AWS_ENDPOINT_URL, then
// FLOCI_ENDPOINT, then the default, and returns it only if it is the
// emulator. The error names the variable to set.
func resolveFlociEndpoint(ctx context.Context) (string, error) {
	endpoint, source := flociDefaultEndpoint, "the default endpoint "+flociDefaultEndpoint
	for _, name := range []string{"AWS_ENDPOINT_URL", "FLOCI_ENDPOINT"} {
		if value := os.Getenv(name); value != "" {
			endpoint, source = value, name
			break
		}
	}
	u, err := checkFlociURL(endpoint)
	if err == nil {
		err = checkFlociHealth(ctx, u)
	}
	if err != nil {
		return "", fmt.Errorf("%s is refused, set AWS_ENDPOINT_URL to the Floci emulator, such as %s: %w",
			source, flociDefaultEndpoint, err)
	}
	return endpoint, nil
}

// checkFlociURL parses an endpoint and refuses one whose host cannot be the
// emulator. It sends nothing, and its errors do not repeat the endpoint, which
// may carry a password. An empty query or fragment is refused too: url.Parse
// keeps no trace of a lone "#", so the raw endpoint is searched. A path that is
// not in its clean form is refused as well: the health probe cleans it and the
// KMS clients do not, so the two would ask different servers behind one host.
func checkFlociURL(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || strings.ContainsAny(endpoint, "?#") {
		return nil, errFlociEndpointURL
	}
	if asked := strings.TrimSuffix(u.EscapedPath(), "/") + flociHealthPath; path.Clean(asked) != asked {
		return nil, errFlociEndpointPath
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") || strings.EqualFold(host, "floci") {
		return u, nil
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsLoopback() {
		return u, nil
	}
	return nil, errFlociEndpointHost
}

// checkFlociHealth requires the emulator's own health path to answer 200. It
// asks the endpoint itself: no proxy, and no redirect followed. The health path
// is joined to the endpoint's path, so nothing else in the endpoint can take it
// up.
func checkFlociHealth(ctx context.Context, endpoint *url.URL) error {
	ctx, cancel := context.WithTimeout(ctx, flociHealthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.JoinPath(flociHealthPath).String(), http.NoBody)
	if err != nil {
		return fmt.Errorf("%w: %w", errFlociHealth, err)
	}
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", errFlociHealth, err)
	}
	if err := resp.Body.Close(); err != nil {
		return fmt.Errorf("%w: %w", errFlociHealth, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s answered %s", errFlociHealth, flociHealthPath, resp.Status)
	}
	return nil
}
