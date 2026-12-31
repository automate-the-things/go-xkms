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
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

// flociRouteChild marks the process a route test starts to send its request.
const flociRouteChild = "XKMS_TEST_FLOCI_ROUTE_CHILD"

// TestMain keeps the emulator's names away from a proxy of the machine. The
// backend xkms.AutoInitialize builds uses the AWS SDK's default transport, and
// its configuration takes no other one, so the environment is the only place
// left to do it. net/http reads the proxy variables once, at the first request
// that asks for them: a test would be too late. Other hosts keep the proxy.
func TestMain(m *testing.M) {
	noProxy := os.Getenv("NO_PROXY")
	if noProxy == "" {
		noProxy = os.Getenv("no_proxy")
	}
	if err := os.Setenv("NO_PROXY", noProxy+",localhost,floci"); err != nil {
		fmt.Fprintln(os.Stderr, "keep the emulator away from the proxy:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// The shared client itself uses no proxy: its request reaches the checked
// endpoint also where the environment sends the emulator's name to a proxy.
func TestFlociRoute_SharedClient(t *testing.T) {
	if os.Getenv(flociRouteChild) == "" {
		requireDirectRoute(t)
		return
	}
	resolveToLoopback(t)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	client, _ := flociKMSClient(t)
	_, err := client.ListKeys(t.Context(), &kms.ListKeysInput{})
	require.NoError(t, err)

	assert.Equal(t, os.Getenv("HTTP_PROXY"), proxyOf(t, os.Getenv("AWS_ENDPOINT_URL")),
		"this process must have a proxy for the emulator, or the test shows nothing")
}

// The backend xkms.AutoInitialize builds reaches the checked endpoint although
// the machine has a proxy.
func TestFlociRoute_AutoInitialize(t *testing.T) {
	if os.Getenv(flociRouteChild) == "" {
		requireDirectRoute(t)
		return
	}
	resolveToLoopback(t)

	autoInitializeFloci(t)
	_, err := generateAutoInitKey(t.Context())
	require.ErrorIs(t, err, awskms.ErrMalformedResponse, "the stand-in answers without a key")

	assert.Empty(t, proxyOf(t, "http://LOCALHOST:4566"))
	assert.Equal(t, os.Getenv("HTTP_PROXY"), proxyOf(t, "http://kms.example.com"),
		"this process must have a proxy, or the test shows nothing")
}

// requireDirectRoute runs the calling test again in a process of its own,
// which has a proxy in its environment from the start and the endpoint under
// the emulator's compose name, and requires that a KMS request reached the
// endpoint and none the proxy. A loopback address would show nothing: net/http
// never sends one to a proxy.
func requireDirectRoute(t *testing.T) {
	t.Helper()
	authorization := make(chan string, 16)
	srv := newFlociStandIn(t, authorization)
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	self, err := os.Executable()
	require.NoError(t, err)
	child := exec.CommandContext(t.Context(), self, "-test.run=^"+t.Name()+"$", "-test.count=1")
	child.Env = append(os.Environ(),
		flociRouteChild+"=1",
		"AWS_ENDPOINT_URL=http://floci:"+u.Port(),
		"HTTP_PROXY="+proxy.URL, "http_proxy="+proxy.URL,
		"HTTPS_PROXY="+proxy.URL, "https_proxy="+proxy.URL,
		"NO_PROXY=", "no_proxy=",
	)
	output, err := child.CombinedOutput()
	assert.NoError(t, err, "%s", output)
	assert.Zero(t, proxied.Load(), "the proxy must get no request")
	require.NotEmpty(t, authorization, "the endpoint must get the KMS request")
	assert.Contains(t, <-authorization, "Credential="+flociCredential+"/")
}

// proxyOf returns the proxy the environment names for target, or "".
func proxyOf(t *testing.T, target string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	require.NoError(t, err)
	proxy, err := http.ProxyFromEnvironment(req)
	require.NoError(t, err)
	if proxy == nil {
		return ""
	}
	return proxy.String()
}

// resolveToLoopback makes every host name of this process resolve to the IPv4
// loopback address, without a name server.
func resolveToLoopback(t *testing.T) {
	t.Helper()
	previous := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = previous })
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				// The resolver reports a query that got no answer.
				_ = answerLoopback(server)
				_ = server.Close()
			}()
			return client, nil
		},
	}
}

// answerLoopback answers one DNS query in the TCP framing: an A question with
// the loopback address, any other with no record.
func answerLoopback(conn io.ReadWriter) error {
	var size uint16
	if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
		return err
	}
	query := make([]byte, size)
	if _, err := io.ReadFull(conn, query); err != nil {
		return err
	}
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil {
		return err
	}
	message.Response = true
	message.Additionals = nil
	for _, question := range message.Questions {
		if question.Type == dnsmessage.TypeA {
			message.Answers = append(message.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET},
				Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
			})
		}
	}
	answer, err := message.Pack()
	if err != nil {
		return err
	}
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(answer)))
	_, err = conn.Write(append(framed, answer...))
	return err
}
