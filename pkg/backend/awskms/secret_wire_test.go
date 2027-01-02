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

//go:build awskms

package awskms

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// echoKMS answers Encrypt with the plaintext as the ciphertext and Decrypt the
// other way round. The first request fails when retry is set, so that the SDK
// sends its body again.
func echoKMS(t *testing.T, retry, chunked bool) string {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ KeyId, Plaintext, CiphertextBlob string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("read the request: %v", err)
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if requests.Add(1) == 1 && retry {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		answer := fmt.Sprintf(`{"KeyId":%q,"CiphertextBlob":%q}`, in.KeyId, in.Plaintext)
		if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".Decrypt") {
			answer = fmt.Sprintf(`{"KeyId":%q,"Plaintext":%q}`, in.KeyId, in.CiphertextBlob)
		}
		half := len(answer) / 2
		for _, part := range []string{answer[:half], answer[half:]} {
			if _, err := io.WriteString(w, part); err != nil {
				t.Errorf("write the answer: %v", err)
			}
			if chunked {
				w.(http.Flusher).Flush()
			}
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// sdkBuffers is the protocol of the SDK, which records the memory of the SDK's
// own serializer and response buffer, and the memory the response was received
// into, whoever owns it.
type sdkBuffers struct {
	smithyhttp.ClientProtocol
	request  []byte
	response [][]byte
	received [][]byte
	blobs    blobValues
	body     io.Reader
}

// watch puts one recorder between the SDK's protocol and what the backend's
// client has around it, and one around both.
func (b *sdkBuffers) watch(o *kms.Options) {
	if p, ok := o.Protocol.(*secretProtocol); ok {
		b.ClientProtocol = p.ClientProtocol
		o.Protocol = &secretProtocol{ClientProtocol: b}
	} else {
		b.ClientProtocol = o.Protocol
		o.Protocol = b
	}
	o.Protocol = &receivingProtocol{ClientProtocol: o.Protocol, buffers: b}
	o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
		return stack.Build.Add(middleware.BuildMiddlewareFunc("recordBody", func(
			ctx context.Context, in middleware.BuildInput, next middleware.BuildHandler,
		) (middleware.BuildOutput, middleware.Metadata, error) {
			b.body = in.Request.(*smithyhttp.Request).GetStream()
			return next.HandleBuild(ctx, in)
		}), middleware.After)
	})
}

type recordedInput struct {
	smithy.Serializable
	buffers *sdkBuffers
}

func (in recordedInput) Serialize(s smithy.ShapeSerializer) {
	in.Serializable.Serialize(s)
	buf := reflect.ValueOf(s).Elem().FieldByName("buf").Bytes()
	in.buffers.request = buf[:cap(buf)]
}

// recordedBody records the memory that gets bytes of the body.
type recordedBody struct {
	io.ReadCloser
	buffers *[][]byte
}

func (r recordedBody) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		*r.buffers = append(*r.buffers, p[:n])
	}
	return n, err
}

// receivingProtocol records the memory the response is received into.
type receivingProtocol struct {
	smithyhttp.ClientProtocol
	buffers *sdkBuffers
}

func (p *receivingProtocol) DeserializeResponse(
	ctx context.Context, schema *smithy.OperationSchema, types *smithy.TypeRegistry,
	resp *smithyhttp.Response, out smithy.Deserializable,
) error {
	resp.Body = recordedBody{resp.Body, &p.buffers.received}
	return p.ClientProtocol.DeserializeResponse(ctx, schema, types, resp, out)
}

func (b *sdkBuffers) SerializeRequest(
	ctx context.Context, schema *smithy.OperationSchema, in smithy.Serializable, req *smithyhttp.Request,
) error {
	return b.ClientProtocol.SerializeRequest(ctx, schema, recordedInput{in, b}, req)
}

func (b *sdkBuffers) DeserializeResponse(
	ctx context.Context, schema *smithy.OperationSchema, types *smithy.TypeRegistry,
	resp *smithyhttp.Response, out smithy.Deserializable,
) error {
	resp.Body = recordedBody{resp.Body, &b.response}
	if o, ok := out.(*blobOutput); ok {
		b.blobs = o.blobs
	}
	return b.ClientProtocol.DeserializeResponse(ctx, schema, types, resp, out)
}

// fragmentSize is the length of the shortest piece of a key's text that
// assertNoKey finds. A shorter one may be in other text by chance.
const fragmentSize = 8

// assertNoKey checks that the memory the response was received into is cleared
// to its last byte, and that the memory of the SDK, which also holds other
// text, has no piece of the text of key.
func (b *sdkBuffers) assertNoKey(t *testing.T, key []byte) {
	t.Helper()
	require.NotEmpty(t, b.request, "the serializer of the SDK was seen")
	require.NotEmpty(t, b.response, "the response buffer of the SDK was seen")
	b.assertReceivedCleared(t)

	text := base64.StdEncoding.EncodeToString(key)
	pieces := make(map[string]bool)
	for i := 0; i+fragmentSize <= len(text); i++ {
		pieces[text[i:i+fragmentSize]] = true
	}
	for _, buf := range append([][]byte{b.request}, b.response...) {
		for i := 0; i+fragmentSize <= len(buf); i++ {
			if pieces[string(buf[i:i+fragmentSize])] {
				assert.Fail(t, "a piece of the key is in a pooled buffer of the SDK", "at byte %d of %d", i, len(buf))
				break
			}
		}
	}
}

// assertReceivedCleared checks every byte that held the received response.
func (b *sdkBuffers) assertReceivedCleared(t *testing.T) {
	t.Helper()
	require.NotEmpty(t, b.received, "the memory the response was received into was seen")
	for _, buf := range b.received {
		left := len(buf) - bytes.Count(buf, []byte{0})
		assert.Zero(t, left, "bytes of the response that are not cleared, of %d", len(buf))
	}
}

// assertBodyCleared checks the request body that held the key.
func (b *sdkBuffers) assertBodyCleared(t *testing.T) {
	t.Helper()
	body, ok := b.body.(*requestBody)
	require.True(t, ok, "the request body can be cleared")
	assert.Equal(t, make([]byte, len(body.data)), body.data, "the request body is cleared")
	_, err := body.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.ErrClosedPipe)
}

// newBackends are the constructors of a backend whose client uses the server at
// endpoint.
var newBackends = map[string]func(endpoint string) (*Backend, error){
	"NewBackend": func(endpoint string) (*Backend, error) {
		return NewBackend(localConfig(endpoint))
	},
	"NewBackendWithClient": func(endpoint string) (*Backend, error) {
		config := localConfig(endpoint)
		return NewBackendWithClient(config, kms.New(kms.Options{
			Region:       config.Region,
			Credentials:  credentials.NewStaticCredentialsProvider(config.AccessKeyID, config.SecretAccessKey, ""),
			BaseEndpoint: aws.String(config.Endpoint),
		}))
	},
}

func localConfig(endpoint string) *Config {
	return &Config{
		Region:          "us-east-1",
		AccessKeyID:     "AKIASTATIC",
		SecretAccessKey: "static-secret",
		Endpoint:        endpoint,
		KeyStorage:      storage.New(),
		CertStorage:     storage.New(),
	}
}

// TestClient_LeavesNoKeyInPooledBuffers sends a key through the client of each
// constructor and the SDK's real serialization, and looks for the key in
// the buffers the SDK then gives back to its pools.
func TestClient_LeavesNoKeyInPooledBuffers(t *testing.T) {
	for name, newBackend := range newBackends {
		for _, size := range []int{1, 32, 4096} {
			for _, mode := range []struct {
				name           string
				retry, chunked bool
			}{{name: "plain"}, {name: "retried", retry: true}, {name: "chunked", chunked: true}} {
				t.Run(fmt.Sprintf("%s %d bytes %s", name, size, mode.name), func(t *testing.T) {
					b, err := newBackend(echoKMS(t, mode.retry, mode.chunked))
					require.NoError(t, err)
					t.Cleanup(func() { assert.NoError(t, b.Close()) })
					ctx := context.Background()
					require.NoError(t, b.initClient(ctx))

					key := make([]byte, size)
					_, err = rand.Read(key)
					require.NoError(t, err)

					sealing := &sdkBuffers{}
					sealed, err := b.client.Encrypt(ctx,
						&kms.EncryptInput{KeyId: aws.String("sealing-key"), Plaintext: key}, sealing.watch)
					require.NoError(t, err)
					assert.Equal(t, key, sealed.CiphertextBlob, "the server got the key")
					// Before Decrypt, which may use the same buffers again.
					sealing.assertNoKey(t, key)
					sealing.assertBodyCleared(t)

					unsealing := &sdkBuffers{}
					opened, err := b.client.Decrypt(ctx,
						&kms.DecryptInput{KeyId: aws.String("sealing-key"), CiphertextBlob: key}, unsealing.watch)
					require.NoError(t, err)
					assert.Equal(t, key, opened.Plaintext)
					assert.Equal(t, "sealing-key", aws.ToString(opened.KeyId))
					unsealing.assertNoKey(t, key)
					unsealing.assertBodyCleared(t)
				})
			}
		}
	}
}

// staticKMS returns a client of the SDK without the backend's protection,
// whose server gives answer to every request.
func staticKMS(t *testing.T, answer string) *kms.Client {
	t.Helper()
	return localKMS(t, func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, answer); err != nil {
			t.Errorf("write the answer: %v", err)
		}
	})
}

// localKMS returns a client of the SDK without the backend's protection, whose
// server is handler.
func localKMS(t *testing.T, handler http.HandlerFunc) *kms.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	return kms.New(kms.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider("AKIASTATIC", "static-secret", ""),
		BaseEndpoint: aws.String(server.URL),
	})
}

// reusedBuffer is a protocol that hands the buffer it read the response into to
// another user before it decodes the response.
type reusedBuffer struct {
	smithyhttp.ClientProtocol
	buf []byte
}

func (b *reusedBuffer) DeserializeResponse(
	ctx context.Context, schema *smithy.OperationSchema, types *smithy.TypeRegistry,
	resp *smithyhttp.Response, out smithy.Deserializable,
) error {
	n, err := io.ReadFull(resp.Body, b.buf)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("read the response into one buffer: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(bytes.Clone(b.buf[:n])))
	for i := range b.buf {
		b.buf[i] = 'x'
	}
	return b.ClientProtocol.DeserializeResponse(ctx, schema, types, resp, out)
}

// TestClient_LeavesReadBuffersAlone gives the buffer of a finished Read to
// another user, whose bytes must stay as they are.
func TestClient_LeavesReadBuffersAlone(t *testing.T) {
	client := staticKMS(t, `{"KeyId":"sealing-key","Plaintext":"c2VjcmV0"}`)
	reused := &reusedBuffer{buf: make([]byte, 1024)}
	out, err := client.Decrypt(context.Background(), &kms.DecryptInput{CiphertextBlob: []byte("sealed")},
		func(o *kms.Options) {
			reused.ClientProtocol = o.Protocol
			o.Protocol = reused
		}, withoutPooledSecrets)
	require.NoError(t, err)
	assert.Equal(t, "secret", string(out.Plaintext))
	assert.Equal(t, strings.Repeat("x", len(reused.buf)), string(reused.buf), "the buffer of the other user is unchanged")
}

// TestClient_DecodesLikeTheSDK compares the output with the one of a client
// without the protection.
func TestClient_DecodesLikeTheSDK(t *testing.T) {
	for name, answer := range map[string]string{
		"no body":         ``,
		"no member":       ` { } `,
		"spaces":          " {\n\t\"KeyId\" : \"a,}]\" , \"Plaintext\" : \"c2VjcmV0\" }\r\n",
		"escaped text":    `{"Plaintext":"\/\/\u002f\u002F\n","KeyId":"a\"\\b\u00e9"}`,
		"escaped name":    `{"Pl\u0061intext":"c2VjcmV0"}`,
		"two fields":      `{"CiphertextForRecipient":"c2Vj","KeyId":"a","Plaintext":"cmV0"}`,
		"null":            `{"Plaintext":null,"KeyId":null}`,
		"empty text":      `{"Plaintext":"","KeyId":""}`,
		"given twice":     `{"Plaintext":"c2Vj","Plaintext":"cmV0"}`,
		"unknown members": `{"x":{"Plaintext":["c2Vj",{"y":1}]},"KeyId":"a","plaintext":"c2Vj","z":-1.5e3}`,
	} {
		t.Run(name, func(t *testing.T) {
			client := staticKMS(t, answer)
			in := &kms.DecryptInput{CiphertextBlob: []byte("sealed")}
			want, err := client.Decrypt(context.Background(), in)
			require.NoError(t, err)
			got, err := client.Decrypt(context.Background(), in, withoutPooledSecrets)
			require.NoError(t, err)
			want.ResultMetadata, got.ResultMetadata = middleware.Metadata{}, middleware.Metadata{}
			assert.Equal(t, want, got)
		})
	}

	t.Run("nested members", func(t *testing.T) {
		client := staticKMS(t, `{"KeyMetadata":{"KeyId":"a","Description":"b","MultiRegion":false,"SigningAlgorithms":["ECDSA_SHA_256"]}}`)
		in := &kms.DescribeKeyInput{KeyId: aws.String("a")}
		want, err := client.DescribeKey(context.Background(), in)
		require.NoError(t, err)
		got, err := client.DescribeKey(context.Background(), in, withoutPooledSecrets)
		require.NoError(t, err)
		assert.Equal(t, want.KeyMetadata, got.KeyMetadata)
	})
}

// TestClient_LimitsTheResponse sends responses up to the limit and beyond it,
// with and without their length in the header.
func TestClient_LimitsTheResponse(t *testing.T) {
	for _, tc := range []struct {
		name     string
		size     int
		declared bool
		received int // of a response that is refused
	}{
		{name: "at the limit, declared", size: maxResponseSize, declared: true},
		{name: "at the limit, not declared", size: maxResponseSize},
		{name: "above the limit, declared", size: maxResponseSize + 1, declared: true},
		{name: "above the limit, not declared", size: 4 * maxResponseSize, received: maxResponseSize + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := localKMS(t, func(w http.ResponseWriter, _ *http.Request) {
				if tc.declared {
					w.Header().Set("Content-Length", strconv.Itoa(tc.size))
				} else {
					w.(http.Flusher).Flush()
				}
				const start, end = `{"Plaintext":"c2VjcmV0"`, `}`
				answer := start + strings.Repeat(" ", tc.size-len(start)-len(end)) + end
				if _, err := io.WriteString(w, answer); err != nil && tc.size <= maxResponseSize {
					t.Errorf("write the answer: %v", err)
				}
			})
			buffers := &sdkBuffers{}
			out, err := client.Decrypt(context.Background(), &kms.DecryptInput{CiphertextBlob: []byte("sealed")},
				withoutPooledSecrets, buffers.watch)
			if tc.size <= maxResponseSize {
				require.NoError(t, err)
				assert.Equal(t, "secret", string(out.Plaintext))
				buffers.assertReceivedCleared(t)
				return
			}

			var tooLong *responseSizeError
			require.ErrorAs(t, err, &tooLong)
			assert.Equal(t, maxResponseSize, tooLong.limit)
			assert.Empty(t, buffers.response, "the SDK gets nothing of the response")
			received := 0
			for _, buf := range buffers.received {
				received += len(buf)
			}
			assert.Equal(t, tc.received, received, "bytes read before the response is refused")
			if received > 0 {
				buffers.assertReceivedCleared(t)
			}
		})
	}
}

// TestNewBackendWithClient_KeepsTheClient checks what the constructor changes
// at the client it gets, and that it does so once.
func TestNewBackendWithClient_KeepsTheClient(t *testing.T) {
	newBackend := func(client KMSClient) *Backend {
		b, err := NewBackendWithClient(localConfig("http://127.0.0.1:1"), client)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, b.Close()) })
		return b
	}

	t.Run("client of the SDK", func(t *testing.T) {
		var calls atomic.Int32
		protocol := &reusedBuffer{buf: make([]byte, 1024)}
		transport := awshttp.NewBuildableClient().WithTimeout(time.Minute)
		own := staticKMS(t, `{"Plaintext":"c2VjcmV0"}`).Options()
		client := kms.New(own, func(o *kms.Options) {
			protocol.ClientProtocol = o.Protocol
			o.Protocol = protocol
			o.HTTPClient = transport
			o.AppID = "caller"
			o.RetryMaxAttempts = 7
			o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
				return stack.Initialize.Add(middleware.InitializeMiddlewareFunc("callerCount", func(
					ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler,
				) (middleware.InitializeOutput, middleware.Metadata, error) {
					calls.Add(1)
					return next.HandleInitialize(ctx, in)
				}), middleware.After)
			})
		})

		b := newBackend(client)
		protected, ok := b.client.(*kms.Client)
		require.True(t, ok)
		got, want := protected.Options(), client.Options()
		secret, ok := got.Protocol.(*secretProtocol)
		require.True(t, ok, "the client is protected")
		assert.Same(t, protocol, secret.ClientProtocol, "the protocol of the caller is kept")
		assert.Same(t, protocol, want.Protocol, "the client of the caller is not changed")
		assert.Same(t, transport, got.HTTPClient)
		assert.Equal(t, want.Region, got.Region)
		assert.Equal(t, want.BaseEndpoint, got.BaseEndpoint)
		assert.Equal(t, want.Credentials, got.Credentials)
		assert.Equal(t, "caller", got.AppID)
		assert.Equal(t, 7, got.Retryer.MaxAttempts())
		assert.Len(t, got.APIOptions, len(want.APIOptions)+1)

		out, err := b.client.Decrypt(context.Background(), &kms.DecryptInput{CiphertextBlob: []byte("sealed")})
		require.NoError(t, err)
		assert.Equal(t, "secret", string(out.Plaintext))
		assert.Equal(t, int32(1), calls.Load(), "the middleware of the caller ran")

		assert.Same(t, b.client, newBackend(b.client).client, "a protected client is used as it is")
	})

	t.Run("mock", func(t *testing.T) {
		mock := &MockKMSClient{}
		assert.Same(t, mock, newBackend(mock).client)
	})
}

// TestClient_MalformedResponse answers Decrypt with a plaintext in a body that
// does not decode.
func TestClient_MalformedResponse(t *testing.T) {
	const plaintext = "the plaintext of a sealed key"
	text := base64.StdEncoding.EncodeToString([]byte(plaintext))
	for name, answer := range map[string]string{
		"cut off":              `{"KeyId":"sealing-key","Plaintext":"` + text,
		"more after the end":   `{"Plaintext":"` + text + `"}"` + text + `"`,
		"only the text":        `"` + text + `"`,
		"not base64":           `{"Plaintext":"` + text + `!"}`,
		"escape in the text":   `{"Plaintext":"` + text + `\u00e9"}`,
		"a list":               `{"Plaintext":["` + text + `"]}`,
		"a number before text": `{"Plaintext":1"` + text + `"}`,
		"another field":        `{"Plaintext":"` + text + `","KeyId":["sealing-key"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			buffers := &sdkBuffers{}
			_, err := staticKMS(t, answer).Decrypt(context.Background(),
				&kms.DecryptInput{CiphertextBlob: []byte("sealed")}, withoutPooledSecrets, buffers.watch)
			var malformed *smithy.DeserializationError
			require.ErrorAs(t, err, &malformed)
			assert.NotContains(t, err.Error(), text)
			assert.NotContains(t, err.Error(), plaintext)

			buffers.assertReceivedCleared(t)
			for _, buf := range buffers.response {
				assert.NotContains(t, string(buf), text, "the SDK gets no plaintext")
			}
			for _, blob := range buffers.blobs {
				assert.Equal(t, make([]byte, len(blob)), blob, "the decoded plaintext is cleared")
			}
			if name == "another field" {
				assert.Len(t, buffers.blobs, 1, "the plaintext was decoded before the error")
			} else {
				assert.ErrorIs(t, err, ErrMalformedResponse)
			}
		})
	}
}
