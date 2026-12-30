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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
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
// own serializer and response buffer.
type sdkBuffers struct {
	smithyhttp.ClientProtocol
	request  []byte
	response [][]byte
	body     io.Reader
}

// watch puts the recorder between the SDK's protocol and what the backend's
// client has around it.
func (b *sdkBuffers) watch(o *kms.Options) {
	if p, ok := o.Protocol.(*secretProtocol); ok {
		b.ClientProtocol = p.ClientProtocol
		o.Protocol = &secretProtocol{ClientProtocol: b}
	} else {
		b.ClientProtocol = o.Protocol
		o.Protocol = b
	}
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

type recordedBody struct {
	io.ReadCloser
	buffers *sdkBuffers
}

func (r recordedBody) Read(p []byte) (int, error) {
	r.buffers.response = append(r.buffers.response, p)
	return r.ReadCloser.Read(p)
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
	resp.Body = recordedBody{resp.Body, b}
	return b.ClientProtocol.DeserializeResponse(ctx, schema, types, resp, out)
}

// assertNoKey checks the memory the SDK used for the text of key.
func (b *sdkBuffers) assertNoKey(t *testing.T, key []byte) {
	t.Helper()
	text := base64.StdEncoding.EncodeToString(key)
	require.NotEmpty(t, b.request, "the serializer of the SDK was seen")
	require.NotEmpty(t, b.response, "the response buffer of the SDK was seen")
	assert.False(t, bytes.Contains(b.request, []byte(text)), "the key is in the pooled serializer")
	for _, buf := range b.response {
		assert.False(t, bytes.Contains(buf, []byte(text)), "the key is in the pooled response buffer")
	}
}

// TestClient_LeavesNoKeyInPooledBuffers sends a key through the client the
// backend builds and the SDK's real serialization, and looks for the key in
// the buffers the SDK then gives back to its pools.
func TestClient_LeavesNoKeyInPooledBuffers(t *testing.T) {
	for _, size := range []int{1, 32, 4096} {
		for _, mode := range []struct {
			name           string
			retry, chunked bool
		}{{name: "plain"}, {name: "retried", retry: true}, {name: "chunked", chunked: true}} {
			t.Run(fmt.Sprintf("%d bytes %s", size, mode.name), func(t *testing.T) {
				b, err := NewBackend(&Config{
					Region:          "us-east-1",
					AccessKeyID:     "AKIASTATIC",
					SecretAccessKey: "static-secret",
					Endpoint:        echoKMS(t, mode.retry, mode.chunked),
					KeyStorage:      storage.New(),
					CertStorage:     storage.New(),
				})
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

				unsealing := &sdkBuffers{}
				opened, err := b.client.Decrypt(ctx,
					&kms.DecryptInput{KeyId: aws.String("sealing-key"), CiphertextBlob: key}, unsealing.watch)
				require.NoError(t, err)
				assert.Equal(t, key, opened.Plaintext)
				assert.Equal(t, "sealing-key", aws.ToString(opened.KeyId))

				if size == 1 {
					return // too short to tell from other text
				}
				sealing.assertNoKey(t, key)
				unsealing.assertNoKey(t, key)
				body, ok := sealing.body.(*requestBody)
				require.True(t, ok, "the request body can be cleared")
				assert.Equal(t, make([]byte, len(body.data)), body.data, "the request body is cleared")
				_, err = body.Read(make([]byte, 1))
				assert.ErrorIs(t, err, io.ErrClosedPipe)
			})
		}
	}
}
