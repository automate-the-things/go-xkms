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
	"errors"
	"io"
	"slices"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

const (
	// placeholderSize is the length of the random value that stands for a
	// binary field while the SDK serializes a request.
	placeholderSize = 32
	// minResponseBuffer is the smallest buffer a response is read into.
	minResponseBuffer = 8 * 1024
)

// withoutPooledSecrets keeps the plaintexts of requests and responses out of
// the buffers the SDK pools. The SDK gives its JSON serializer and its response
// buffer back to a pool without clearing them, so the base64 text of a key
// would stay there after the caller wiped the key. It does not reach the
// buffers of net/http and crypto/tls.
func withoutPooledSecrets(o *kms.Options) {
	o.Protocol = &secretProtocol{ClientProtocol: o.Protocol}
	o.APIOptions = append(slices.Clone(o.APIOptions), func(stack *middleware.Stack) error {
		return stack.Initialize.Add(
			middleware.InitializeMiddlewareFunc("xkmsWipeRequestBody", wipeRequestBody), middleware.Before)
	})
}

// requestBodyKey is the context key of the requestBody of an operation.
type requestBodyKey struct{}

// wipeRequestBody clears the request body when the operation is over, which is
// after its last retry.
func wipeRequestBody(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (
	middleware.InitializeOutput, middleware.Metadata, error,
) {
	body := &requestBody{}
	defer body.wipe()
	return next.HandleInitialize(context.WithValue(ctx, requestBodyKey{}, body), in)
}

// secretProtocol is the wire protocol of the SDK, with binary fields kept out
// of its serializer and its response buffer cleared before it is pooled.
type secretProtocol struct {
	smithyhttp.ClientProtocol
}

// SerializeRequest lets the SDK serialize the request with a random placeholder
// for each binary field, and puts the fields into the finished body.
func (p *secretProtocol) SerializeRequest(
	ctx context.Context, schema *smithy.OperationSchema, in smithy.Serializable, req *smithyhttp.Request,
) error {
	body, ok := ctx.Value(requestBodyKey{}).(*requestBody)
	if !ok {
		return &smithy.SerializationError{Err: &errs.Message{Msg: "the request has no body to clear"}}
	}
	fields := &blobFields{Serializable: in}
	if err := p.ClientProtocol.SerializeRequest(ctx, schema, fields, req); err != nil {
		return err
	}
	if len(fields.blobs) == 0 {
		return nil
	}
	template, err := io.ReadAll(req.GetStream())
	if err != nil {
		return &smithy.SerializationError{Err: err}
	}
	data, err := fields.fill(template)
	if err != nil {
		return &smithy.SerializationError{Err: err}
	}
	body.set(data)
	filled, err := req.SetStream(body)
	if err != nil {
		return &smithy.SerializationError{Err: err}
	}
	*req = *filled
	return nil
}

// DeserializeResponse reads the response itself and hands it to the SDK in one
// piece, so that every byte the SDK's buffer gets is known and can be cleared
// before the buffer goes back to its pool.
func (p *secretProtocol) DeserializeResponse(
	ctx context.Context, schema *smithy.OperationSchema, types *smithy.TypeRegistry,
	resp *smithyhttp.Response, out smithy.Deserializable,
) error {
	data, err := readSecret(resp.Body, resp.ContentLength)
	defer clear(data)
	if err != nil {
		return &smithy.DeserializationError{Err: err}
	}

	received, length := resp.Body, resp.ContentLength
	defer func() { resp.Body, resp.ContentLength = received, length }()
	reader := &responseReader{data: data}
	resp.Body, resp.ContentLength = io.NopCloser(reader), int64(len(data))
	return p.ClientProtocol.DeserializeResponse(ctx, schema, types, resp, &wipedOutput{Deserializable: out, reader: reader})
}

// readSecret reads r to its end and leaves no copy of it but the returned one,
// which it also returns, as far as it was read, next to an error.
func readSecret(r io.Reader, length int64) ([]byte, error) {
	size := minResponseBuffer
	if length >= minResponseBuffer && length < 1<<20 {
		size = int(length) + 1
	}
	data := make([]byte, 0, size)
	for {
		n, err := r.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if errors.Is(err, io.EOF) {
			return data, nil
		}
		if err != nil {
			return data, err
		}
		if len(data) == cap(data) {
			grown := append(make([]byte, 0, 2*cap(data)), data...)
			clear(data)
			data = grown
		}
	}
}

// responseReader reads data and remembers the memory it was copied to.
type responseReader struct {
	data   []byte
	copies [][]byte
}

func (r *responseReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	r.copies = append(r.copies, p[:n])
	return n, nil
}

// wipedOutput clears the SDK's copy of the response once the output is read
// from it. The SDK pools the buffer only after Deserialize has returned.
type wipedOutput struct {
	smithy.Deserializable
	reader *responseReader
}

func (o *wipedOutput) Deserialize(d smithy.ShapeDeserializer) error {
	defer func() {
		for _, c := range o.reader.copies {
			clear(c)
		}
	}()
	return o.Deserializable.Deserialize(d)
}

// blobField is a binary field of a request and the text that stands for it.
type blobField struct {
	placeholder []byte
	value       []byte
}

// blobFields serializes a request with a placeholder for each binary field.
type blobFields struct {
	smithy.Serializable
	blobs []blobField
	err   error
}

func (f *blobFields) Serialize(s smithy.ShapeSerializer) {
	f.Serializable.Serialize(&blobSerializer{ShapeSerializer: s, fields: f})
}

// blobSerializer is the SDK's serializer without the values of binary fields.
type blobSerializer struct {
	smithy.ShapeSerializer
	fields *blobFields
}

func (s *blobSerializer) WriteBlob(schema *smithy.Schema, v []byte) {
	if len(v) == 0 {
		s.ShapeSerializer.WriteBlob(schema, v)
		return
	}
	mark := make([]byte, placeholderSize)
	if _, err := rand.Read(mark); err != nil {
		s.fields.err = err
		return
	}
	s.fields.blobs = append(s.fields.blobs, blobField{
		placeholder: base64.StdEncoding.AppendEncode(nil, mark),
		value:       v,
	})
	s.ShapeSerializer.WriteBlob(schema, mark)
}

// fill returns template with the binary fields in place of their placeholders.
func (f *blobFields) fill(template []byte) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	size := len(template)
	for _, b := range f.blobs {
		size += base64.StdEncoding.EncodedLen(len(b.value))
	}
	// size is enough for the whole body: growing would leave a copy behind.
	data := make([]byte, 0, size)
	for _, b := range f.blobs {
		before, after, found := bytes.Cut(template, b.placeholder)
		if !found {
			clear(data)
			return nil, &errs.Message{Msg: "a binary field is missing in the serialized request"}
		}
		data = append(data, before...)
		data = base64.StdEncoding.AppendEncode(data, b.value)
		template = after
	}
	return append(data, template...), nil
}

// requestBody is a request body that can be cleared while the HTTP transport
// may still hold it.
type requestBody struct {
	mu     sync.Mutex
	data   []byte
	reader bytes.Reader
	wiped  bool
}

func (b *requestBody) set(data []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = data
	b.reader.Reset(data)
}

func (b *requestBody) wipe() {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.data)
	b.wiped = true
}

// Read fails once the body is cleared, so that no request of zeros is sent.
func (b *requestBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wiped {
		return 0, io.ErrClosedPipe
	}
	return b.reader.Read(p)
}

func (b *requestBody) Seek(offset int64, whence int) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.reader.Seek(offset, whence)
}
