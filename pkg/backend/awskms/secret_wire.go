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
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"unicode/utf8"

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
	// maxResponseSize is the longest response that is read. The longest one the
	// backend asks for describes a key: the AWS KMS API allows a description of
	// 8192 characters, which take up to 12 bytes each as JSON escapes, so 96
	// KiB. The other 32 KiB are for the rest of that response, and are more than
	// the import token of 6144 bytes and the public key of 8192 bytes that
	// GetParametersForImport returns take as base64 text.
	maxResponseSize = 128 * 1024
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
// protectedClient returns client with withoutPooledSecrets, which it adds only
// to a client of the SDK that does not have it yet. Every other option stays as
// the caller's client has it. Any other KMSClient is returned as it is.
func protectedClient(client KMSClient) KMSClient {
	c, ok := client.(*kms.Client)
	if !ok || c == nil {
		return client
	}
	options := c.Options()
	if _, ok := options.Protocol.(*secretProtocol); ok {
		return client
	}
	return kms.New(options, func(o *kms.Options) {
		// New has replaced the protocol and changed the HTTP client.
		*o = options
		withoutPooledSecrets(o)
	})
}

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
// of its serializer and its response buffer.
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

// DeserializeResponse reads the response into memory of its own, which it
// clears, and decodes the binary fields from there. The SDK gets the rest of
// the response, so there is nothing to clear in its buffers.
func (p *secretProtocol) DeserializeResponse(
	ctx context.Context, schema *smithy.OperationSchema, types *smithy.TypeRegistry,
	resp *smithyhttp.Response, out smithy.Deserializable,
) error {
	data, err := readSecret(resp.Body, resp.ContentLength)
	defer func() { clear(data[:cap(data)]) }()
	if err != nil {
		// The SDK would read the rest into a pooled buffer and then close it.
		if closeErr := resp.Body.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
		resp.Body = http.NoBody
		return &smithy.DeserializationError{Err: err}
	}

	body, fields := data, blobValues{}
	// An error answer and an operation without output have no binary field.
	if resp.StatusCode/100 == 2 && schema.Output != nil && len(data) != 0 {
		if body, err = fields.detach(schema.Output, data); err != nil {
			fields.wipe()
			return &smithy.DeserializationError{Err: err}
		}
	}
	received, length := resp.Body, resp.ContentLength
	defer func() { resp.Body, resp.ContentLength = received, length }()
	resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	err = p.ClientProtocol.DeserializeResponse(ctx, schema, types, resp, &blobOutput{Deserializable: out, blobs: fields})
	if err != nil {
		fields.wipe()
	}
	return err
}

// responseSizeError is the error for a response that is longer than limit.
type responseSizeError struct {
	limit int
}

// Error implements the error interface.
func (e *responseSizeError) Error() string {
	return "awskms: the response of AWS KMS is longer than " + strconv.Itoa(e.limit) + " bytes"
}

// readSecret reads r, of length bytes or of an unknown length when that is
// negative, to its end. It leaves no copy of it but the returned one, which it
// also returns, as far as it was read, next to an error. A response longer than
// maxResponseSize is a *responseSizeError.
func readSecret(r io.Reader, length int64) ([]byte, error) {
	if length > maxResponseSize {
		return nil, &responseSizeError{limit: maxResponseSize}
	}
	data := make([]byte, 0, max(minResponseBuffer, int(length)+1))
	for {
		n, err := r.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if len(data) > maxResponseSize {
			return data, &responseSizeError{limit: maxResponseSize}
		}
		if errors.Is(err, io.EOF) {
			return data, nil
		}
		if err != nil {
			return data, err
		}
		if len(data) == cap(data) {
			// The byte after the limit shows that a response is too long.
			grown := append(make([]byte, 0, min(2*cap(data), maxResponseSize+1)), data...)
			clear(data[:cap(data)])
			data = grown
		}
	}
}

// errUndecodable is the error for a response that does not decode. It does not
// quote the response, which may hold a plaintext.
var errUndecodable = &errs.Detail{Err: ErrMalformedResponse, Detail: "the response does not decode"}

// blobValues are the decoded binary fields of a response, by their schema.
type blobValues map[*smithy.Schema][]byte

func (b blobValues) wipe() {
	for _, v := range b {
		clear(v)
	}
}

// detach decodes the binary fields of the JSON object data into b and returns
// the object with an empty text in their place. It leaves out the members that
// schema does not have, which the SDK would skip.
func (b blobValues) detach(schema *smithy.Schema, data []byte) ([]byte, error) {
	// Valid keeps no copy, and the steps below need no check of the syntax.
	if !json.Valid(data) {
		return nil, errUndecodable
	}
	rest := bytes.TrimSpace(data)
	if rest[0] != '{' {
		return nil, errUndecodable
	}
	rest = bytes.TrimSpace(rest[1:])
	object := []byte{'{'}
	for rest[0] != '}' {
		nameEnd := stringEnd(rest, 0)
		name := rest[:nameEnd]
		rest = rest[nameEnd:]
		rest = rest[bytes.IndexByte(rest, ':')+1:]
		end := valueEnd(rest)
		value := bytes.TrimSpace(rest[:end])
		if rest = rest[end:]; rest[0] == ',' {
			rest = bytes.TrimSpace(rest[1:])
		}

		member := schema.Member(string(unescape(name[1 : nameEnd-1])))
		if member == nil {
			continue
		}
		if member.Type() == smithy.ShapeTypeBlob && value[0] != 'n' {
			if value[0] != '"' {
				return nil, errUndecodable
			}
			blob, err := decodeBlob(value[1 : len(value)-1])
			if err != nil {
				return nil, err
			}
			clear(b[member])
			b[member], value = blob, []byte(`""`)
		}
		if len(object) > 1 {
			object = append(object, ',')
		}
		object = append(append(append(object, name...), ':'), value...)
	}
	return append(object, '}'), nil
}

// stringEnd returns the index after the JSON string that starts at data[i].
func stringEnd(data []byte, i int) int {
	for i++; data[i] != '"'; i++ {
		if data[i] == '\\' {
			i++
		}
	}
	return i + 1
}

// valueEnd returns the index of the comma or the brace after the value of an
// object member that data starts with.
func valueEnd(data []byte) int {
	for i, depth := 0, 0; ; i++ {
		switch data[i] {
		case '"':
			i = stringEnd(data, i) - 1
		case '{', '[':
			depth++
		case '}', ']':
			if depth == 0 {
				return i
			}
			depth--
		case ',':
			if depth == 0 {
				return i
			}
		}
	}
}

// decodeBlob decodes the base64 text between the quotes of a JSON string.
func decodeBlob(text []byte) ([]byte, error) {
	if bytes.IndexByte(text, '\\') >= 0 {
		text = unescape(text)
		defer clear(text)
	}
	blob := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	n, err := base64.StdEncoding.Decode(blob, text)
	if err != nil {
		clear(blob)
		return nil, errUndecodable
	}
	return blob[:n], nil
}

// unescape returns a copy of the text between the quotes of a JSON string with
// its escapes resolved. Half of a surrogate pair becomes U+FFFD, which is in no
// base64 text and in no name of a member.
func unescape(text []byte) []byte {
	// An escape is never shorter than what it stands for.
	plain := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' {
			plain = append(plain, text[i])
			continue
		}
		i++
		if text[i] == 'u' {
			// json.Valid has checked the four digits.
			r, _ := strconv.ParseUint(string(text[i+1:i+5]), 16, 16)
			plain = utf8.AppendRune(plain, rune(r))
			i += 4
			continue
		}
		c := text[i]
		if at := bytes.IndexByte([]byte("bfnrt"), c); at >= 0 {
			c = "\b\f\n\r\t"[at]
		}
		plain = append(plain, c)
	}
	return plain
}

// blobOutput reads an output with its binary fields taken from blobs.
type blobOutput struct {
	smithy.Deserializable
	blobs blobValues
}

func (o *blobOutput) Deserialize(d smithy.ShapeDeserializer) error {
	return o.Deserializable.Deserialize(&blobDeserializer{ShapeDeserializer: d, blobs: o.blobs})
}

// blobDeserializer is the SDK's deserializer with the binary fields of blobs.
type blobDeserializer struct {
	smithy.ShapeDeserializer
	blobs blobValues
}

func (d *blobDeserializer) ReadBlob(schema *smithy.Schema, v *[]byte) error {
	if err := d.ShapeDeserializer.ReadBlob(schema, v); err != nil {
		return err
	}
	if blob, ok := d.blobs[schema]; ok {
		*v = blob
	}
	return nil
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
