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

// Package statekey is the go-xkms side of OpenTofu's external key-provider
// hook (SPEC row state-key-provider, docs/state-key-provider/README.md).
//
// OpenTofu runs the provider program for every state or plan file it
// encrypts or decrypts. The program writes the protocol header, reads the
// metadata OpenTofu stored with the file (JSON null when there is none) and
// answers with the keys and the metadata to store with the next file. The
// encryption method (aes_gcm) is OpenTofu's: it encrypts with the key the
// program returns.
//
// Run answers with envelope keys: each answer carries a fresh random data
// key, wrapped by the key service under a named go-xkms key that never
// leaves go-xkms. The wrapped data key, the key name and the key version
// that wrapped it are the metadata OpenTofu stores. To decrypt, Run unwraps
// the stored data key under the stored key version, so rotating the go-xkms
// key changes nothing in the stack: new files wrap under the new version and
// old files still unwrap under theirs while that version is enabled.
//
// Metadata always names a key version. Run wraps only under a key whose
// algorithm go-xkms names as an authenticated symmetric cipher, and answers
// with the wrap only after go-xkms has refused it under other additional data.
package statekey

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// Magic is the protocol header's magic value.
const Magic = "OpenTofu-External-Key-Provider"

// ProtocolVersion is the version of OpenTofu's external key-provider
// protocol this package speaks.
const ProtocolVersion = 1

// MetadataVersion is the version of the metadata layout Run writes.
const MetadataVersion = 1

// DefaultDataKey is the data key algorithm when none is named and the policy
// allows it: the default of the use state-data-key in
// docs/crypto-agility/engineering.md.
const DefaultDataKey = "AES-256-GCM"

// MaxInput bounds the metadata Run reads from OpenTofu.
const MaxInput = 1 << 20

// aadPrefix starts the additional data each wrapped data key is bound to.
const aadPrefix = "go-xkms state-key-provider v1"

// dataKeySizes maps each data key algorithm Run offers, named per
// docs/crypto-agility/engineering.md section 1, to its key length in bytes.
// They are the key lengths OpenTofu's aes_gcm method accepts.
var dataKeySizes = map[string]int{
	"AES-128-GCM": 16,
	"AES-192-GCM": 24,
	"AES-256-GCM": 32,
}

// dataKeysByStrength is every name in dataKeySizes, strongest first.
var dataKeysByStrength = []string{DefaultDataKey, "AES-192-GCM", "AES-128-GCM"}

// Errors.
var (
	// ErrKeyIDRequired reports a configuration without a go-xkms key name.
	ErrKeyIDRequired = errors.New("statekey: a go-xkms key name is required")

	// ErrUnknownDataKey reports a data key algorithm Run does not offer.
	ErrUnknownDataKey = errors.New("statekey: unknown data key algorithm")

	// ErrInputTooLarge reports metadata larger than MaxInput.
	ErrInputTooLarge = errors.New("statekey: input exceeds the size limit")

	// ErrMalformedInput reports input that is not JSON null or a metadata
	// object.
	ErrMalformedInput = errors.New("statekey: malformed input")

	// ErrUnknownMetadataVersion reports stored metadata of a layout this
	// build does not read.
	ErrUnknownMetadataVersion = errors.New("statekey: unknown metadata version")

	// ErrKeyMismatch reports stored metadata that names another go-xkms key
	// than the one the provider is configured with.
	ErrKeyMismatch = errors.New("statekey: the stored data key was wrapped under another go-xkms key")

	// ErrWrapFailed reports a failed wrap of a new data key.
	ErrWrapFailed = errors.New("statekey: wrap of the data key failed")

	// ErrUnwrapFailed reports a failed unwrap of a stored data key.
	ErrUnwrapFailed = errors.New("statekey: unwrap of the stored data key failed")

	// ErrDataKeySize reports an unwrapped data key whose length is not its
	// algorithm's.
	ErrDataKeySize = errors.New("statekey: the unwrapped data key has the wrong length")
)

// decryptFailedText is in every error whose text go-xkms shows the client of a
// failed decryption: the Unix, gRPC and embedded transports.
const decryptFailedText = "keystore: decryption failed"

// withheldTexts end the errors of the transports that show the client no
// cause: REST and QUIC, and MCP. go-xkms answers a failed decryption with
// them, and every other fault of its own; a refused permission, a missing key
// and a used-up limit each have another text.
var withheldTexts = []string{
	"server error: internal server error",
	"xkms: internal error",
}

// KeyService describes a named go-xkms key, encrypts and decrypts under it, and
// tells which algorithms the caller may use. The go-xkms client (sdk/go Client)
// is one.
type KeyService interface {
	// Algorithms names the algorithms allowed for new use.
	Algorithms(ctx context.Context) (*transport.AlgorithmsResponse, error)
	// CryptoPolicyGet reads a policy. Run calls it only for a stored data key
	// whose algorithm is not allowed for new use.
	CryptoPolicyGet(ctx context.Context, req *transport.CryptoPolicyRequest) (*transport.CryptoPolicy, error)
	GetKey(ctx context.Context, backend, keyID string) (*transport.GetKeyResponse, error)
	Encrypt(ctx context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error)
	Decrypt(ctx context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error)
}

// Config is one provider: the go-xkms key that wraps the data keys and the
// data key algorithm.
type Config struct {
	// Backend is the key's backend; empty selects the server's default.
	Backend string

	// KeyID names the go-xkms key that wraps the data keys.
	KeyID string

	// DataKey is the data key algorithm, refused when the policy excludes it;
	// empty selects the strongest one the policy allows, DefaultDataKey if it
	// can.
	DataKey string

	// Rand is the source of data keys; nil selects crypto/rand.
	Rand io.Reader
}

// Metadata is what OpenTofu stores with each encrypted file, as the
// external_data of the provider's metadata.
type Metadata struct {
	Version      int    `json:"version"`
	KeyID        string `json:"key_id"`
	KeyVersion   uint32 `json:"key_version,omitempty"`
	DataKey      string `json:"data_key"`
	Ciphertext   []byte `json:"ciphertext"`
	Nonce        []byte `json:"nonce,omitempty"`
	Tag          []byte `json:"tag,omitempty"`
	GCMNonceMode string `json:"gcm_nonce_mode,omitempty"`
}

// Header is the protocol header the program writes first.
type Header struct {
	Magic   string `json:"magic"`
	Version int    `json:"version"`
}

// Keys are the keys of an answer. DecryptionKey is set only when the input
// carried metadata.
type Keys struct {
	EncryptionKey []byte `json:"encryption_key"`
	DecryptionKey []byte `json:"decryption_key,omitempty"`
}

// Meta wraps the metadata as OpenTofu stores it.
type Meta struct {
	ExternalData *Metadata `json:"external_data"`
}

// Output is the program's answer.
type Output struct {
	Keys Keys `json:"keys"`
	Meta Meta `json:"meta"`
}

// input is the metadata OpenTofu passes in.
type input struct {
	ExternalData json.RawMessage `json:"external_data"`
}

// Run answers one OpenTofu key-provider call: it writes the header to out,
// reads the stored metadata from in, checks the data key algorithms against the
// operator's and the tenant's policy, unwraps the stored data key when there is
// one, wraps a new data key, and writes the keys and the new metadata to out.
// Any failure returns an error and writes no keys.
func Run(ctx context.Context, svc KeyService, cfg Config, in io.Reader, out io.Writer) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	header, err := json.Marshal(Header{Magic: Magic, Version: ProtocolVersion})
	if err != nil {
		return fmt.Errorf("statekey: encode the header: %w", err)
	}
	if _, err := out.Write(append(header, '\n')); err != nil {
		return fmt.Errorf("statekey: write the header: %w", err)
	}

	stored, err := readInput(in)
	if err != nil {
		return err
	}
	if stored != nil {
		if err := stored.validate(cfg); err != nil {
			return err
		}
	}
	name, err := choose(ctx, svc, cfg, stored)
	if err != nil {
		return err
	}

	var answer Output
	defer answer.Keys.wipe()
	if stored != nil {
		answer.Keys.DecryptionKey, err = unwrap(ctx, svc, cfg, stored)
		if err != nil {
			return err
		}
	}

	answer.Keys.EncryptionKey = make([]byte, dataKeySizes[name])
	if _, err := io.ReadFull(cfg.random(), answer.Keys.EncryptionKey); err != nil {
		return fmt.Errorf("statekey: generate a %s data key: %w", name, err)
	}
	answer.Meta.ExternalData, err = wrap(ctx, svc, cfg, name, answer.Keys.EncryptionKey)
	if err != nil {
		return err
	}

	body, err := json.Marshal(answer)
	if err != nil {
		return fmt.Errorf("statekey: encode the answer: %w", err)
	}
	defer clear(body)
	if _, err := out.Write(append(body, '\n')); err != nil {
		return fmt.Errorf("statekey: write the answer: %w", err)
	}
	return nil
}

// readInput reads the input and returns its metadata, or nil for JSON null.
func readInput(in io.Reader) (*Metadata, error) {
	raw, err := io.ReadAll(io.LimitReader(in, MaxInput+1))
	if err != nil {
		return nil, fmt.Errorf("statekey: read the input: %w", err)
	}
	if len(raw) > MaxInput {
		return nil, ErrInputTooLarge
	}
	raw = bytes.TrimSpace(raw)
	if bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	var meta input
	if err := decodeStrict(raw, &meta); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedInput, err)
	}
	if len(meta.ExternalData) == 0 || bytes.Equal(meta.ExternalData, []byte("null")) {
		return nil, fmt.Errorf("%w: the metadata has no external_data", ErrMalformedInput)
	}
	var stored Metadata
	if err := decodeStrict(meta.ExternalData, &stored); err != nil {
		return nil, fmt.Errorf("%w: external_data: %w", ErrMalformedInput, err)
	}
	if stored.Version != MetadataVersion {
		return nil, fmt.Errorf("%w: %d", ErrUnknownMetadataVersion, stored.Version)
	}
	if len(stored.Ciphertext) == 0 {
		return nil, fmt.Errorf("%w: external_data has no ciphertext", ErrMalformedInput)
	}
	// Decrypt reads version zero as "try every enabled version".
	if stored.KeyVersion == 0 {
		return nil, fmt.Errorf("%w: external_data has no key version", ErrMalformedInput)
	}
	return &stored, nil
}

// decodeStrict decodes one JSON value and refuses unknown fields and
// trailing data.
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// More reports false before a closing bracket or brace, so a stray
	// one would pass it: only io.EOF on a second decode proves the value
	// was all there was.
	var rest json.RawMessage
	if err := dec.Decode(&rest); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// validate refuses stored metadata of another go-xkms key than cfg names, or of
// a data key algorithm Run does not offer.
func (m *Metadata) validate(cfg Config) error {
	if m.KeyID != cfg.KeyID {
		return fmt.Errorf("%w: stored %q, configured %q", ErrKeyMismatch, m.KeyID, cfg.KeyID)
	}
	if _, ok := dataKeySizes[m.DataKey]; !ok {
		return fmt.Errorf("%w: stored %q", ErrUnknownDataKey, m.DataKey)
	}
	return nil
}

// unwrap returns the data key stored, which validate has passed, is the wrap of.
func unwrap(ctx context.Context, svc KeyService, cfg Config, stored *Metadata) ([]byte, error) {
	resp, err := svc.Decrypt(ctx, &transport.DecryptRequest{
		Backend:        cfg.Backend,
		KeyID:          stored.KeyID,
		Ciphertext:     stored.Ciphertext,
		Nonce:          stored.Nonce,
		Tag:            stored.Tag,
		GCMNonceMode:   stored.GCMNonceMode,
		AdditionalData: additionalData(stored.KeyID, stored.DataKey),
		KeyVersion:     stored.KeyVersion,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: key %q version %d: %w", ErrUnwrapFailed, stored.KeyID, stored.KeyVersion, err)
	}
	if resp == nil {
		return nil, fmt.Errorf("%w: key %q version %d: empty response", ErrUnwrapFailed, stored.KeyID, stored.KeyVersion)
	}
	if size := dataKeySizes[stored.DataKey]; len(resp.Plaintext) != size {
		clear(resp.Plaintext)
		return nil, fmt.Errorf("%w: %d bytes, %s takes %d", ErrDataKeySize, len(resp.Plaintext), stored.DataKey, size)
	}
	return resp.Plaintext, nil
}

// checkAlgorithm refuses the configured go-xkms key unless go-xkms names its
// algorithm as an authenticated symmetric cipher. A key go-xkms names no
// algorithm for is refused too: nothing shows that it authenticates the
// additional data.
func checkAlgorithm(ctx context.Context, svc KeyService, cfg Config) error {
	key, err := svc.GetKey(ctx, cfg.Backend, cfg.KeyID)
	if err != nil {
		return fmt.Errorf("%w: key %q: read its algorithm: %w", ErrWrapFailed, cfg.KeyID, err)
	}
	if key == nil || key.Algorithm == "" {
		return fmt.Errorf("%w: key %q: go-xkms does not name its algorithm", ErrWrapFailed, cfg.KeyID)
	}
	if types.ParseAEADAlgorithm(key.Algorithm) == "" {
		return fmt.Errorf("%w: key %q does not authenticate the additional data: %q is not an authenticated symmetric cipher",
			ErrWrapFailed, cfg.KeyID, key.Algorithm)
	}
	return nil
}

// wrap wraps dataKey, a key of the algorithm name, under the configured go-xkms
// key.
func wrap(ctx context.Context, svc KeyService, cfg Config, name string, dataKey []byte) (*Metadata, error) {
	if err := checkAlgorithm(ctx, svc, cfg); err != nil {
		return nil, err
	}
	resp, err := svc.Encrypt(ctx, &transport.EncryptRequest{
		Backend:        cfg.Backend,
		KeyID:          cfg.KeyID,
		Plaintext:      dataKey,
		AdditionalData: additionalData(cfg.KeyID, name),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: key %q: %w", ErrWrapFailed, cfg.KeyID, err)
	}
	if resp == nil || len(resp.Ciphertext) == 0 {
		return nil, fmt.Errorf("%w: key %q: empty ciphertext", ErrWrapFailed, cfg.KeyID)
	}
	if resp.KeyVersion == 0 {
		return nil, fmt.Errorf("%w: key %q: the answer has no key version", ErrWrapFailed, cfg.KeyID)
	}
	wrapped := &Metadata{
		Version:      MetadataVersion,
		KeyID:        cfg.KeyID,
		KeyVersion:   resp.KeyVersion,
		DataKey:      name,
		Ciphertext:   resp.Ciphertext,
		Nonce:        resp.Nonce,
		Tag:          resp.Tag,
		GCMNonceMode: resp.GCMNonceMode,
	}
	if err := checkBinding(ctx, svc, cfg, wrapped, dataKey); err != nil {
		return nil, err
	}
	return wrapped, nil
}

// checkBinding is the second line of defence behind checkAlgorithm, against a
// backend that has an authenticated cipher and drops the additional data:
// wrapped must not decrypt under other additional data, and must give dataKey
// back under its own. The first decrypt counts only with the error of a failed
// decryption (isDecryptFailure); any other error is returned. The second
// decrypt shows that the key, its version and the server work. A transport that
// withholds the cause gives a server fault the error of a failed decryption, so
// there the first decrypt is done again after the second: a fault that has
// passed by then no longer hides a key that drops the additional data.
func checkBinding(ctx context.Context, svc KeyService, cfg Config, wrapped *Metadata, dataKey []byte) error {
	aad := additionalData(wrapped.KeyID, wrapped.DataKey)
	req := transport.DecryptRequest{
		Backend:        cfg.Backend,
		KeyID:          wrapped.KeyID,
		Ciphertext:     wrapped.Ciphertext,
		Nonce:          wrapped.Nonce,
		Tag:            wrapped.Tag,
		GCMNonceMode:   wrapped.GCMNonceMode,
		AdditionalData: append(bytes.Clone(aad), "\x00binding check"...),
		KeyVersion:     wrapped.KeyVersion,
	}
	other := req
	withheld, err := checkRefused(ctx, svc, other)
	if err != nil {
		return err
	}
	req.AdditionalData = aad
	resp, err := svc.Decrypt(ctx, &req)
	if err != nil {
		return fmt.Errorf("%w: key %q: check of the new wrap: %w", ErrWrapFailed, wrapped.KeyID, err)
	}
	if resp == nil {
		return fmt.Errorf("%w: key %q: check of the new wrap: empty response", ErrWrapFailed, wrapped.KeyID)
	}
	defer clear(resp.Plaintext)
	if subtle.ConstantTimeCompare(resp.Plaintext, dataKey) != 1 {
		return fmt.Errorf("%w: key %q: the new wrap does not give the data key back", ErrWrapFailed, wrapped.KeyID)
	}
	if withheld {
		_, err = checkRefused(ctx, svc, other)
	}
	return err
}

// checkRefused returns nil when go-xkms fails to decrypt req, whose additional
// data is not that of the wrap. withheld reports that the transport showed no
// cause, so that the error may be another fault of the server.
func checkRefused(ctx context.Context, svc KeyService, req transport.DecryptRequest) (withheld bool, err error) {
	resp, err := svc.Decrypt(ctx, &req)
	if err == nil {
		if resp != nil {
			clear(resp.Plaintext)
		}
		return false, fmt.Errorf("%w: key %q does not authenticate the additional data", ErrWrapFailed, req.KeyID)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, fmt.Errorf("%w: key %q: check of the additional data: %w", ErrWrapFailed, req.KeyID, errors.Join(ctxErr, err))
	}
	if !isDecryptFailure(err) {
		return false, fmt.Errorf("%w: key %q: check of the additional data: %w", ErrWrapFailed, req.KeyID, err)
	}
	return !strings.Contains(err.Error(), decryptFailedText), nil
}

// isDecryptFailure reports whether err is the error with which go-xkms says
// that a decryption failed. No transport gives that error a code of its own,
// so its text decides.
func isDecryptFailure(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	text := err.Error()
	if strings.Contains(text, decryptFailedText) {
		return true
	}
	for _, withheld := range withheldTexts {
		if strings.HasSuffix(text, withheld) {
			return true
		}
	}
	return false
}

// additionalData binds a wrapped data key to this use, its go-xkms key and
// its algorithm.
func additionalData(keyID, dataKey string) []byte {
	return []byte(aadPrefix + "\x00" + keyID + "\x00" + dataKey)
}

// validate refuses a configuration without a key name, or with a data key
// algorithm Run does not offer.
func (cfg Config) validate() error {
	if cfg.KeyID == "" {
		return ErrKeyIDRequired
	}
	if cfg.DataKey == "" {
		return nil
	}
	if _, ok := dataKeySizes[cfg.DataKey]; !ok {
		return fmt.Errorf("%w: %q", ErrUnknownDataKey, cfg.DataKey)
	}
	return nil
}

func (cfg Config) random() io.Reader {
	if cfg.Rand == nil {
		return rand.Reader
	}
	return cfg.Rand
}

// wipe zeroes the keys.
func (k *Keys) wipe() {
	clear(k.EncryptionKey)
	clear(k.DecryptionKey)
}
