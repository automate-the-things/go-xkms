package endorsement

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

const (
	// RequestPrefix heads every encoded request and names its version.
	RequestPrefix = "XKE1:"

	// MaxPayloadSize bounds an encoded request so that it fits one QR
	// code: 2331 bytes is the byte-mode capacity of QR version 40 at
	// error correction level M.
	MaxPayloadSize = 2331

	// NonceSize is the nonce length NewRequest draws.
	NonceSize = 32

	// MinNonceSize is the shortest nonce a request may carry.
	MinNonceSize = 16
)

// Request is a device's endorsement request: the TPM's EK public key,
// the device's MAC address and a nonce that ties an approval to this
// one request.
type Request struct {
	// EKPublic is the EK public key in PKIX DER.
	EKPublic []byte
	// MAC is the device's hardware address.
	MAC net.HardwareAddr
	// Nonce is at least MinNonceSize random bytes.
	Nonce []byte
}

// wireRequest is the CBOR form of a Request.
type wireRequest struct {
	EK    []byte `cbor:"1,keyasint"`
	MAC   []byte `cbor:"2,keyasint"`
	Nonce []byte `cbor:"3,keyasint"`
}

var (
	encMode cbor.EncMode
	decMode cbor.DecMode
)

func init() {
	var err error
	encMode, err = cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	decMode, err = cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
	}.DecMode()
	if err != nil {
		panic(err)
	}
}

// NewRequest builds a request for ek and mac with a NonceSize nonce read
// from rand.
func NewRequest(ek crypto.PublicKey, mac net.HardwareAddr, rand io.Reader) (Request, error) {
	der, err := x509.MarshalPKIXPublicKey(ek)
	if err != nil {
		return Request{}, fmt.Errorf("%w: %v", ErrInvalidEK, err)
	}
	if err := checkMAC(mac); err != nil {
		return Request{}, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand, nonce); err != nil {
		return Request{}, fmt.Errorf("endorsement: read nonce: %w", err)
	}
	return Request{
		EKPublic: der,
		MAC:      append(net.HardwareAddr(nil), mac...),
		Nonce:    nonce,
	}, nil
}

// Validate checks the request's EK, MAC and nonce.
func (r Request) Validate() error {
	if _, err := x509.ParsePKIXPublicKey(r.EKPublic); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEK, err)
	}
	if err := checkMAC(r.MAC); err != nil {
		return err
	}
	if len(r.Nonce) < MinNonceSize {
		return fmt.Errorf("%w: %d bytes, want at least %d", ErrNonceTooShort, len(r.Nonce), MinNonceSize)
	}
	return nil
}

// Encode returns the QR payload: RequestPrefix followed by unpadded
// base64url of the request's deterministic CBOR encoding.
func (r Request) Encode() (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	b, err := encMode.Marshal(wireRequest{EK: r.EKPublic, MAC: r.MAC, Nonce: r.Nonce})
	if err != nil {
		return "", fmt.Errorf("endorsement: encode request: %w", err)
	}
	size := len(RequestPrefix) + base64.RawURLEncoding.EncodedLen(len(b))
	if size > MaxPayloadSize {
		return "", fmt.Errorf("%w: %d bytes, limit %d", ErrPayloadTooLarge, size, MaxPayloadSize)
	}
	return RequestPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseRequest decodes and validates a payload produced by Encode.
func ParseRequest(s string) (Request, error) {
	if len(s) > MaxPayloadSize {
		return Request{}, fmt.Errorf("%w: %d bytes, limit %d", ErrPayloadTooLarge, len(s), MaxPayloadSize)
	}
	body, ok := strings.CutPrefix(s, RequestPrefix)
	if !ok {
		return Request{}, ErrUnknownVersion
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(body)
	if err != nil {
		return Request{}, fmt.Errorf("%w: %v", ErrMalformedPayload, err)
	}
	var w wireRequest
	rest, err := decMode.UnmarshalFirst(b, &w)
	if err != nil {
		return Request{}, fmt.Errorf("%w: %v", ErrMalformedPayload, err)
	}
	if len(rest) != 0 {
		return Request{}, fmt.Errorf("%w: %d bytes", ErrTrailingData, len(rest))
	}
	r := Request{EKPublic: w.EK, MAC: net.HardwareAddr(w.MAC), Nonce: w.Nonce}
	if err := r.Validate(); err != nil {
		return Request{}, err
	}
	return r, nil
}

// checkMAC accepts the hardware address lengths net.ParseMAC produces:
// EUI-48, EUI-64 and 20-byte IP over InfiniBand.
func checkMAC(mac net.HardwareAddr) error {
	switch len(mac) {
	case 6, 8, 20:
		return nil
	default:
		return fmt.Errorf("%w: %d bytes", ErrMalformedMAC, len(mac))
	}
}
