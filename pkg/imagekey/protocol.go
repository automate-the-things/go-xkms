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

package imagekey

import (
	"encoding/base64"
	"strings"
)

// The ocicrypt key-provider protocol messages
// (github.com/containers/ocicrypt/keywrap/keyprovider): the JSON a
// key-provider binary reads on stdin and writes on stdout, and the gRPC
// KeyProviderService carries in its KeyProviderKeyWrapProtocolInput bytes.
// The field names and JSON tags are ocicrypt's.

// Operation is the key-provider protocol operation.
type Operation string

const (
	// OpKeyWrap wraps a layer key.
	OpKeyWrap Operation = "keywrap"
	// OpKeyUnwrap unwraps a layer key.
	OpKeyUnwrap Operation = "keyunwrap"
)

// EncryptConfig is ocicrypt's config.EncryptConfig as the key-provider
// protocol carries it. Parameters["<provider>"] holds the image key name.
type EncryptConfig struct {
	Parameters    map[string][][]byte
	DecryptConfig DecryptConfig
}

// DecryptConfig is ocicrypt's config.DecryptConfig as the key-provider
// protocol carries it.
type DecryptConfig struct {
	Parameters map[string][][]byte
}

// KeyWrapParams are the parameters of a keywrap call. OptsData is the
// layer's private block-cipher options (the layer key), in clear.
type KeyWrapParams struct {
	Ec       *EncryptConfig `json:"ec"`
	Optsdata []byte         `json:"optsdata"`
}

// KeyUnwrapParams are the parameters of a keyunwrap call. Annotation is
// what a keywrap call returned.
type KeyUnwrapParams struct {
	Dc         *DecryptConfig `json:"dc"`
	Annotation []byte         `json:"annotation"`
}

// ProtocolInput is ocicrypt's KeyProviderKeyWrapProtocolInput.
type ProtocolInput struct {
	Operation       Operation       `json:"op,omitempty"`
	KeyWrapParams   KeyWrapParams   `json:"keywrapparams,omitempty"`
	KeyUnwrapParams KeyUnwrapParams `json:"keyunwrapparams,omitempty"`
}

// KeyWrapResults is the result of a keywrap call.
type KeyWrapResults struct {
	Annotation []byte `json:"annotation"`
}

// KeyUnwrapResults is the result of a keyunwrap call.
type KeyUnwrapResults struct {
	OptsData []byte `json:"optsdata"`
}

// ProtocolOutput is ocicrypt's KeyProviderKeyWrapProtocolOutput.
type ProtocolOutput struct {
	KeyWrapResults   KeyWrapResults   `json:"keywrapresults,omitempty"`
	KeyUnwrapResults KeyUnwrapResults `json:"keyunwrapresults,omitempty"`
}

// The ocicrypt encrypted-layer format: an encrypted layer's media type is
// its plain media type with EncryptedSuffix, and a key provider's wrapped
// key is the base64 of its annotation under AnnotationPrefix + provider.
const (
	EncryptedSuffix  = "+encrypted"
	AnnotationPrefix = "org.opencontainers.image.enc.keys.provider."
)

// EncryptedMediaType returns the media type of mediaType's encrypted
// layer. A media type already encrypted is returned unchanged.
func EncryptedMediaType(mediaType string) string {
	if strings.HasSuffix(mediaType, EncryptedSuffix) {
		return mediaType
	}
	return mediaType + EncryptedSuffix
}

// AnnotateLayer returns a copy of a layer's annotations with the wrapped
// key annotation of provider set, as ocicrypt writes it.
func AnnotateLayer(annotations map[string]string, provider string, annotation []byte) map[string]string {
	out := make(map[string]string, len(annotations)+1)
	for k, v := range annotations {
		out[k] = v
	}
	out[AnnotationPrefix+provider] = base64.StdEncoding.EncodeToString(annotation)
	return out
}

// LayerAnnotation returns the wrapped key annotation of provider from a
// layer's annotations.
func LayerAnnotation(annotations map[string]string, provider string) ([]byte, error) {
	v, ok := annotations[AnnotationPrefix+provider]
	if !ok {
		return nil, ErrMalformedAnnotation
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, ErrMalformedAnnotation
	}
	return b, nil
}
