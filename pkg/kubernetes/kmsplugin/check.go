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

//go:build kubernetes

package kmsplugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
	"k8s.io/kms/pkg/service"
)

// ErrStoredCheck reports a stored record this configuration cannot read,
// or a listing that is not a complete one.
var ErrStoredCheck = errors.New("kmsplugin: stored records check failed")

// Fields of the API server's KMS v2 EncryptedObject (k8s.io/apiserver
// .../envelope/kmsv2/v2/api.proto) the check reads.
const (
	fieldEncryptedData      = 1
	fieldKeyID              = 2
	fieldEncryptedDEKSource = 3
	fieldAnnotations        = 4
	fieldDEKSourceType      = 5
)

// StoredCheck is the result of CheckStored.
type StoredCheck struct {
	// Records is the number of records read.
	Records int

	// KeyIDs counts the readable records by the key_id that sealed them.
	KeyIDs map[string]int

	// Problems names each record that fails, one line each.
	Problems []string
}

// Summary is the check's report: one line per key_id, each problem, and
// the verdict.
func (c StoredCheck) Summary() string {
	var b strings.Builder
	ids := make([]string, 0, len(c.KeyIDs))
	for id := range c.KeyIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		fmt.Fprintf(&b, "key_id %s: %d records\n", id, c.KeyIDs[id])
	}
	for _, p := range c.Problems {
		fmt.Fprintln(&b, p)
	}
	return b.String()
}

// etcdListing is the JSON of `etcdctl get <prefix> --prefix -w json`;
// keys and values are base64, which encoding/json decodes into []byte.
type etcdListing struct {
	Kvs []struct {
		Key   []byte `json:"key"`
		Value []byte `json:"value"`
	} `json:"kvs"`
	Count int64 `json:"count"`
	More  bool  `json:"more"`
}

// CheckStored reads an etcd listing of stored Secrets and checks that this
// configuration reads every record: each starts with the prefix of the KMS
// v2 provider named provider, names a key_id, and its sealed seed opens
// under this configuration in go-xkms. When wantKeyID is not empty, every
// record must also be sealed under that key_id. It fails on a listing that
// is truncated or empty of the records it counts, and on any record that
// fails; Problems names each such record.
func (s *Service) CheckStored(ctx context.Context, listing io.Reader, provider, wantKeyID string) (StoredCheck, error) {
	res := StoredCheck{KeyIDs: map[string]int{}}
	var l etcdListing
	dec := json.NewDecoder(listing)
	if err := dec.Decode(&l); err != nil {
		return res, fmt.Errorf("%w: the listing is not etcdctl JSON: %v", ErrStoredCheck, err)
	}
	if l.More || int64(len(l.Kvs)) != l.Count {
		return res, fmt.Errorf("%w: the listing holds %d of %d records", ErrStoredCheck, len(l.Kvs), l.Count)
	}
	prefix := "k8s:enc:kms:v2:" + provider + ":"
	for i, kv := range l.Kvs {
		res.Records++
		id, err := s.checkRecord(ctx, i, kv.Value, prefix)
		if err != nil {
			res.Problems = append(res.Problems, fmt.Sprintf("unreadable: %s: %v", kv.Key, err))
			continue
		}
		res.KeyIDs[id]++
		if wantKeyID != "" && id != wantKeyID {
			res.Problems = append(res.Problems, fmt.Sprintf("old key_id: %s: sealed under %s, not %s", kv.Key, id, wantKeyID))
		}
	}
	if len(res.Problems) != 0 {
		return res, fmt.Errorf("%w: %d of %d records", ErrStoredCheck, len(res.Problems), res.Records)
	}
	return res, nil
}

// checkRecord returns the key_id of one stored record once its seed opens
// under this configuration.
func (s *Service) checkRecord(ctx context.Context, i int, value []byte, prefix string) (string, error) {
	if !strings.HasPrefix(string(value), prefix) {
		return "", fmt.Errorf("not sealed by the provider (no %q prefix)", prefix)
	}
	obj, err := parseEncryptedObject(value[len(prefix):])
	if err != nil {
		return "", err
	}
	if _, err := s.Decrypt(ctx, fmt.Sprintf("check-%d", i), &service.DecryptRequest{
		Ciphertext:  obj.dekSource,
		KeyID:       obj.keyID,
		Annotations: obj.annotations,
	}); err != nil {
		return obj.keyID, err
	}
	return obj.keyID, nil
}

// encryptedObject is the part of an EncryptedObject the check reads.
type encryptedObject struct {
	keyID       string
	dekSource   []byte
	annotations map[string][]byte
}

// parseEncryptedObject decodes the protobuf EncryptedObject that follows
// the provider prefix.
func parseEncryptedObject(b []byte) (encryptedObject, error) {
	var obj encryptedObject
	var data bool
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return obj, fmt.Errorf("%w: EncryptedObject: %v", ErrMalformedCiphertext, protowire.ParseError(n))
		}
		b = b[n:]
		var v []byte
		if typ == protowire.BytesType {
			v, n = protowire.ConsumeBytes(b)
		} else {
			n = protowire.ConsumeFieldValue(num, typ, b)
		}
		if n < 0 {
			return obj, fmt.Errorf("%w: EncryptedObject field %d: %v", ErrMalformedCiphertext, num, protowire.ParseError(n))
		}
		b = b[n:]
		switch {
		case num == fieldEncryptedData && typ == protowire.BytesType:
			data = len(v) > 0
		case num == fieldKeyID && typ == protowire.BytesType:
			obj.keyID = string(v)
		case num == fieldEncryptedDEKSource && typ == protowire.BytesType:
			obj.dekSource = append([]byte(nil), v...)
		case num == fieldAnnotations && typ == protowire.BytesType:
			k, val, err := parseAnnotation(v)
			if err != nil {
				return obj, err
			}
			if obj.annotations == nil {
				obj.annotations = map[string][]byte{}
			}
			obj.annotations[k] = val
		}
	}
	if !data || obj.keyID == "" || len(obj.dekSource) == 0 {
		return obj, fmt.Errorf("%w: EncryptedObject lacks its data, key_id or sealed seed", ErrMalformedCiphertext)
	}
	return obj, nil
}

// parseAnnotation decodes one entry of the annotations map.
func parseAnnotation(b []byte) (string, []byte, error) {
	var k string
	var v []byte
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 || typ != protowire.BytesType {
			return "", nil, fmt.Errorf("%w: EncryptedObject annotation", ErrMalformedCiphertext)
		}
		b = b[n:]
		f, m := protowire.ConsumeBytes(b)
		if m < 0 {
			return "", nil, fmt.Errorf("%w: EncryptedObject annotation", ErrMalformedCiphertext)
		}
		b = b[m:]
		switch num {
		case 1:
			k = string(f)
		case 2:
			v = append([]byte(nil), f...)
		}
	}
	return k, v, nil
}
