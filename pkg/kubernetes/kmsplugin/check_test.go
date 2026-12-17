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
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
)

// storedRecord is one etcd key and value of a test listing.
type storedRecord struct {
	key   string
	value []byte
}

// listing renders records as `etcdctl get --prefix -w json` does; count
// is the total etcd reports.
func listing(t *testing.T, count int, recs ...storedRecord) *strings.Reader {
	t.Helper()
	type kv struct {
		Key   []byte `json:"key"`
		Value []byte `json:"value"`
	}
	l := struct {
		Kvs   []kv `json:"kvs"`
		Count int  `json:"count"`
	}{Count: count}
	for _, r := range recs {
		l.Kvs = append(l.Kvs, kv{Key: []byte(r.key), Value: r.value})
	}
	b, err := json.Marshal(l)
	if err != nil {
		t.Fatalf("listing: %v", err)
	}
	return strings.NewReader(string(b))
}

// sealedRecord seals a seed with svc and stores it as the API server does:
// the provider prefix, then an EncryptedObject.
func sealedRecord(t *testing.T, svc *Service, key string) storedRecord {
	t.Helper()
	enc, err := svc.Encrypt(context.Background(), "uid", seed())
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	var b []byte
	b = protowire.AppendTag(b, fieldEncryptedData, protowire.BytesType)
	b = protowire.AppendBytes(b, []byte("the Secret, sealed under the data key"))
	b = protowire.AppendTag(b, fieldKeyID, protowire.BytesType)
	b = protowire.AppendString(b, enc.KeyID)
	b = protowire.AppendTag(b, fieldEncryptedDEKSource, protowire.BytesType)
	b = protowire.AppendBytes(b, enc.Ciphertext)
	b = protowire.AppendTag(b, fieldDEKSourceType, protowire.VarintType)
	b = protowire.AppendVarint(b, 2)
	return storedRecord{key: key, value: append([]byte("k8s:enc:kms:v2:xkms:"), b...)}
}

func TestCheckStored_EveryRecordReadable(t *testing.T) {
	ks := newKeyService(t)
	ks.newKey(t, "old-kek", "aes256-gcm")
	ks.newKey(t, "new-kek", "aes256-gcm")
	ctx := context.Background()
	oldRec := sealedRecord(t, ks.plugin(t, "old-kek"), "/registry/secrets/a/old")
	newRec := sealedRecord(t, ks.plugin(t, "new-kek"), "/registry/secrets/a/new")

	both := ks.plugin(t, "new-kek", "old-kek")
	res, err := both.CheckStored(ctx, listing(t, 2, oldRec, newRec), "xkms", "")
	if err != nil {
		t.Fatalf("CheckStored = %v; problems %q", err, res.Problems)
	}
	if res.Records != 2 || res.KeyIDs["old-kek/1"] != 1 || res.KeyIDs["new-kek/1"] != 1 {
		t.Fatalf("CheckStored = %+v; want one record under each key", res)
	}

	// The same prefix, but the proposed configuration no longer names the
	// key that sealed it: the scan of the prefix alone would pass.
	only := ks.plugin(t, "new-kek")
	res, err = only.CheckStored(ctx, listing(t, 2, oldRec, newRec), "xkms", "")
	if !errors.Is(err, ErrStoredCheck) || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "/registry/secrets/a/old") {
		t.Fatalf("CheckStored without old-kek = %v, %q; want old named unreadable", err, res.Problems)
	}
}

func TestCheckStored_WantKeyID(t *testing.T) {
	ks := newKeyService(t)
	ks.newKey(t, "kek", "aes256-gcm")
	ctx := context.Background()
	svc := ks.plugin(t, "kek")
	before := sealedRecord(t, svc, "/registry/secrets/a/before")
	ks.rotate(t, "kek")
	after := sealedRecord(t, svc, "/registry/secrets/a/after")

	res, err := svc.CheckStored(ctx, listing(t, 1, after), "xkms", "kek/2")
	if err != nil {
		t.Fatalf("CheckStored after a rewrite = %v; problems %q", err, res.Problems)
	}
	// A peer still writing under the old version leaves a record behind.
	res, err = svc.CheckStored(ctx, listing(t, 2, before, after), "xkms", "kek/2")
	if !errors.Is(err, ErrStoredCheck) || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "old key_id: /registry/secrets/a/before") {
		t.Fatalf("CheckStored with an old record = %v, %q; want it named", err, res.Problems)
	}
	if !strings.Contains(res.Summary(), "key_id kek/1: 1 records") {
		t.Fatalf("Summary = %q; want the count under kek/1", res.Summary())
	}
}

func TestCheckStored_Refusals(t *testing.T) {
	ks := newKeyService(t)
	ks.newKey(t, "kek", "aes256-gcm")
	ctx := context.Background()
	svc := ks.plugin(t, "kek")
	good := sealedRecord(t, svc, "/registry/secrets/a/good")
	otherProvider := storedRecord{key: "/registry/secrets/a/other", value: append([]byte("k8s:enc:kms:v2:old:"), good.value[len("k8s:enc:kms:v2:xkms:"):]...)}

	for name, tc := range map[string]struct {
		in      *strings.Reader
		problem string
	}{
		"plaintext":      {listing(t, 2, good, storedRecord{"/registry/secrets/a/plain", []byte("k8s\x00plain")}), "unreadable: /registry/secrets/a/plain"},
		"other provider": {listing(t, 2, good, otherProvider), "unreadable: /registry/secrets/a/other"},
		"malformed":      {listing(t, 1, storedRecord{"/registry/secrets/a/bad", []byte("k8s:enc:kms:v2:xkms:\xff")}), "unreadable: /registry/secrets/a/bad"},
		"truncated":      {listing(t, 2, good), ""},
		"not json":       {strings.NewReader("Error: context deadline exceeded"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := svc.CheckStored(ctx, tc.in, "xkms", "")
			if !errors.Is(err, ErrStoredCheck) {
				t.Fatalf("CheckStored = %v, want ErrStoredCheck", err)
			}
			if tc.problem != "" && (len(res.Problems) != 1 || !strings.HasPrefix(res.Problems[0], tc.problem)) {
				t.Fatalf("problems %q, want %q", res.Problems, tc.problem)
			}
		})
	}
}
