# Post-Quantum Cryptography — User Guide

> **Status: NORMATIVE** · Feature: `post-quantum` · Repo: `go-xkms` · Last verified: 2026-12-27

## What you can do today, and how

| I want to... | Path |
|---|---|
| See which PQC algorithms a server supports | `xkmsctl algorithms` — see [`cli.md`](cli.md) |
| Generate an ML-DSA or ML-KEM key from a client/server deployment | Not available over REST/gRPC/QUIC/MCP/`xkmsctl` — see [`api.md`](api.md) |
| Generate and use an ML-DSA or ML-KEM key today | Embed go-xkms as a Go library (below), or go through the PKCS#11 module — see [`../pkcs11-provider-module/user.md`](../pkcs11-provider-module/user.md) |
| Verify an HSS/LMS signature | Call `pkg/quantum/hsslms` from Go — see [below](#verify-an-hsslms-signature) |
| Get SLH-DSA or XMSS, or sign with HSS/LMS | Not implemented anywhere in this repository |

## Check what a server supports

```
xkmsctl --server https://kms.example.com:8443 algorithms
```

Entries tagged `[post-quantum]` are ML-DSA-44/65/87 (signing) and
ML-KEM-768/1024 (key encapsulation), sourced from the server's compiled-in
backends. This does not create a key or tell you whether the server exposes a
way to create one — see the next section.

## Generate and use a post-quantum key (embedded Go)

There is no `xkmsctl key generate --key-algorithm ML-DSA-65` today; the
generic key-generation verb only recognizes RSA/ECDSA/Ed25519 and the
symmetric AEAD algorithms (see [`cli.md`](cli.md)). The supported path is to
import go-xkms directly:

```go
package main

import (
	"context"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func main() {
	backend, err := quantum.New(storage.New())
	if err != nil {
		panic(err)
	}
	defer backend.Close()

	ctx := context.Background()
	attrs := &types.KeyAttributes{
		CN:        "signing-key",
		KeyType:   types.KeyTypeSigning,
		StoreType: types.StoreQuantum,
		QuantumAttributes: &types.QuantumAttributes{
			Algorithm: types.QuantumAlgorithm("ML-DSA-65"),
		},
	}

	priv, err := backend.GenerateKey(ctx, attrs)
	if err != nil {
		panic(err)
	}
	signer := priv.(*quantum.MLDSAPrivateKey)
	sig, err := signer.Sign(nil, []byte("message"), nil)
	fmt.Println(sig, err)
}
```

Swap `Algorithm` for `"ML-KEM-768"` or `"ML-KEM-1024"`, set `KeyType` to
`types.KeyTypeEncapsulation`, and use
`*quantum.MLKEMPrivateKey.Encapsulate`/`Decapsulate` instead of
`Sign`/`Verify`. The backend does not generate ML-KEM-512
(`ErrUnsupportedAlgorithm`); that parameter set is available from
`pkg/quantum/mlkem512` and from the PKCS#11 module.

Storage above is `storage.New()` (in-memory); swap in any other
`storage.Backend` implementation for keys that must survive a restart. The
`quantum` backend that a server registers always uses in-memory storage
(`pkg/xkms/register_quantum.go:33-39`). The default AEAD tracker, which counts
the bytes `MLKEMPrivateKey.Encrypt` has encrypted, is in-memory only — see
[`engineering.md`](engineering.md).

## FIPS-mode deployments

Under `GODEBUG=fips140=only`:

- ML-DSA-44/65/87 and ML-KEM-768/1024 keep working — they are the Go
  Cryptographic Module's own implementation. ML-DSA needs module v1.26.0 or
  later; module v1.0.0 refuses it.
- ML-KEM-512 refuses to construct at all (`mlkem512.ErrFIPSMode`),
  because it depends on `cloudflare/circl`, which the FIPS module boundary
  cannot see or certify. If your deployment must run FIPS-only, do not
  select ML-KEM-512; use ML-KEM-768 or ML-KEM-1024 instead.
- HSS/LMS verification refuses (`hsslms.ErrFIPSMode`): it is code of this
  repository, outside the FIPS module boundary.
- SLH-DSA/XMSS were never available in the first place, in or out of
  FIPS mode.

## Verify an HSS/LMS signature

```go
pk, err := hsslms.ParsePublicKey(encodedPublicKey) // RFC 8554 encoding
if err != nil {
	return err
}
if err := hsslms.Verify(pk, message, signature); err != nil {
	return err // not a valid signature
}
```

The parameter sets are those SP 800-208 approves for LMS: SHA-256 or SHAKE256
at 32 or 24 bytes, one to eight levels.

## If you need SLH-DSA, XMSS, or HSS/LMS signing

None of these are implemented in this repository today — not in the Go
primitives, not in the PKCS#11 module (its mechanism constants exist for
protocol conformance and refuse at `*Init`; see
[`architecture.md`](architecture.md)). File a gap against this project rather
than adding a private implementation downstream — see this repository's
no-cruft policy in `CLAUDE.md`.
