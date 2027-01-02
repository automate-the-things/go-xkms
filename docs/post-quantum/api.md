# Post-Quantum Cryptography — API

> **Status: NORMATIVE** · Feature: `post-quantum` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport shapes in general are described once in
[`../key-management/api.md`](../key-management/api.md) §"How the six
transports are shaped". This document covers what is specific to PQC:
**there is no REST, gRPC, QUIC, or MCP surface that generates a post-quantum
key, encapsulates or decapsulates.** Sign and verify accept an ML-DSA key that
a backend already holds.

## Capability matrix

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded (Go) | PKCS#11 module |
|---|---|---|---|---|---|---|
| List/discover PQC algorithms | `GET /api/v1/algorithms` (`RouteAuthPublic`) | same RPC shape | same | `xkms.algorithms` | `pkg/api/transport/embedded.Transport.Algorithms` | `C_GetMechanismList` / `C_GetMechanismInfo` |
| Generate ML-DSA-44/65/87 key | **absent** | **absent** | **absent** | **absent** | `quantum.New(store).GenerateKey(ctx, attrs)` with `attrs.QuantumAttributes.Algorithm` set | `C_GenerateKeyPair(CKM_ML_DSA_KEY_PAIR_GEN)` |
| Generate ML-KEM-768/1024 key | **absent** | **absent** | **absent** | **absent** | same, `IsKEM()` branch | `C_GenerateKeyPair(CKM_ML_KEM_KEY_PAIR_GEN)` |
| Generate ML-KEM-512 key | **absent** | **absent** | **absent** | **absent** | `pkg/quantum/mlkem512` only; `QuantumBackend` answers `ErrUnsupportedAlgorithm` | `C_GenerateKeyPair(CKM_ML_KEM_KEY_PAIR_GEN)` |
| ML-DSA sign/verify | existing key only | existing key only | existing key only | existing key only | `MLDSAPrivateKey.Sign`/`Verify` | `C_SignInit(CKM_ML_DSA)` / `C_VerifyInit` |
| ML-KEM encapsulate/decapsulate | **absent** | **absent** | **absent** | **absent** | `MLKEMPrivateKey.Encapsulate`/`Decapsulate` | `C_EncapsulateKey(CKM_ML_KEM)` / `C_DecapsulateKey` |
| SLH-DSA generate, sign, verify | **absent** | **absent** | **absent** | **absent** | **absent** from the backend — call `pkg/quantum/slhdsa` directly (see [`engineering.md`](engineering.md)) | `C_GenerateKeyPair(CKM_SLH_DSA_KEY_PAIR_GEN)`, `C_SignInit(CKM_SLH_DSA)` / `C_VerifyInit`; the pre-hash mechanisms are refused |
| HSS/LMS verify | **absent** | **absent** | **absent** | **absent** | `hsslms.Verify` (`pkg/quantum/hsslms`) | **absent** — `CKM_HSS` declared, refused at `*Init` |
| XMSS (any operation), HSS/LMS key generation and signing | **absent** | **absent** | **absent** | **absent** | **absent** — no `pkg/quantum` package | **absent** — mechanisms declared, refused at `*Init` (see [`architecture.md`](architecture.md)) |

"Embedded (Go)" is not a network transport: it means constructing
`*pkg/keyprovider/quantum.QuantumBackend` inside a Go process that imports
`github.com/jeremyhahn/go-xkms`, either directly
(`quantum.New(storage.New())`) or through the SDK re-export
(`sdk/go/backends_quantum.go`: `xkms.NewQuantumBackend`,
`xkms.QuantumBackendConfig`). It requires no daemon and no authentication of
its own — the caller *is* the process holding the key.

## Why REST/gRPC generation is absent, precisely

The `POST /api/v1/keys` handler (`GenerateKeyHandler`,
`pkg/api/rest/handlers.go:220-286`) and the other transports pass the request
to `XKMSService.GenerateKey` (`pkg/xkms/servicer_key.go:60`). It builds the
key attributes in `buildKeyAttributes` (`pkg/xkms/servicer_key.go:2034-2140`),
which reads `req.Algorithm` two ways only: as a symmetric algorithm, or as an
asymmetric one (RSA, ECDSA, Ed25519 and the like). No branch sets
`QuantumAttributes`, and an ML-DSA or ML-KEM name is refused with
`ErrUnsupportedKeyAlgorithm`.

## Sign and verify with an existing ML-DSA key

When the named key is an ML-DSA key, `Sign` and `Verify` take the message
itself under the empty context (`pkg/xkms/servicer_crypto.go:679-693`,
`:1015-1022`). A `hash` in the request does not apply, and a request with
`data_is_digest` set is refused. Empty data is refused.

## Discovery: `Algorithms`

The one PQC-aware call every transport does carry is algorithm discovery,
consumed by `xkmsctl algorithms` (see [`cli.md`](cli.md)). Each entry is a
`client.AlgorithmInfo` with a `PostQuantum bool` field
(`cmd/xkmsctl/algorithms.go:78-101` reads `a.PostQuantum`); it reports
availability, not a generation capability.

## Embedded Go usage

```go
import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
)

backend, err := quantum.New(storage.New())
if err != nil {
	// handle
}
defer backend.Close()

attrs := &types.KeyAttributes{
	CN:        "my-ml-dsa-key",
	KeyType:   types.KeyTypeSigning,
	StoreType: types.StoreQuantum,
	QuantumAttributes: &types.QuantumAttributes{
		Algorithm: types.QuantumAlgorithm("ML-DSA-65"),
	},
}
priv, err := backend.GenerateKey(context.Background(), attrs)
```

`priv` is a `*quantum.MLDSAPrivateKey` (or `*quantum.MLKEMPrivateKey` for a
KEM algorithm, whose `KeyType` is `types.KeyTypeEncapsulation`); see [`engineering.md`](engineering.md) for the full method
set. The SDK re-export path (`sdk/go/backends_quantum.go`) is identical, only
importing the types under the `xkms.` prefix instead of `quantum.`.

## PKCS#11 module

The mechanism tables (`CKM_ML_DSA*`, `CKM_ML_KEM*`, `CKM_SLH_DSA*`, the refused
`CKM_HASH_SLH_DSA*`/`CKM_HSS*`/`CKM_XMSS*` family) are in
[`../pkcs11-provider-module/engineering.md`](../pkcs11-provider-module/engineering.md)
§Mechanisms; the module's `C_*` surface is described in
[`../pkcs11-provider-module/api.md`](../pkcs11-provider-module/api.md).
