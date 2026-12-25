# Image key wrap

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Images in the ocicrypt encrypted-layer format carry each layer encrypted with its own symmetric key, and that layer key wrapped in the layer's annotations. go-xkms wraps the layer key with a named tenant image key that it holds and never exports; the wrap and unwrap are the ocicrypt key-provider protocol served by go-xkms, not a key file or a recipient public key on disk. Unwrapping is a key release (attested-key-release) under the image's release policy, so a node whose evidence does not match gets no layer key. go-quicbaas consumes it for encrypted images pulled inside the guest. It does not encrypt or decrypt layers itself.

## Acceptance

go-xkms serves the ocicrypt key-provider protocol for a named tenant image key that never leaves go-xkms. The key-provider wrap call wraps a layer key of an image in the ocicrypt encrypted-layer format (`+encrypted` layer media types, wrapped keys in layer annotations); the unwrap call is a key release under the image's release policy (`attested-key-release`). A layer key is stored only wrapped under that image key: no registry, node disk or file holds one in the clear. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: the key wrap `AES_256_KWP`. Rotating the image key rewraps without re-encrypting layers. Seam: provides go-quicbaas `image-encryption`.

## Planned, and what is on main

The feature is planned: the Acceptance section above is the target. On main today, only the algorithm use `image-layer-key-wrap` exists (`pkg/cryptoagility/use.go`), with its default `AES_256_KWP`. The key-provider service, the wrap call and the unwrap call are not built yet.
