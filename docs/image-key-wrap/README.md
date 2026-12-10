# Image key wrap

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Encrypted images carry each layer encrypted with its own symmetric key, and that layer key wrapped in the layer's annotations. go-xkms wraps the layer key with a named tenant image key that it holds and never exports; the wrap protocol is a go-xkms call, not a key file or a recipient public key on disk. Unwrapping is a key release (attested-key-release) under the image's release policy, so a node whose evidence does not match gets no layer key. go-quicbaas consumes it for encrypted images pulled inside the guest. It does not encrypt or decrypt layers itself.

## Acceptance

A layer key of an encrypted image is wrapped and unwrapped by a named tenant image key that never leaves go-xkms. Unwrap is a key release under the image's release policy, and rotating the image key rewraps without re-encrypting layers. Seam: provides go-quicbaas encrypted images.
