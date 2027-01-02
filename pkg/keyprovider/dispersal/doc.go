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

// Package dispersal is the key provider of an object store's dispersal
// engine (SPEC row dispersal-key-provider).
//
// A dispersed object is encrypted under an object key and its blocks under
// keys drawn from block-key seeds. The engine keeps the object key and the
// seeds in the object's manifest, wrapped under one manifest key by this
// provider:
//
//   - The manifest key is an HPKE private key whose decapsulation runs in a
//     hardware backend ([NewBackendManifestKey] for a backend's ECDH key,
//     [NewHybridManifestKey] for a backend ML-KEM key paired with one,
//     [NewPostQuantumManifestKey] for a lone backend ML-KEM key). A backend
//     key is refused when its attributes mark it exportable, its backend
//     does not report itself hardware-backed, the backend does not report
//     the key object its ECDH and deletion use as non-exportable and held
//     outside software ([types.KeyCustodyReporter]; a backend that reports no
//     custody, or an extractability attribute it does not disclose, is
//     refused), or no verification measured the key non-exportable and in
//     local hardware ([CustodyClaims], which a caller cannot fill in).
//     Nothing in go-xkms computes those claims yet, so every backend ECDH
//     key is refused, and with it every hybrid key. Custody is checked once, when the manifest key is built. An
//     ML-KEM key is refused when it does not report itself hardware-backed;
//     that report is its own and no claim proves it. The provider refuses
//     a key whose private half is in process memory and any manifest key
//     that is not one of these types, so every manifest key passed these
//     checks. A manifest key keeps its own copy of the attributes naming its
//     backend key, and decapsulates only inside a provider's wrap and unwrap
//     accounting: it exports no private key.
//   - The manifest key's public half is proven to be the backend key's: the
//     backend key's shared secret with an ephemeral key must match the one
//     computed from the public half, and [New] wraps a random secret and
//     opens it through the backend. A backend key serves one role, a
//     manifest key or the half of one hybrid key, whatever struct names it
//     (the role is kept by the key's public half), so destroying either
//     half of a hybrid key shreds everything wrapped under it and nothing
//     else.
//   - Wrapping is HPKE (RFC 9180) in the configured crypto-agility suite
//     (KEM/HKDF-hash/AEAD, see [cryptoagility.ParseSuite]); a policy may
//     require a hybrid (classical and ML-KEM) suite. The HPKE info binds the
//     suite, the purpose (object key or block seed), the object and the
//     block, so a wrapped key opens only for the object and block it was
//     wrapped for.
//   - [Provider.Shred] crypto-shreds every object under the manifest key by
//     destroying the key in its backend: no wrapped object key or seed opens
//     afterwards, so every dispersed object under it is unreadable. The
//     shred state belongs to the key, not the provider: every provider over
//     the key refuses to wrap or unwrap from then on, so none wraps to a
//     destroyed key. The suites are those HPKE defines: crypto-agility suites
//     with ML-KEM-512, a hybrid pair HPKE has no KEM for, or an HKDF-SHA3
//     KDF are refused.
package dispersal
