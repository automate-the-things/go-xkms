// Copyright (c) 2025-2026 Jeremy Hahn
// Copyright (c) 2025-2026 Automate The Things, LLC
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

// Package dnssec is go-xkms's one DNSSEC-validating resolver, the resolver of
// every DNS lookup that decides trust (SPEC row validating-resolver, plan
// docs/plans/3595.md).
//
// A lookup starts at servers the resolver holds and asks the zones' own
// servers, following each delegation, over UDP and then over TCP when an
// answer is truncated. It asks no upstream resolver and keeps no cache: what
// one lookup learns lives for that lookup only. A lookup that cannot reach a
// zone's servers, or that a server answers with a failure, is indeterminate;
// it never falls back to another resolver and never reads as an answer that a
// name does not exist.
//
// Every answer is validated from a trusted key down: the key set of each zone
// on the way is signed by a key its parent's DS records name, and the answer,
// or the proof that there is none, is signed by the zone that gives it. A
// lookup returns one of five results: secure, secure denial, insecure, bogus
// or indeterminate.
//
// The resolver is not exported yet: nothing outside this package may decide
// trust from it until the limits on its work, its keys and its policy are in
// place.
package dnssec
