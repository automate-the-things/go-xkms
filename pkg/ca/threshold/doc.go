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

// Package threshold implements the threshold-ca SPEC row: a CA key held as
// FROST (RFC 9591) key shares by named share holders under the deployment's
// custody rule, so that a certificate issues only with a quorum of shares.
//
// # Custody rule
//
// A CustodyRule names the share holders and the threshold: the number of
// distinct holders whose shares a ceremony needs. NewAuthority deals one
// share per named holder; the group key never exists whole after the deal.
//
// # Ceremonies
//
// Every ceremony (key generation, signing, certificate issuance, share
// refresh and resharing) appends a Record to the deployment's CeremonyLog,
// the transparency log. NewTransparencyLog is the CeremonyLog over the CA's
// transparency log. A ceremony whose record cannot be appended fails:
// its signature, certificate or new shares are discarded and the authority's
// state is unchanged.
//
// Sign and IssueCertificate refuse fewer shares than the threshold, a share
// of a holder outside the current membership, a share of an earlier epoch
// and two shares of the same holder. Aggregation verifies every signature
// share against the current verification shares (RFC 9591 §5.4), and the
// aggregate signature is verified against the group key before it is
// returned.
//
// Refresh gives every current holder a new share of the same key on a
// zero-polynomial refresh. Reshare takes current shares, enough that the
// ones not presented fall below the threshold (ErrOldQuorumRetained
// otherwise: the group key is unchanged, so an unretired old quorum would
// still sign under it; rotate the CA key when its shares cannot be
// retired), and deals the same group key to the holders of a new custody rule, which may
// remove and add holders and raise or lower the threshold: each presented
// share, weighted by its Lagrange coefficient, is dealt again on a fresh
// polynomial, and the new shares are checked to interpolate the group key.
// The shares of removed holders, and every share of the old polynomial,
// sign nothing afterwards. Both bump the epoch and wipe the presented
// shares; an added holder gets an identifier never dealt before.
//
// # Suites
//
// Quorum signing works in every go-frost suite (types.FrostAlgorithm).
// IssueCertificate issues X.509 certificates in FROST-Ed25519-SHA512, whose
// signatures are RFC 8032 Ed25519 signatures; the other suites have no X.509
// signature algorithm and are refused with ErrNoX509Algorithm.
//
// # Whole keys
//
// For a CA key in a suite with no threshold scheme (RSA, ECDSA, and the
// ML-DSA-44/65/87 suites, whose certificates the CA package builds), a
// WholeKeyAuthority keeps the CA key whole and signs only what a quorum of
// the custody rule's holders approved, each with a whole key of their own
// (Ed25519, ECDSA P-256/P-384/P-521 or RSA of at least 2048 bits, no key
// shared by two holders). An approval is a holder's signature over a
// Proposal: the ceremony, the authority's key and epoch, and the digest of
// the certificate's to-be-signed bytes or of the new custody rule. The CA
// key is handed only the approved bytes. Reshare changes the holders, their
// keys or the threshold with a quorum of the current holders, and starts a
// new epoch, so earlier approvals, removed holders and replaced keys
// approve nothing. Its ceremonies are logged like a threshold key's.
package threshold
