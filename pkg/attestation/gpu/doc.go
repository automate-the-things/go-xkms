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

// Package gpu is the evidence format of confidential GPU attestation reports
// (SPEC row gpu-evidence).
//
// A report in [FormatSPDMMeasurements] is the SPDM 1.1 GET_MEASUREMENTS
// request a confidential VM sent its GPU, with a signature requested, the
// GPU's signed MEASUREMENTS response, and the GPU's certificate chain.
// [Verify] verifies the chain to the GPU vendor roots the caller holds, the
// response signature by the GPU's leaf key, and the report's binding to the
// confidential VM's report: the VM report's 64-byte report data is
// the 32-byte requester nonce of the GPU request, the value a guest asks
// both its GPU and its platform to attest over, followed by the evidence
// digest of this GPU report: SHA-256 over the domain label
// "go-xkms gpu-evidence report-data v1" and a zero byte, then the request,
// the signed response and each certificate of the chain, leaf first, each
// preceded by its length as a big-endian uint64, the certificates preceded
// by their count as a big-endian uint64. So the VM report commits to the one
// GPU report, its measurements and its device key, and another GPU report
// answering the same nonce is refused. A verified,
// bound report yields [ProfileGPUMeasured] claims, each signed measurement
// block of class [ClassMeasured]; an unbound report is refused with
// [ErrUnbound].
//
// This package verifies no VM report itself. The caller's VM report verifier,
// [Options.VerifyVMReport], checks the SNP report or TD quote; a bound report
// whose VM report it verifies yields [ClaimsProfile] (gpu-confidential)
// claims with VMReportVerified true, and one it refuses is refused with
// [ErrVMReport]. Without a VM report verifier the VM report is unverified
// bytes that anyone can build around the nonce, so the claims carry
// VMReportVerified false and the [ProfileGPUMeasured] profile.
package gpu
