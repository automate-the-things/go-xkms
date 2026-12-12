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
// confidential VM's report: the VM report's report data begins with the
// 32-byte requester nonce of the GPU request, the value a guest asks both
// its GPU and its platform to attest over (pkg/enclaveprovider/confidentialvm
// Attest zero-pads a 32-byte nonce to the 64-byte report data). A verified,
// bound report yields [ProfileGPUMeasured] claims, each signed measurement
// block of class [ClassMeasured]; an unbound report is refused with
// [ErrUnbound].
//
// The VM side is unverified: no SNP or TDX report verifier exists yet, so the
// VM report is unverified bytes that anyone can build around the nonce. The
// claims therefore carry VMReportVerified false and never the
// [ClaimsProfile] (gpu-confidential) profile until a VM report verifier
// checks the VM report.
package gpu
