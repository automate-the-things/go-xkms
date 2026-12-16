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

// Package sshwire holds wire values shared by the SSH API server and the SSH
// SDK client that are not part of the SDK's public API.
package sshwire

import "google.golang.org/genproto/googleapis/rpc/errdetails"

// UnsupportedSignatureAlgorithmCode is the machine-readable code a REST
// error envelope carries (field "code", with "algorithm" and "key_type")
// when the server refuses a signature algorithm. The REST client rebuilds
// *UnsupportedSignatureAlgorithmError from it; the response status stays
// HTTP 400.
const UnsupportedSignatureAlgorithmCode = "unsupported_signature_algorithm"

// RefusalDomain is the ErrorInfo domain of the gRPC refusal detail.
const RefusalDomain = "xkms.ssh"

// RefusalErrorInfo is the detail a gRPC status carries when the server
// refuses a signature algorithm: reason UnsupportedSignatureAlgorithmCode,
// with the algorithm asked for and the type of the key the server holds.
// The gRPC client rebuilds *UnsupportedSignatureAlgorithmError from it.
func RefusalErrorInfo(algorithm, keyType string) *errdetails.ErrorInfo {
	return &errdetails.ErrorInfo{
		Reason: UnsupportedSignatureAlgorithmCode,
		Domain: RefusalDomain,
		Metadata: map[string]string{
			"algorithm": algorithm,
			"key_type":  keyType,
		},
	}
}

// RefusalFromDetails returns the algorithm and key type of the refusal
// detail among a gRPC status's details, and whether there is one.
func RefusalFromDetails(details []any) (algorithm, keyType string, ok bool) {
	for _, d := range details {
		info, isInfo := d.(*errdetails.ErrorInfo)
		if !isInfo || info.GetReason() != UnsupportedSignatureAlgorithmCode || info.GetDomain() != RefusalDomain {
			continue
		}
		algorithm, keyType = info.GetMetadata()["algorithm"], info.GetMetadata()["key_type"]
		if algorithm != "" && keyType != "" {
			return algorithm, keyType, true
		}
	}
	return "", "", false
}
