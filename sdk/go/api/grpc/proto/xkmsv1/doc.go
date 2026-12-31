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

// Package xkmsv1 is the SDK gRPC service registration for xkey, under the
// source names of pkg/api/grpc/proto/xkmsv1. Its RegisterKeystoreServiceServer
// registers the same KeystoreService descriptor every xkmsd listener does.
// xkey imports this package instead of go-xkms internals so it depends only
// on the SDK. The package depends only on gRPC and the generated protobuf
// package; the sdk/go registration helpers call it.
package xkmsv1
