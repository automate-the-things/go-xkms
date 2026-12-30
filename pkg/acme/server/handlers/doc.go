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

// Package handlers holds the HTTP handlers of the ACME server (RFC 8555).
//
// NewRestService builds the service whose methods are the handlers. The caller
// registers them on its own router. The RFC 8555 handlers serve the directory,
// nonces, accounts, orders, authorizations, challenges, certificates,
// revocation and account key rollover.
//
// Some handlers are outside RFC 8555: RenewalInfoHandler answers RFC 9773
// renewal windows, and CABundleHandler returns the CA bundle.
package handlers
