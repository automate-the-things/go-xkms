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

package transport

import (
	pkgtransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// Service interfaces re-exported from pkg/transport.
type ConnectionService = pkgtransport.ConnectionService
type BackendService = pkgtransport.BackendService
type KeyService = pkgtransport.KeyService
type KeyVersionService = pkgtransport.KeyVersionService
type CryptoUtilityService = pkgtransport.CryptoUtilityService
type CryptoService = pkgtransport.CryptoService
type CertService = pkgtransport.CertService
type SealService = pkgtransport.SealService
type PIVService = pkgtransport.PIVService
type FIDO2Service = pkgtransport.FIDO2Service
type CAService = pkgtransport.CAService
type TCGCAService = pkgtransport.TCGCAService
type PINService = pkgtransport.PINService
type UserService = pkgtransport.UserService
type PasswordService = pkgtransport.PasswordService
type SealStoreService = pkgtransport.SealStoreService
type TPMPolicyService = pkgtransport.TPMPolicyService
type OIDCCredentialService = pkgtransport.OIDCCredentialService
type SigningKeyService = pkgtransport.SigningKeyService
type ReleaseSigningService = pkgtransport.ReleaseSigningService
type AttestationAppraisalService = pkgtransport.AttestationAppraisalService
type TransparencyLogService = pkgtransport.TransparencyLogService
type TrustRootService = pkgtransport.TrustRootService

// CryptoPolicyService reads and writes the operator and tenant crypto policies.
type CryptoPolicyService = pkgtransport.CryptoPolicyService
type CredentialManagementService = pkgtransport.CredentialManagementService
type TenantService = pkgtransport.TenantService
type EscrowService = pkgtransport.EscrowService
type BootstrapService = pkgtransport.BootstrapService
type DeviceService = pkgtransport.DeviceService

// Client composes all service sub-interfaces into a unified client.
type Client = pkgtransport.Client
