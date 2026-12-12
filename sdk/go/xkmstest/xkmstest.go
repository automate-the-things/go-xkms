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

// Package xkmstest provides fixtures for testing programs that embed or call
// go-xkms, as net/http/httptest does for net/http. It is versioned with the
// SDK and covered by its own tests. It is for tests only: no production
// package imports it, so the fixtures never reach a production binary.
//
// A fixture here stands go-xkms up for a caller's test; nothing here reaches
// into go-xkms internals, and a test-only error value is exported only when a
// production caller branches on it. Package xkms (sdk/go) carries no
// test-only names.
//
// The fixtures:
//
// Secrets and barriers
//   - SecretLiteral seals a literal secret value.
//   - NewBarrierRegistry returns a tenant barrier registry over an in-memory
//     store, initialised with a test passphrase.
//
// OIDC credentials
//   - OIDCCredentialRegistryBarriers adapts a barrier registry to the
//     barriers an OIDC credential service seals under.
//   - NewOIDCCredentialService builds an OIDC credential service over those
//     barriers, with no refresh scheduler running.
//
// Password vault
//   - NewVaultService builds an in-process vault service over in-memory
//     tenant stores; VaultTenant is the tenant it serves.
//   - VaultSimulatedKey and NewVaultSimulatedKey simulate a PIN-protected
//     FIDO2 security key's hmac-secret extension; VaultRelyingParty is the
//     relying party vault passkeys enroll under.
//
// FIDO2 authenticator
//   - NewFIDO2MemoryStorage returns an in-memory FIDO2 credential store.
//   - FIDO2DefaultConfig returns the default authenticator configuration.
//   - NewFIDO2AutoGrantHandler returns a user-presence handler that grants
//     every request, for unattended tests.
//
// TPM
//   - ProvisionTPMFresh provisions a freshly created TPM (the simulator or a
//     vTPM): EK, Shared SRK and Platform SRK.
//   - EnrollPlatformSRK enrolls the Platform SRK on a TPM that was already
//     provisioned with the TCG-standard keys only.
//   - NewTPMMemoryCertStore returns an in-memory TPM certificate store.
//   - TPMNVOwnerIndexFirst and TPMNVOwnerIndexLast bound the NV owner-index
//     range a test allocates its NV indices in.
//
// PKCS#11
//   - NewPKCS11ModuleFactory creates a mock PKCS#11 module.
//   - NewPKCS11Suite builds a PKCS#11 conformance suite over a module factory.
//
// Attestation
//   - NewAttestationAuthority creates a self-signed attestation test root.
//   - AndroidKeyAttestation issues an Android key-attestation chain under it;
//     AndroidLockedVerifiedBoot is the root of trust of a locked device.
//
// FIPS and the enclave
//   - OutsideFIPS reports whether a test may use a non-approved algorithm,
//     rerunning it outside FIPS mode when it may not.
//   - OutsideFIPSAfterRefusal is OutsideFIPS after asserting the FIPS
//     refusal.
//   - RunWithEnclaveBudget reruns a test in a child process with the given
//     enclave memory budget.
package xkmstest

import (
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/oidc/credential"
	"github.com/jeremyhahn/go-xkms/pkg/testing/enclavetest"
	"github.com/jeremyhahn/go-xkms/pkg/testing/fipstest"
	"github.com/jeremyhahn/go-xkms/pkg/testing/pkcs11test"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/barriertest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/vaulttest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/vaulttest/vaultservice"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/tpm2test"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/authenticator"
)

// SecretLiteral seals value as a literal secret, failing the test on error.
var SecretLiteral = secrettest.Literal

// NewBarrierRegistry returns a tenant barrier registry over an in-memory
// store, initialised with a test passphrase.
var NewBarrierRegistry = barriertest.NewRegistry

// OIDCCredentialRegistryBarriers adapts a tenant barrier registry to the
// barriers NewOIDCCredentialService seals credentials under.
var OIDCCredentialRegistryBarriers = credential.RegistryBarriers

// NewOIDCCredentialService builds an OIDC credential service over the given
// barriers without starting a refresh scheduler.
var NewOIDCCredentialService = credential.New

// NewVaultService builds an in-process vault service whose password store
// manager serves tenants over in-memory tenant stores.
var NewVaultService = vaultservice.New

// VaultTenant is the tenant NewVaultService serves.
const VaultTenant = vaultservice.Tenant

// VaultSimulatedKey simulates a PIN-protected FIDO2 security key's
// hmac-secret extension for password-vault passkey tests.
type VaultSimulatedKey = vaulttest.SimulatedKey

// NewVaultSimulatedKey returns a simulated security key guarded by pin.
var NewVaultSimulatedKey = vaulttest.NewSimulatedKey

// VaultRelyingParty is the relying party vault passkeys enroll under.
const VaultRelyingParty = vaulttest.RelyingParty

// NewFIDO2MemoryStorage returns an in-memory FIDO2 credential store; all
// data is lost on Close.
var NewFIDO2MemoryStorage = authenticator.NewMemoryStorage

// FIDO2DefaultConfig returns the default FIDO2 authenticator configuration.
var FIDO2DefaultConfig = authenticator.DefaultConfig

// NewFIDO2AutoGrantHandler returns a user-presence handler that grants every
// presence and verification request.
var NewFIDO2AutoGrantHandler = authenticator.NewAutoGrantHandler

// ProvisionTPMFresh provisions a freshly created TPM (the development
// simulator or a tenant's vTPM): EK, Shared SRK and Platform SRK. A physical
// TPM is never provisioned this way.
var ProvisionTPMFresh = tpm2.ProvisionFresh

// EnrollPlatformSRK enrolls the Platform SRK on a freshly provisioned
// simulator or swtpm. Provision creates only the TCG-standard keys, and xkms
// seals under the Platform SRK.
var EnrollPlatformSRK = tpm2test.EnrollPlatformSRK

// NewTPMMemoryCertStore returns an in-memory TPM certificate store.
var NewTPMMemoryCertStore = store.NewMemoryCertStore

// The NV owner-index range (TCG "Registry of Reserved TPM 2.0 Handles and
// Localities", section 2.2): a test allocates its own NV indices in it.
const (
	TPMNVOwnerIndexFirst = tpm2.NVOwnerIndexFirst
	TPMNVOwnerIndexLast  = tpm2.NVOwnerIndexLast
)

// NewPKCS11ModuleFactory creates a mock PKCS#11 module and its teardown func.
var NewPKCS11ModuleFactory = pkcs11test.NewModuleFactory

// NewPKCS11Suite constructs a PKCS#11 conformance test suite.
var NewPKCS11Suite = pkcs11test.NewSuite

// NewAttestationAuthority creates a self-signed attestation test root that
// issues attestation chains.
var NewAttestationAuthority = appraisaltest.NewAuthority

// AndroidKeyAttestation issues an Android key-attestation chain under a test
// root created by NewAttestationAuthority.
var AndroidKeyAttestation = appraisaltest.AndroidKeyAttestation

// AndroidLockedVerifiedBoot is the root of trust of a locked, verified-boot
// handset.
var AndroidLockedVerifiedBoot = appraisaltest.LockedVerifiedBoot

// OutsideFIPS reports whether the test may use a non-approved algorithm; under
// fips140=only it reruns the test with fips140=off and returns false.
var OutsideFIPS = fipstest.OutsideFIPS

// OutsideFIPSAfterRefusal is OutsideFIPS after asserting err is the FIPS
// refusal (errors.Is want, or the module's own refusal when want is nil).
var OutsideFIPSAfterRefusal = fipstest.OutsideFIPSAfterRefusal

// RunWithEnclaveBudget reruns the test in a child process whose enclave
// allocator has the given budget; it returns true in the child.
var RunWithEnclaveBudget = enclavetest.RunWithBudget
