# ACME Server Handlers

This directory contains the HTTP handlers for the ACME (Automatic Certificate Management Environment) server implementation per RFC 8555.

## Files

### Core Service
- `service.go` - Core service infrastructure and helper functions
- `errors.go` - Error types of the handlers
- `audit.go` - Audit logger of the service
- `resilience.go` - Health handler and circuit breaker and degradation state
- `middleware.go` - Tenant context for requests
- `tenant_auth.go` - Tenant of a request from its verified account key
- `tenant_status.go` - Refusal of tenants that are not active

### RFC 8555 Compliant Handlers
- `directory.go` - ACME directory endpoint
- `new_nonce.go` - Nonce generation
- `new_account.go` - Account registration
- `account.go` - Account retrieval and modification
- `new_order.go` - Order creation
- `handler_order.go` - Order retrieval
- `order_finalize.go` - Order finalization with CSR
- `orders_list.go` - Orders listing
- `authorization.go` - Authorization status
- `challenge.go` - Challenge validation
- `certificate.go` - Certificate download
- `revoke_cert.go` - Certificate revocation
- `key_change.go` - Account key rollover
- `external_account_binding.go` - External account binding (RFC 8555 Section 7.3.4)
- `binding_lookup.go` - Reads and writes external account bindings by key identifier
- `identifier_policy.go` - Identifier syntax and issuance policy checks

### Non-RFC Handlers
- `ca_bundle.go` - CA bundle download (optional)
- `renewal_info.go` - Renewal information (RFC 9773)
- `replaces.go` - The `replaces` member of an order (RFC 9773)
- `ocsp.go` - OCSP requests (RFC 6960)
- `order_device_configuration.go` - Configuration a tenant defined for an enrolled device

### Device and Profile Orders
- `device_attest.go` - Verifier for `device-attest-01`
- `endorse_eab.go` - External account binding checks for `endorse-01`
- `endorse_activation.go` - Endorsement key activation for `endorse-01`
- `order_attestation.go` - What an order may become, by the challenge that validated it
- `order_publisher.go` - Publisher orders
- `order_svid.go` - X.509 SVID orders

### Hooks
- `hooks.go` - Hook types and registries: finalize, commit, pre-issuance and pre-sign
- `hooks_example.go` - Example finalize hooks
- `hooks_urisan.go` - Pre-sign hook that adds a cluster node's SPIFFE ID
- `compliance_attestation.go` - Pre-issuance hooks for PCR, event log, quote and device profile checks

## Dependencies

- `github.com/go-jose/go-jose/v4` - JOSE/JWS implementation
- `github.com/gorilla/mux` - HTTP router for URL parameters
- `github.com/jeremyhahn/go-qrdb/sdk/go` - Generic DAO interface
- `github.com/jeremyhahn/go-xkms/sdk/go` - Go SDK of go-xkms
- `github.com/jeremyhahn/go-xkms/pkg/acme/common` - ACME common utilities
- `github.com/jeremyhahn/go-xkms/pkg/acme/entities` - ACME domain models
- `github.com/jeremyhahn/go-xkms/pkg/acme/storage` - DAO interfaces
- `github.com/jeremyhahn/go-xkms/pkg/ca` - Certificate Authority interface

## Testing

The unit tests are next to the handlers:

```bash
go test ./pkg/acme/server/handlers/...
```
