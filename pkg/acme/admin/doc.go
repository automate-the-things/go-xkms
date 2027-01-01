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

/*
Package admin provides a REST API for administrative operations on the ACME CA.

The admin API is separate from the ACME API and provides management capabilities
for certificates, accounts, orders, and CA monitoring.

# Authentication

Every route requires an authenticated caller. The host mounts the routes with
one of two AuthHandler implementations:

  - AuthMiddleware reads a JWT from the "Authorization: Bearer <jwt>" header,
    validates it and binds it to the go-qrdb user it names.
  - MTLSAuthHandler authenticates the TLS client certificate. What it checks
    depends on whether the TrustedCA was given a go-qrdb client.

With client.WithQRDB, MTLSAuthHandler resolves the certificate to the go-qrdb
user it is bound to, within the tenant the certificate names. It refuses a
certificate bound to no user, a disabled user, a user whose permitted
authentication methods leave out mTLS, and a user of another tenant. With
either handler the caller's tenant and roles are then those of the go-qrdb
user, never a token claim or a certificate field.

The binding needs that option. A TrustedCA configured without it has no user
store: the TLS handshake still verifies the client certificate, but the
caller's name and tenant are read from the certificate and the caller has no
roles. AuthMiddleware refuses every token without it.

A caller that cannot be authenticated is answered 401.

In both cases the caller's tenant and roles are those of the go-qrdb user,
never a token claim or a certificate field. A caller that cannot be
authenticated is answered 401.

The package has no roles of its own. Each route names the go-qrdb permission
it needs, and PermissionGate asks go-qrdb whether the caller holds it. A
caller that does not is answered 403. When RBAC is disabled, every
authenticated caller is allowed.

The tenant routes make one exception. A tenant-scoped caller who names another
tenant is answered 404, the same answer as for a tenant that does not exist,
so the answer does not tell whether the other tenant exists. Except on the two
tenant update routes, the route's own permission is checked first, and a
caller without it is answered 403 whichever tenant the path names.

# Endpoints

Routes returns this table. Each route is listed with the permission it needs.

Certificate management:

	GET    /admin/certificates                  certs:list
	GET    /admin/certificates/expiring         certs:list
	GET    /admin/certificates/{serial}         certs:read
	POST   /admin/certificates/{serial}/revoke  certs:revoke

Account management:

	GET    /admin/accounts                      acme_accounts:list
	GET    /admin/accounts/{id}                 acme_accounts:read
	DELETE /admin/accounts/{id}                 acme_accounts:disable

Order management (reading one order also needs the account_id query
parameter):

	GET    /admin/orders                        acme_orders:list
	GET    /admin/orders/{id}                   acme_orders:read

Audit trail (system tenant callers only):

	GET    /admin/audit                         audit:read

CA status, statistics and algorithms:

	GET    /admin/status                        admin:status
	GET    /admin/stats                         admin:status
	GET    /admin/algorithms                    admin:capabilities

Tenant updates need tenants:update within the caller's own tenant and
tenants:update:cross for any other tenant:

	PUT    /api/v1/tenants/{id}
	PUT    /api/v1/tenants/{id}/status

The other tenant routes, relative to /api/v1/tenants/{id}:

	POST   /root-ca                             ca:create
	GET    /intermediate-cas                    ca:list
	POST   /intermediate-cas                    ca:create
	GET    /intermediate-cas/{caid}             ca:read
	PUT    /intermediate-cas/{caid}/status      ca:update
	PUT    /default-intermediate-ca             ca:update
	GET    /ca-status                           ca:read
	GET    /eab                                 acme_eab:list
	POST   /eab                                 acme_eab:create
	GET    /eab/{kid}                           acme_eab:read
	DELETE /eab/{kid}                           acme_eab:delete
	POST   /endorsements                        acme_endorsements:approve
	POST   /device-configurations               acme_device_configurations:configure
	DELETE /device-configurations/{configId}    acme_device_configurations:configure
	GET    /roles                               roles:list
	POST   /roles                               roles:create
	GET    /roles/{roleID}                      roles:read
	PUT    /roles/{roleID}                      roles:update
	DELETE /roles/{roleID}                      roles:delete
	GET    /users                               users:list
	POST   /users                               users:create
	GET    /users/{userID}                      users:read
	PUT    /users/{userID}                      users:update
	DELETE /users/{userID}                      users:delete

# Response Format

The /admin list endpoints and the tenant EAB list return a ListResponse:

	{
	  "items": [...],
	  "total": 100,
	  "page": 1,
	  "per_page": 20
	}

A single object is returned as is, without an envelope. For example,
GET /admin/stats returns a CAStats object.

An error is an RFC 7807 problem document (ProblemDetail) with the content type
application/problem+json:

	{
	  "type": "urn:trusted-ca:error:not-found",
	  "title": "Not Found",
	  "detail": "Certificate not found",
	  "status": 404
	}

# Pagination

The /admin list endpoints (certificates, certificates/expiring, accounts,
orders and audit) and the tenant EAB list support pagination via query
parameters:

  - page: Page number (default: 1)
  - per_page: Results per page (default: 20, or 25 for the audit trail;
    max: 100)

The tenant role and user lists name the page size differently and do not read
per_page:

  - page: Page number (default: 1)
  - page_size: Results per page (default: 20)

GET /intermediate-cas is not paginated: it reads none of these parameters and
returns the whole list as a JSON array.

# Filtering

List endpoints support various filters via query parameters:

Certificates:

  - status: Filter by certificate status (valid, revoked, expired)
  - subject: Filter by subject common name
  - expires_days: Filter certificates expiring within N days

Accounts:

  - status: Filter by account status (valid, deactivated, revoked)

Orders:

  - account_id: Filter by account ID
  - status: Filter by order status (pending, processing, valid, invalid)

# Example Usage

List all certificates with a JWT:

	curl -H "Authorization: Bearer $TOKEN" \
	  "https://ca.example.com/admin/certificates?page=1&per_page=20"

Get a certificate by serial number with a client certificate:

	curl --cert client.pem --key client-key.pem \
	  https://ca.example.com/admin/certificates/123456789

Revoke a certificate:

	curl -X POST \
	  -H "Authorization: Bearer $TOKEN" \
	  -H "Content-Type: application/json" \
	  -d '{"reason":"keyCompromise"}' \
	  https://ca.example.com/admin/certificates/123456789/revoke

Get CA statistics:

	curl -H "Authorization: Bearer $TOKEN" \
	  https://ca.example.com/admin/stats

# Security Considerations

  - Always use TLS in production: a JWT is a bearer credential
  - Give each application and user its own go-qrdb user
  - Keep token and client certificate lifetimes short
  - Monitor API access logs for suspicious activity
  - Grant minimum required privileges (principle of least privilege)
*/
package admin
