fix(azurekv,gcpkms): bind each key to its tenant and refuse another tenant's key

SPEC row: multi-tenancy

## What changes

Azure Key Vault and GCP KMS keys are now bound to the tenant that created them, as AWS KMS keys already are (#2636).

### Recording the tenant and refusing names (#3292)

- Every create, generate and import writes the caller's tenant into the key's metadata record (`tenant_id`, plus `tenant_bound: true`).
- A create, generate or import of a name whose record belongs to another tenant is refused with `ErrKeyAlreadyExists`. The same goes for a name that is already in the vault or key ring with no record to say whose it is: that key belongs to the system tenant, or to the tenant `LegacyTenantKeys` assigns it to.
- Azure `GenerateSymmetricKey` checks whether a key or secret of the name is already in the vault before it writes the record. Before this, a tenant could take over an unrecorded vault key through the shared record.
- Azure: only an HTTP 404 from the vault means a name is free. Any other failed lookup (throttling, 403, network) fails the create or import with `ErrKeyRetrievalFailed`, so the name is never bound to the caller.
- Azure `Save` refuses three writes: from a caller the key does not allow, a write that sets or changes `tenant_id` or `tenant_bound`, and a tenant's write that is not a JSON object. GCP `Save` already refuses every write, and a test now proves it writes no record.
- When the system tenant writes into a key that `LegacyTenantKeys` assigns to a tenant, the record names that tenant. The assignment is kept, not dropped.

### Access checks on get, sign, decrypt, rotate and delete (#3322)

- Get (public key and metadata), `GetKey`, `Signer`, `Sign`, `Decrypter`, `RotateKey`, `Delete` and `DeleteKey` refuse a caller whose tenant does not own the key. They return the new `ErrKeyTenantMismatch` (Azure and GCP), which is never `ErrKeyNotFound`.
- GCP `DeleteKey` checks the tenant under the backend lock. It removes the metadata record only after the key versions are destroyed, so a failed destroy leaves the key bound to its tenant.

### Configuration

- New setting `legacy_tenant_keys` (`Config.LegacyTenantKeys`) in both backends. It maps a key name with no tenant recorded (no record, or a record from before this release) to the tenant that owns it. That tenant can then use, list and delete the key, and the system tenant keeps access. `Validate` refuses an entry with an empty name or tenant.

### Breaking change

- **The unscoped operator (system tenant) is now refused tenant-bound keys.** Get, sign, decrypt, rotate, delete and import of a tenant's key all return `ErrKeyTenantMismatch` or `ErrKeyAlreadyExists` for it. It keeps access to its own keys and to keys with no tenant recorded.

### Listing

- Each listed key carries its tenant (for a key with no tenant recorded, the tenant `LegacyTenantKeys` assigns it to), so a tenant-scoped view lists only its own keys.
- Azure `ListKeys` skips a record whose `tenant_id` is not a string, as it already skips a record that is not valid JSON.
- GCP `ListKeys` fails the whole listing when one key's record cannot be read or decoded. It never lists such a key as having no owner.

### Upgrade step

Before upgrading, list each key a tenant owns that has no tenant recorded in `legacy_tenant_keys`. Never list an operator key (CA, seal) there.

Closes #3292
Closes #3322
