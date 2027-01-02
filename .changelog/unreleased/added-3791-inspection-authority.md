- **A tenant can have one inspection authority, a CA of its own whose key cannot leave the key backend.**
  `TenantAwareAdminService` creates, reads and destroys it (`pkg/acme/admin/inspection_authority.go`). It is
  self-signed, for server authentication only, and separate from the tenant's identity CAs. A second one for the
  tenant is refused (`ErrInspectionCAExists`), and so is a key backend that can export the key
  (`kms.ErrKeyExportable`), which includes the software and Vault backends. Destroying it revokes it and deletes
  its key. No transport serves it yet, and it issues no signing certificates yet. Refs #3791
