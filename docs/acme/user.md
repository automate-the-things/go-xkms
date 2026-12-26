# ACME Admin App — User Guide

> **Status: REFERENCE** · Last verified: 2026-12-25
> How to use the forms of the ACME admin app. The views and the API paths they
> call are in [gui/admin/views.md](gui/admin/views.md).

## Create a tenant

On **Tenants**, choose **Create Tenant**. The Create Tenant form has four
fields, all required:

- **Tenant ID**: the tenant's unique identifier, for example `acme-corp`
- **Display Name**: the name shown in the list
- **First admin's username**: the user who administers the new tenant
- **First admin's key fingerprint**: the SHA-256 of that user's key, taken
  over its DER SubjectPublicKeyInfo, as 64 hex characters

A field left empty is named in the dialog and nothing is sent. When the server
refuses the create, the dialog stays open and shows the server's reason, which
names the field.
