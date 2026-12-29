import type { CreateTenantRequest } from '@trustedca/shared/api/types';

/** The values of the Create Tenant form, as typed. */
export interface CreateTenantForm {
  id: string;
  name: string;
  adminUsername: string;
  adminKeyFingerprint: string;
}

function required(label: string, value: string): string {
  const trimmed = value.trim();
  if (!trimmed) throw new Error(`${label} is required.`);
  return trimmed;
}

/**
 * The request the form sends. The server creates no tenant without its first
 * admin, so an empty field is refused here by its label; what the values must
 * be is the server's to check.
 */
export function createTenantRequest(form: CreateTenantForm): CreateTenantRequest {
  return {
    id: required('Tenant ID', form.id),
    name: required('Display Name', form.name),
    admin_username: required("First admin's username", form.adminUsername),
    admin_key_fingerprint: required("First admin's key fingerprint", form.adminKeyFingerprint),
  };
}
