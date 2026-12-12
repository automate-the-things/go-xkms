// Certificate listing across backends.
//
// GET /certs needs a backend: the server answers 400 ErrMissingBackend when
// the query names none. Every console view that lists certificates therefore
// lists the backends first (GET /backends, gated on backends:list) and reads
// every page of each backend's certificates. This module is the one place
// that loop lives.
import type { CertificateInfo, XkmsClient } from "@go-xkms/sdk";

/** The client surface the listing needs. */
export type CertListClient = Pick<XkmsClient, "backends" | "certs">;

/** A certificate with the backend that holds it. */
export type BackendCert = CertificateInfo & { backend: string };

/** Reads every page of one backend's certificates. */
export async function listBackendCerts(client: CertListClient, backend: string): Promise<CertificateInfo[]> {
  const certs: CertificateInfo[] = [];
  for (let page = 1; ; page++) {
    const resp = await client.certs.list(backend, { page });
    certs.push(...resp.certificates);
    if (resp.pagination?.has_more !== true) return certs;
  }
}

/**
 * Lists the backend ids. GET /backends needs backends:list, so a role with
 * certs:read alone cannot find which backend holds a certificate: the error
 * says so.
 */
export async function listBackendIds(client: CertListClient): Promise<string[]> {
  try {
    const { backends } = await client.backends.list();
    return backends.map((b) => b.id);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    throw new Error(`Cannot list backends (needs backends:list): ${msg}`);
  }
}

/**
 * Lists every backend's certificates, each tagged with its backend. A backend
 * whose list fails is skipped; when every backend fails, the first error is
 * thrown so the view shows it rather than an empty table.
 */
export async function listAllCerts(client: CertListClient): Promise<BackendCert[]> {
  const ids = await listBackendIds(client);
  const out: BackendCert[] = [];
  let firstError: unknown = null;
  let failed = 0;
  for (const backend of ids) {
    try {
      const certs = await listBackendCerts(client, backend);
      out.push(...certs.map((c) => ({ ...c, backend })));
    } catch (e) {
      failed++;
      firstError ??= e;
    }
  }
  if (ids.length > 0 && failed === ids.length) throw firstError;
  return out;
}

/**
 * Finds the backend that holds certId and that backend's certificates. With
 * backend given, only that backend is read; otherwise the first that holds it.
 */
export async function findCertBackend(
  client: CertListClient,
  certId: string,
  backend?: string,
): Promise<{ backend: string; certs: CertificateInfo[] } | null> {
  // A named backend is the only one asked: the same id may exist on another
  // backend, and the caller wants this one's certificate.
  if (backend) {
    const certs = await listBackendCerts(client, backend);
    return certs.some((c) => c.key_id === certId) ? { backend, certs } : null;
  }
  for (const b of await listBackendIds(client)) {
    let certs: CertificateInfo[];
    try {
      certs = await listBackendCerts(client, b);
    } catch {
      continue;
    }
    if (certs.some((c) => c.key_id === certId)) return { backend: b, certs };
  }
  return null;
}
