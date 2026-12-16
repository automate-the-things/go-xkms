// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

/**
 * Wire-contract coverage for AttestationAppraisalClient (the attestation
 * Verifier, pkg/api/rest/handlers_attestation_appraisal.go): every method's
 * verb, path, query and body, and error propagation.
 */

import { describe, it, expect } from 'vitest';
import { createClient } from './client.js';
import { newFakeFetch } from './testutil.js';
import { XkmsApiError } from './errors.js';
import type { AppraiseAttestationQuoteRequest, AttestationEndorsement } from './types/attestationAppraisal.js';

const BASE = 'https://xkms.example.com';
const ENDORSEMENTS = `${BASE}/api/v1/attestation/endorsements`;
const REFERENCE_VALUES = `${BASE}/api/v1/attestation/reference-values`;
const REFERENCE_VALUES_ENTRY = `${BASE}/api/v1/attestation/reference-values/entry`;

function make(fake: ReturnType<typeof newFakeFetch>) {
  return createClient({ baseURL: BASE, fetch: fake.fetch, token: () => 'tk' });
}

const endorsement: AttestationEndorsement = {
  name: 'ak-ca',
  kind: 'ak-root',
  certificate_pem: 'LS0tLS1CRUdJTg==',
  created_at: '2026-01-01T00:00:00Z',
};

describe('AttestationAppraisalClient (wire contract)', () => {
  it('stores, lists and deletes endorsements', async () => {
    const fake = newFakeFetch({ body: endorsement });
    const c = make(fake);

    const stored = await c.attestation.putEndorsement({
      name: 'ak-ca',
      kind: 'ak-root',
      certificate_pem: 'LS0tLS1CRUdJTg==',
    });
    expect(fake.calls[0]?.method).toBe('PUT');
    expect(fake.calls[0]?.url).toBe(ENDORSEMENTS);
    expect(fake.calls[0]?.body).toEqual({ name: 'ak-ca', kind: 'ak-root', certificate_pem: 'LS0tLS1CRUdJTg==' });
    expect(stored.kind).toBe('ak-root');

    fake.respond({ body: { endorsements: [endorsement] } });
    const roots = await c.attestation.listEndorsements('ak-root');
    expect(fake.calls[1]?.method).toBe('GET');
    expect(fake.calls[1]?.url).toBe(`${ENDORSEMENTS}?kind=ak-root`);
    expect(roots.endorsements[0]?.name).toBe('ak-ca');

    fake.respond({ body: { endorsements: [] } });
    await c.attestation.listEndorsements();
    expect(fake.calls[2]?.url).toBe(ENDORSEMENTS);

    fake.respond({ status: 204 });
    await c.attestation.deleteEndorsement('ak ca/1');
    expect(fake.calls[3]?.method).toBe('DELETE');
    expect(fake.calls[3]?.url).toBe(`${ENDORSEMENTS}?name=ak%20ca%2F1`);
  });

  it('stores, gets, lists and deletes reference values', async () => {
    const golden = { name: 'golden', manifest_id: 'm-1', pcr_indices: [0, 4, 7], stored_at: '2026-01-01T00:00:00Z' };
    const fake = newFakeFetch({ body: golden });
    const c = make(fake);

    await c.attestation.putReferenceValues({ name: 'golden', signed_corim: 'AAEC', repository: 'acme/app' });
    expect(fake.calls[0]?.method).toBe('PUT');
    expect(fake.calls[0]?.url).toBe(REFERENCE_VALUES);
    expect(fake.calls[0]?.body).toEqual({ name: 'golden', signed_corim: 'AAEC', repository: 'acme/app' });

    const got = await c.attestation.getReferenceValues('fw 1');
    expect(fake.calls[1]?.method).toBe('GET');
    expect(fake.calls[1]?.url).toBe(`${REFERENCE_VALUES_ENTRY}?name=fw%201`);
    expect(got.pcr_indices).toEqual([0, 4, 7]);

    fake.respond({ body: { reference_values: [golden] } });
    const listed = await c.attestation.listReferenceValues();
    expect(fake.calls[2]?.url).toBe(REFERENCE_VALUES);
    expect(listed.reference_values[0]?.manifest_id).toBe('m-1');

    fake.respond({ status: 204 });
    await c.attestation.deleteReferenceValues('a/b');
    expect(fake.calls[3]?.method).toBe('DELETE');
    expect(fake.calls[3]?.url).toBe(`${REFERENCE_VALUES_ENTRY}?name=a%2Fb`);
  });

  it('appraises a quote with a POST of the evidence', async () => {
    const quote: AppraiseAttestationQuoteRequest = {
      ak_certificate_pem: 'LS0t',
      quote: '/1RDRw==',
      signature: 'AAE=',
      nonce: 'bm9uY2U=',
      pcrs: { '0': 'AA==', '7': 'Bw==' },
      reference_values: 'golden',
    };
    const fake = newFakeFetch({
      body: {
        verified: true,
        cryptographic_failure: false,
        checks: [{ name: 'quote-signature', outcome: 'pass' }],
        reference_values: 'golden',
        appraised_at: '2026-01-01T00:00:00Z',
      },
    });
    const result = await make(fake).attestation.appraiseQuote(quote);
    expect(fake.calls[0]?.method).toBe('POST');
    expect(fake.calls[0]?.url).toBe(`${BASE}/api/v1/attestation/appraise`);
    expect(fake.calls[0]?.body).toEqual(quote);
    expect(result.verified).toBe(true);
    expect(result.checks[0]?.outcome).toBe('pass');
  });

  it('sends a launch log with the bank the PCRs were quoted in', async () => {
    const quote: AppraiseAttestationQuoteRequest = {
      ak_certificate_pem: 'LS0t',
      quote: '/1RDRw==',
      signature: 'AAE=',
      nonce: 'bm9uY2U=',
      pcrs: { '16': 'AA==' },
      reference_values: 'golden',
      pcr_bank: 'sha256',
      launch_log: [],
    };
    const fake = newFakeFetch({
      body: { verified: true, cryptographic_failure: false, checks: [], appraised_at: '2026-01-01T00:00:00Z' },
    });
    await make(fake).attestation.appraiseQuote(quote);
    expect(fake.calls[0]?.body).toEqual(quote);
  });

  it('refuses a launch log without its bank before sending', async () => {
    const fake = newFakeFetch({ body: {} });
    const c = make(fake);
    for (const pcr_bank of [undefined, '']) {
      // An untyped (JavaScript) caller: the type requires the bank.
      const req = {
        ak_certificate_pem: 'LS0t',
        quote: '/1RDRw==',
        signature: 'AAE=',
        nonce: 'bm9uY2U=',
        pcrs: { '16': 'AA==' },
        reference_values: 'golden',
        launch_log: [],
        ...(pcr_bank === undefined ? {} : { pcr_bank }),
      } as unknown as AppraiseAttestationQuoteRequest;
      const err = await c.attestation.appraiseQuote(req).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(TypeError);
      expect((err as Error).message).toMatch(/pcr_bank/);
    }
    expect(fake.calls).toHaveLength(0);
  });

  it('refuses a launch log in a bank the Verifier cannot replay before sending', async () => {
    const fake = newFakeFetch({ body: {} });
    const c = make(fake);
    // Blank, SHA-1 (never appraised), a case the Verifier does not match,
    // and a name it does not know.
    for (const pcr_bank of [' ', 'sha1', 'SHA256', 'sha3_256']) {
      const req: AppraiseAttestationQuoteRequest = {
        ak_certificate_pem: 'LS0t',
        quote: '/1RDRw==',
        signature: 'AAE=',
        nonce: 'bm9uY2U=',
        pcrs: { '16': 'AA==' },
        reference_values: 'golden',
        pcr_bank,
        launch_log: [],
      };
      const err = await c.attestation.appraiseQuote(req).catch((e: unknown) => e);
      expect(err, pcr_bank).toBeInstanceOf(TypeError);
      expect((err as Error).message, pcr_bank).toContain(JSON.stringify(pcr_bank));
    }
    expect(fake.calls).toHaveLength(0);
  });

  it('sends a launch log in each bank the Verifier replays', async () => {
    const fake = newFakeFetch({
      body: { verified: true, cryptographic_failure: false, checks: [], appraised_at: '2026-01-01T00:00:00Z' },
    });
    const c = make(fake);
    for (const pcr_bank of ['sha256', 'sha384', 'sha512']) {
      await c.attestation.appraiseQuote({
        ak_certificate_pem: 'LS0t',
        quote: '/1RDRw==',
        signature: 'AAE=',
        nonce: 'bm9uY2U=',
        pcrs: { '16': 'AA==' },
        reference_values: 'golden',
        pcr_bank,
        launch_log: [],
      });
    }
    expect(fake.calls.map((call) => (call.body as { pcr_bank: string }).pcr_bank)).toEqual(['sha256', 'sha384', 'sha512']);
  });

  it('sends a plain quote whatever its unread bank', async () => {
    const fake = newFakeFetch({
      body: { verified: true, cryptographic_failure: false, checks: [], appraised_at: '2026-01-01T00:00:00Z' },
    });
    await make(fake).attestation.appraiseQuote({
      ak_certificate_pem: 'LS0t',
      quote: '/1RDRw==',
      signature: 'AAE=',
      nonce: 'bm9uY2U=',
      pcrs: { '16': 'AA==' },
      reference_values: 'golden',
      pcr_bank: 'sha1',
    });
    expect(fake.calls).toHaveLength(1);
  });

  it('rejects with the server\'s status and message', async () => {
    const fake = newFakeFetch({ status: 404, body: { error: 'record not found' } });
    const c = make(fake);
    const err = await c.attestation.getReferenceValues('absent').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(XkmsApiError);
    expect((err as XkmsApiError).status).toBe(404);

    fake.respond({ status: 503, body: { error: 'attestation verifier unavailable' } });
    const appraiseErr = await c.attestation
      .appraiseQuote({ ak_certificate_pem: '', quote: '', signature: '', nonce: '', pcrs: {}, reference_values: 'golden' })
      .catch((e: unknown) => e);
    expect(appraiseErr).toBeInstanceOf(XkmsApiError);
    expect((appraiseErr as XkmsApiError).status).toBe(503);
  });
});
