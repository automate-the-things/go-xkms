// attestation-types.ts — compile-only consumer of the attestation wire types,
// type-checked by src/consumer-types.test.ts. It imports through the
// package's ESM entry (dist/index.d.ts), as a consumer does. Each literal carries a field
// the Go structs (pkg/attestation/appraisal/verifier.go) put on the wire, so
// a type that drops one fails the check.

import type {
  AppraiseAttestationQuoteRequest,
  AttestationEndorsement,
  AttestationResult,
  AttestationRootClass,
  BuiltinEndorsementKind,
  EndorsementKind,
  MeasurementLogEntry,
  PutAttestationEndorsementRequest,
} from '@go-xkms/sdk';

export const kinds: BuiltinEndorsementKind[] = ['ak-root', 'reference-signer', 'android-root', 'ek-root'];

/** A root purpose a server's format registry adds is a kind, with no cast. */
export const testRoot: PutAttestationEndorsementRequest = {
  name: 'test-root',
  kind: 'test-root',
  certificate_pem: 'LS0t',
};
export const customKinds: EndorsementKind[] = [...kinds, 'test-root'];

/** A returned record may carry a registered purpose; a list filters by one. */
export function isTestRoot(endorsement: AttestationEndorsement): boolean {
  const kind: EndorsementKind = endorsement.kind;
  return kind === 'test-root';
}

export const ekRoot: PutAttestationEndorsementRequest = {
  name: 'tpm-vendor',
  kind: 'ek-root',
  certificate_pem: 'LS0t',
};

export const androidRoot: PutAttestationEndorsementRequest = {
  name: 'google-root',
  kind: 'android-root',
  certificate_pem: 'LS0t',
};

/** An exhaustive switch over the built-in kinds: one the union lacks leaves `never` unassigned. */
export function describeBuiltinKind(kind: BuiltinEndorsementKind): string {
  switch (kind) {
    case 'ak-root':
      return 'attestation key';
    case 'reference-signer':
      return 'reference values';
    case 'android-root':
      return 'android key attestation';
    case 'ek-root':
      return 'endorsement key';
    default: {
      const unreachable: never = kind;
      return unreachable;
    }
  }
}

/** A switch over any kind ends in a default for registered purposes. */
export function describeKind(kind: EndorsementKind): string {
  switch (kind) {
    case 'ak-root':
    case 'reference-signer':
    case 'android-root':
    case 'ek-root':
      return describeBuiltinKind(kind);
    default:
      return `registered root purpose ${kind}`;
  }
}

export const measuredLaunch: AppraiseAttestationQuoteRequest = {
  ak_certificate_pem: 'LS0t',
  quote: '/1RDRw==',
  signature: 'AAE=',
  nonce: 'bm9uY2U=',
  pcrs: { '16': 'AA==' },
  reference_values: 'golden',
  pcr_bank: 'sha256',
  launch_log: [
    {
      sequence: 0,
      kind: 'anchor',
      base: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      image: '',
      image_digest: '',
      config_digest: '',
      policy_digest: '',
      pcr: 16,
      bank: 'sha256',
      measurement: null,
      recorded_at: '2026-01-01T00:00:00Z',
      chain: '00',
    },
    {
      sequence: 1,
      kind: 'launch',
      image: 'registry.example.com/app:1',
      image_digest: 'sha256:00',
      config_digest: 'sha256:01',
      policy_digest: 'sha256:02',
      trust_label: 'app',
      pcr: 16,
      bank: 'sha256',
      measurement: 'AQ==',
      recorded_at: '2026-01-01T00:00:01Z',
      chain: '01',
    },
  ],
};

/** The replay reads only the quoted bank: a launch log travels with it. */
// @ts-expect-error a request carrying a launch log carries its pcr_bank
export const launchLogWithoutBank: AppraiseAttestationQuoteRequest = {
  ak_certificate_pem: 'LS0t',
  quote: '/1RDRw==',
  signature: 'AAE=',
  nonce: 'bm9uY2U=',
  pcrs: { '16': 'AA==' },
  reference_values: 'golden',
  launch_log: measuredLaunch.launch_log ?? [],
};

/** A quote without a launch log needs no bank. */
export const plainQuote: AppraiseAttestationQuoteRequest = {
  ak_certificate_pem: 'LS0t',
  quote: '/1RDRw==',
  signature: 'AAE=',
  nonce: 'bm9uY2U=',
  pcrs: { '0': 'AA==' },
  reference_values: 'golden',
};

/** A quote with the EK certificate tied to its attestation key. */
export const quoteWithEK: AppraiseAttestationQuoteRequest = {
  ak_certificate_pem: 'LS0t',
  ek_certificate_pem: 'LS0t',
  quote: '/1RDRw==',
  signature: 'AAE=',
  nonce: 'bm9uY2U=',
  pcrs: { '0': 'AA==' },
  reference_values: 'golden',
};

export const rootClasses: AttestationRootClass[] = ['virtual', 'platform-rooted', 'hardware-rooted'];

/** The root class is one of the three: any other string fails the check. */
// @ts-expect-error a root class outside the three is not on the wire
export const unknownRootClass: AttestationRootClass = 'firmware-rooted';

/** A launch always extends a measurement: null is an anchor's alone. */
// @ts-expect-error a launch entry's measurement is a base64 string, never null
export const launchWithoutMeasurement: MeasurementLogEntry = {
  sequence: 2,
  kind: 'launch',
  image: 'registry.example.com/app:2',
  image_digest: 'sha256:03',
  config_digest: 'sha256:04',
  policy_digest: 'sha256:05',
  pcr: 16,
  bank: 'sha256',
  measurement: null,
  recorded_at: '2026-01-01T00:00:02Z',
  chain: '02',
};

/** Replay refuses an anchor without a base: it must be the bank's zero digest. */
// @ts-expect-error an anchor entry always carries its base
export const anchorWithoutBase: MeasurementLogEntry = {
  sequence: 0,
  kind: 'anchor',
  image: '',
  image_digest: '',
  config_digest: '',
  policy_digest: '',
  pcr: 16,
  bank: 'sha256',
  measurement: null,
  recorded_at: '2026-01-01T00:00:00Z',
  chain: '00',
};

/** Replay refuses an anchor that carries launch data. */
// @ts-expect-error an anchor entry extends nothing, so its measurement is empty
export const anchorWithMeasurement: MeasurementLogEntry = {
  sequence: 0,
  kind: 'anchor',
  base: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
  image: '',
  image_digest: '',
  config_digest: '',
  policy_digest: '',
  pcr: 16,
  bank: 'sha256',
  measurement: 'AQ==',
  recorded_at: '2026-01-01T00:00:00Z',
  chain: '00',
};

export const signedResult: AttestationResult = {
  verified: true,
  cryptographic_failure: false,
  checks: [{ name: 'quote-signature', outcome: 'pass' }],
  trust_anchor: 'tpm-vendor',
  boot_state: 'verified',
  key_origin: 'generated',
  root_class: 'hardware-rooted',
  firmware_stages: [
    { stage: 'boot-rom', class: 'absent' },
    { stage: 'trusted-firmware', class: 'measured', register: 0, position: 0, algorithm: 'sha256', digest: 'AQ==' },
  ],
  boot_stages: [{ class: 'unlisted', register: 4 }],
  appraised_at: '2026-01-01T00:00:00Z',
  results: ['eyJhbGciOiJFUzI1NiJ9.e30.sig'],
};

export const firstPosition: number | undefined = signedResult.firmware_stages?.[1]?.position;

export const firstResult: string | undefined = signedResult.results?.[0];
