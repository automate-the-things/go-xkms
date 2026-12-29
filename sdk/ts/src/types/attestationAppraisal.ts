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
 * The attestation Verifier (go-xkms#1608): a tenant's trust anchors, its
 * signed reference values, and the appraisal of a TPM quote against them.
 * Mirrors pkg/attestation/appraisal/verifier.go.
 */

import type { Base64, RFC3339 } from './common.js';

/**
 * What an endorsement anchors: "ak-root" for attestation-key certificate
 * chains, "reference-signer" for reference-value signers, "android-root"
 * for Android key attestation chains, "ek-root" for TPM endorsement key
 * certificates. Mirrors appraisal.EndorsementKind.
 */
export type EndorsementKind = 'ak-root' | 'reference-signer' | 'android-root' | 'ek-root';

/** Mirrors transport.AttestationEndorsement: a stored trust anchor. */
export interface AttestationEndorsement {
  name: string;
  kind: EndorsementKind;
  certificate_pem?: Base64;
  public_key_pem?: Base64;
  created_at: RFC3339;
}

/** Mirrors transport.PutAttestationEndorsementRequest: a certificate or a public key. */
export interface PutAttestationEndorsementRequest {
  name: string;
  kind: EndorsementKind;
  certificate_pem?: Base64;
  public_key_pem?: Base64;
}

/** Mirrors transport.ListAttestationEndorsementsResponse. */
export interface ListAttestationEndorsementsResponse {
  endorsements: AttestationEndorsement[];
}

/** Mirrors transport.AttestationReferenceValues: a stored, verified CoRIM. */
export interface AttestationReferenceValues {
  name: string;
  manifest_id: string;
  profile?: string;
  signer?: string;
  /** The repository whose signing key verified the CoRIM, when it has one. */
  repository?: string;
  not_before?: RFC3339;
  not_after?: RFC3339;
  /** The PCR indices the reference values cover, ascending. */
  pcr_indices: number[];
  stored_at: RFC3339;
  /** The COSE_Sign1 signed CoRIM as stored. */
  signed_corim?: Base64;
}

/** Mirrors transport.PutAttestationReferenceValuesRequest. */
export interface PutAttestationReferenceValuesRequest {
  name: string;
  /** A COSE_Sign1 signed CoRIM. */
  signed_corim: Base64;
  /**
   * The OCI repository the reference values belong to. They then verify
   * under its signing key rather than the reference-signer endorsements.
   */
  repository?: string;
}

/** Mirrors transport.ListAttestationReferenceValuesResponse. */
export interface ListAttestationReferenceValuesResponse {
  reference_values: AttestationReferenceValues[];
}

/** The evidence fields of every quote appraisal request. */
interface AppraiseAttestationQuoteFields {
  /** The attestation-key certificate, leaf first, then any intermediates. */
  ak_certificate_pem: Base64;
  /**
   * The endorsement-key certificate of the TPM the attestation key is in,
   * leaf first, then any intermediates. Optional: the appraisal ties it to
   * the attestation-key certificate and reads the result's root_class from
   * the two certificates only.
   */
  ek_certificate_pem?: Base64;
  /** The marshaled TPMS_ATTEST. */
  quote: Base64;
  /** The attestation key's signature over quote. */
  signature: Base64;
  /** The verifier-issued qualifying data the quote must carry. */
  nonce: Base64;
  /** The PCR values the attester read, keyed by PCR index. */
  pcrs: Record<string, Base64>;
  /** The TCG crypto-agile event log. */
  event_log?: Base64;
  /** The name of the stored reference values to compare against. */
  reference_values: string;
}

/** A quote appraised without a launch log: pcr_bank is unread. */
export interface AppraiseAttestationQuotePlainRequest extends AppraiseAttestationQuoteFields {
  /** The bank the PCRs were quoted in ("sha256", ...); read with launch_log. */
  pcr_bank?: string;
  launch_log?: never;
}

/**
 * A quote appraised with the node measurement log of a measured launch.
 * The quoted registers the log has launches on are judged as launch
 * registers: the log must replay to each of them and the reference values
 * judge the launches it records.
 */
export interface AppraiseAttestationQuoteLaunchRequest extends AppraiseAttestationQuoteFields {
  /**
   * The bank the PCRs were quoted in ("sha256", ...). Required with a launch
   * log: the replay reads only this bank, and Go judges a logged entry in
   * any other bank (an empty one included) as forged.
   */
  pcr_bank: string;
  launch_log: MeasurementLogEntry[];
}

/**
 * Mirrors transport.AppraiseAttestationQuoteRequest: a TPM quote and its
 * context. A launch log always travels with the bank it was quoted in.
 */
export type AppraiseAttestationQuoteRequest =
  | AppraiseAttestationQuotePlainRequest
  | AppraiseAttestationQuoteLaunchRequest;

/** Mirrors appraisal.MeasurementLogEntry kinds. */
export type MeasurementLogKind = 'launch' | 'anchor';

/**
 * Mirrors appraisal.MeasurementLogEntry: the fields every entry of a node
 * measurement log carries, whatever its kind.
 */
interface MeasurementLogEntryFields {
  /** The entry's 0-based position in the log. */
  sequence: number;
  /** The image reference the caller asked for. */
  image: string;
  /** The content digest that was launched. */
  image_digest: string;
  /** The deterministic digest of the launch configuration. */
  config_digest: string;
  /** The digest of the launch policy the launch ran under. */
  policy_digest: string;
  /** The operator-assigned workload identity. */
  trust_label?: string;
  /** The allow-unsigned grant that admitted an unsigned image. */
  allow_unsigned?: string;
  /** The register the measurement was extended into. */
  pcr: number;
  bank: string;
  recorded_at: RFC3339;
  /** Hex SHA-256 over the previous entry's chain and this entry's content. */
  chain: string;
}

/** A launch entry: one measurement extended into the register. */
export interface MeasurementLogLaunchEntry extends MeasurementLogEntryFields {
  kind: 'launch';
  /** The register's value at an anchor; absent on a launch. */
  base?: Base64;
  /** The exact data extended into the register. */
  measurement: Base64;
}

/**
 * An anchor entry: the register's starting value. It extends nothing, so Go
 * marshals its nil measurement as null. Replay (appraisal.ReplayMeasurementLog)
 * refuses an anchor without a base or with a measurement.
 */
export interface MeasurementLogAnchorEntry extends MeasurementLogEntryFields {
  kind: 'anchor';
  /**
   * The register's value at the anchor, before any logged extend: the
   * bank's reset value, a zero digest of the bank's length.
   */
  base: Base64;
  /** null (or empty): an anchor extends nothing. */
  measurement: null | '';
}

/** Mirrors appraisal.MeasurementLogEntry: one entry of a node measurement log. */
export type MeasurementLogEntry = MeasurementLogLaunchEntry | MeasurementLogAnchorEntry;

/** Mirrors appraisal.AppraisalOutcome. */
export type AppraisalOutcome = 'pass' | 'forged' | 'absent' | 'skipped';

/** Mirrors transport.AppraisalCheck: one check's outcome. */
export interface AppraisalCheck {
  name: string;
  outcome: AppraisalOutcome;
  reason?: string;
}

/**
 * The root class of an attestation key: a virtual TPM, a TPM whose EK the
 * platform issued, or one whose EK a TPM manufacturer issued.
 */
export type AttestationRootClass = 'virtual' | 'platform-rooted' | 'hardware-rooted';

/**
 * Mirrors appraisal.StageClaim: one stage's claim. register and position are
 * absent when the claim has none, so position 0 is told apart from none.
 */
export interface AttestationStageClaim {
  /** The stage's name in the signed stage table, or a PC or UEFI claim's; absent for an unlisted or unclassified event. */
  stage?: string;
  class: 'measured' | 'endorsed' | 'absent' | 'unlisted' | 'unclassified';
  /** The PCR the event was extended into. */
  register?: number;
  /** The event's 0-based position among the events of its register. */
  position?: number;
  /** The bank of digest ("sha256", ...). */
  algorithm?: string;
  digest?: Base64;
  /** The hardware report that vouches for an endorsed stage. */
  report?: string;
  /** The measured bytes of a PC or UEFI claim, when they hash to the proven digest. */
  contents?: Base64;
}

/** Mirrors transport.AttestationResult: the outcome of an appraisal. */
export interface AttestationResult {
  /** True only when every check that ran passed and none was absent. */
  verified: boolean;
  /** True when a check found evidence that was present and wrong. */
  cryptographic_failure: boolean;
  /** Each check's outcome, in evaluation order. */
  checks: AppraisalCheck[];
  reference_values?: string;
  manifest_id?: string;
  signer?: string;
  baseline_source?: string;
  /** The stored endorsement a device chain anchored in. */
  trust_anchor?: string;
  /** The verified boot state an Android key attestation claims. */
  boot_state?: string;
  /** Where an Android attested key was created. */
  key_origin?: string;
  /**
   * What the attestation key's TPM is rooted in, read from the AK and tied
   * EK certificates only; absent when no EK certificate is tied to a
   * verified attestation key.
   */
  root_class?: AttestationRootClass;
  /**
   * The claims of the stages a stage table names, in the firmware and the
   * boot layer; absent when the reference values carry no stage table.
   */
  firmware_stages?: AttestationStageClaim[];
  boot_stages?: AttestationStageClaim[];
  /**
   * The claims a PC or UEFI platform's log makes without a stage table, in
   * the firmware and the boot layer.
   */
  uefi_firmware?: AttestationStageClaim[];
  uefi_boot?: AttestationStageClaim[];
  appraised_at: RFC3339;
  /**
   * The signed per-layer attestation results (one compact JWS per layer),
   * when the Verifier has a result issuer.
   */
  results?: string[];
}
