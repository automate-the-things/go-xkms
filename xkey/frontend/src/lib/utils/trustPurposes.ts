// Trust store certificate purposes as the trust store view shows them: the
// filter tabs, the badge labels and the badge colours. The values are the
// purposes of pkg/attestation/truststore (types.go).

export type CertPurpose =
  | 'tpm-manufacturer'
  | 'idevid-issuer'
  | 'user-ca'
  | 'bootstrap-ca'
  | 'android-hardware'
  | 'vm-vendor'
  | 'general'
  | 'synced';

export type PurposeFilter = 'all' | CertPurpose;

export interface PurposeTab {
  value: PurposeFilter;
  label: string;
}

const purposeLabels: Record<CertPurpose, string> = {
  'tpm-manufacturer': 'TPM Manufacturer',
  'idevid-issuer': 'IDevID Issuer',
  'user-ca': 'User CA',
  'bootstrap-ca': 'Bootstrap CA',
  'android-hardware': 'Android Hardware',
  'vm-vendor': 'VM Vendor',
  'general': 'General',
  'synced': 'Synced',
};

export const purposeTabs: PurposeTab[] = [
  { value: 'all', label: 'All' },
  ...(Object.keys(purposeLabels) as CertPurpose[]).map((value) => ({
    value,
    label: purposeLabels[value],
  })),
];

const purposeColors: Record<CertPurpose, { bg: string; fg: string }> = {
  'tpm-manufacturer': { bg: 'var(--color-primary-container)', fg: 'var(--color-on-primary-container)' },
  'idevid-issuer': { bg: 'var(--color-tertiary-container, #f3e8fd)', fg: 'var(--color-on-tertiary-container, #4a1e73)' },
  'user-ca': { bg: 'var(--color-secondary-container)', fg: 'var(--color-on-secondary-container)' },
  'bootstrap-ca': { bg: '#d4edda', fg: '#155724' },
  'android-hardware': { bg: '#fff3cd', fg: '#856404' },
  'vm-vendor': { bg: '#e0f2f1', fg: '#00695c' },
  'general': { bg: 'var(--color-surface-container)', fg: 'var(--color-on-surface-variant)' },
  'synced': { bg: 'var(--color-surface-container)', fg: 'var(--color-on-surface-variant)' },
};

// getPurposeLabel names a purpose for display; a purpose this view does not
// know is shown as its raw value.
export function getPurposeLabel(purpose: string): string {
  return purposeLabels[purpose as CertPurpose] ?? purpose;
}

// getPurposeStyle colours a purpose badge; an unknown purpose takes the
// general colours.
export function getPurposeStyle(purpose: string): string {
  const colors = purposeColors[purpose as CertPurpose] ?? purposeColors['general'];
  return `background-color: ${colors.bg}; color: ${colors.fg};`;
}
