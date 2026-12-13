import { describe, it, expect } from 'vitest';
import { purposeTabs, getPurposeLabel, getPurposeStyle } from './trustPurposes';

describe('trust store purposes', () => {
  // AMD's ARK and Intel's SGX root are filed as vm-vendor; the view must
  // let an operator find and recognise them.
  it('offers a VM Vendor filter tab', () => {
    expect(purposeTabs).toContainEqual({ value: 'vm-vendor', label: 'VM Vendor' });
  });

  it('labels vm-vendor roots', () => {
    expect(getPurposeLabel('vm-vendor')).toBe('VM Vendor');
  });

  it('gives vm-vendor roots their own badge colours', () => {
    expect(getPurposeStyle('vm-vendor')).not.toBe(getPurposeStyle('general'));
  });

  it('shows an unknown purpose raw, in the general colours', () => {
    expect(getPurposeLabel('future-purpose')).toBe('future-purpose');
    expect(getPurposeStyle('future-purpose')).toBe(getPurposeStyle('general'));
  });

  it('keeps All as the first tab', () => {
    expect(purposeTabs[0]).toEqual({ value: 'all', label: 'All' });
  });
});
