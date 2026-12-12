// The package index keeps the capability helpers internal: panels import
// them from ../capabilities.ts, and the public SDK surface does not grow.
import { describe, expect, it } from 'vitest';
import * as pkg from '../src/index.ts';

describe('package index', () => {
  it('does not export the capability helpers', () => {
    const exported = Object.keys(pkg);
    for (const name of [
      'AUTH_CAPABILITY',
      'REGISTRATION_DISABLED_MESSAGE',
      'SIGN_IN_DISABLED_MESSAGE',
      'methodOff',
      'readAuthCapabilities',
    ]) {
      expect(exported).not.toContain(name);
    }
  });
});
