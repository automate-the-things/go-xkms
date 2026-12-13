import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import Pairing from './Pairing.svelte';
import { setupEventListeners } from '$lib/stores/events';
import { pairedDevices, setDevices } from '$lib/stores/pairing';
import type { PairedDevice } from '$lib/stores/pairing';
import type { BackendPairedDevice } from '$lib/api/backend';

/**
 * The pairing store keeps one record per browser-extension origin:
 * extension:unpaired removes it and pairing the same origin again in the
 * session replaces it, so the Pairing table never sees one row key twice.
 */

type Handler = (data: unknown) => void;
let handlers: Record<string, Handler>;

function emit(event: string, origin: string): void {
  handlers[event]?.({ payload: { origin } });
}

beforeEach(async () => {
  handlers = {};
  (window as any).runtime = {
    EventsOn: (event: string, cb: Handler) => {
      handlers[event] = cb;
    },
  };
  setDevices([]);
  await setupEventListeners();
});

afterEach(() => {
  cleanup();
  setDevices([]);
  delete (window as any).runtime;
  vi.restoreAllMocks();
});

describe('Pairing view with a browser extension', () => {
  const origin = 'chrome-extension://abcdefghijklmnop';

  it('lists the extension once after pair, unpair and pair again', async () => {
    const view = render(Pairing);

    emit('extension:paired', origin);
    await tick();
    expect(view.getAllByText(`Extension (${origin})`)).toHaveLength(1);

    emit('extension:unpaired', origin);
    await tick();
    expect(view.queryByText(`Extension (${origin})`)).not.toBeInTheDocument();

    emit('extension:paired', origin);
    await tick();
    expect(view.getAllByText(`Extension (${origin})`)).toHaveLength(1);
    expect(get(pairedDevices).filter((d) => d.address === origin)).toHaveLength(1);
  });

  it('replaces the record when the same origin pairs twice', () => {
    emit('extension:paired', origin);
    emit('extension:paired', origin);
    expect(get(pairedDevices)).toHaveLength(1);
  });

  it('removes every extension when the backend unpairs them all', () => {
    emit('extension:paired', origin);
    emit('extension:paired', 'moz-extension://other');
    emit('extension:unpaired', '');
    expect(get(pairedDevices)).toHaveLength(0);
  });
});

function phone(address: string): PairedDevice {
  return {
    name: 'Pixel',
    address,
    paired: '2026-01-01T00:00:00Z',
    securityLevel: 'TEE',
    attestationStatus: 'verified',
    lastAttestation: null,
    isDefault: false,
    isBackend: false,
    attestation: null,
    policy: { enabled: true, boot_hash: 'h', boot_key_hash: 'k', boot_state: 'Verified', device_locked: true, min_security_level: 'TEE', set_at: '' },
    type: 'phone',
  };
}

describe('Pairing view with a phone and an extension at one address', () => {
  const shared = 'AA:BB:CC:DD:EE:FF';

  it('keeps both records when an extension pairs from the phone address', () => {
    setDevices([phone(shared)]);
    emit('extension:paired', shared);

    const devices = get(pairedDevices);
    expect(devices.map((d) => d.type).sort()).toEqual(['extension', 'phone']);
    expect(devices.find((d) => d.type === 'phone')?.policy?.enabled).toBe(true);
  });

  it('keeps the phone when that extension unpairs', () => {
    setDevices([phone(shared)]);
    emit('extension:paired', shared);
    emit('extension:unpaired', shared);

    const devices = get(pairedDevices);
    expect(devices).toHaveLength(1);
    expect(devices[0].type).toBe('phone');
  });

  it('lists both as separate rows', async () => {
    setDevices([phone(shared)]);
    emit('extension:paired', shared);
    const view = render(Pairing);
    await tick();
    expect(view.getByText('Pixel')).toBeInTheDocument();
    expect(view.getByText(`Extension (${shared})`)).toBeInTheDocument();
  });
});

describe('Pairing view opened in the desktop app', () => {
  const origin = 'chrome-extension://abcdefghijklmnop';
  const listed: BackendPairedDevice = {
    name: 'Pixel',
    address: 'AA:BB:CC:DD:EE:FF',
    security_level: 'TEE',
    paired_at: '2026-01-01T00:00:00Z',
    last_seen: '2026-01-02T00:00:00Z',
    connected: true,
    is_backend: false,
    type: 'phone',
  };

  beforeEach(() => {
    (window as any).go = {
      services: { PhoneService: { ListDevices: vi.fn(async () => [listed]) } },
    };
  });

  afterEach(() => {
    delete (window as any).go;
  });

  it('keeps an extension paired before the view opened', async () => {
    emit('extension:paired', origin);

    const view = render(Pairing);
    await vi.waitFor(() => expect(view.getByText('Pixel')).toBeInTheDocument());

    const devices = get(pairedDevices);
    expect(devices.map((d) => d.type).sort()).toEqual(['extension', 'phone']);
    expect(view.getByText(`Extension (${origin})`)).toBeInTheDocument();
  });
});
