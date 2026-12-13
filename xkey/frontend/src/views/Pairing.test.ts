import '@testing-library/jest-dom/vitest';
import { describe, it, expect, afterEach, beforeEach, vi } from 'vitest';
import { render, cleanup } from '@testing-library/svelte';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import Pairing from './Pairing.svelte';
import { setupEventListeners } from '$lib/stores/events';
import { pairedDevices, setDevices } from '$lib/stores/pairing';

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
