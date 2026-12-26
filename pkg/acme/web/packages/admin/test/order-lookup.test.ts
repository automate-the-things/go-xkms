// Run: npm test in packages/admin, node --test test/*.test.ts (make test-web).
//
// A failed or superseded detail lookup never shows another order (#3137).
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { orderLookup } from '../src/lib/stores/order-lookup.ts';

interface Order {
  id: string;
}

function harness() {
  const pending = new Map<string, { resolve(o: Order): void; reject(e: Error): void }>();
  const state = { selected: null as Order | null, loading: false, failures: [] as string[] };
  const lookup = orderLookup<Order>({
    get: (id) =>
      new Promise<Order>((resolve, reject) => {
        pending.set(id, { resolve, reject });
      }),
    select: (o) => {
      state.selected = o;
    },
    loading: (on) => {
      state.loading = on;
    },
    fail: (m) => {
      state.failures.push(m);
    },
  });
  return { pending, state, lookup };
}

test('a failed lookup after a successful one shows no order', async () => {
  const { pending, state, lookup } = harness();
  const a = lookup('A', '1');
  pending.get('A')!.resolve({ id: 'A' });
  await a;
  assert.deepEqual(state.selected, { id: 'A' });

  const b = lookup('B', '1');
  assert.equal(state.selected, null, 'the previous order is cleared as the lookup starts');
  pending.get('B')!.reject(new Error('order not found'));
  await b;
  assert.equal(state.selected, null);
  assert.equal(state.loading, false);
  assert.deepEqual(state.failures, ['Failed to fetch order: order not found']);
});

test('a late response to an earlier lookup does not replace the latest', async () => {
  const { pending, state, lookup } = harness();
  const a = lookup('A', '1');
  const b = lookup('B', '1');
  pending.get('B')!.resolve({ id: 'B' });
  await b;
  pending.get('A')!.resolve({ id: 'A' });
  await a;
  assert.deepEqual(state.selected, { id: 'B' });
  assert.equal(state.loading, false);

  const c = lookup('C', '1');
  const d = lookup('D', '1');
  pending.get('C')!.reject(new Error('late failure'));
  await c;
  assert.equal(state.loading, true, 'a stale lookup does not end the latest one');
  assert.deepEqual(state.failures, [], 'a stale lookup reports nothing');
  pending.get('D')!.resolve({ id: 'D' });
  await d;
  assert.deepEqual(state.selected, { id: 'D' });
  assert.equal(state.loading, false);
});
