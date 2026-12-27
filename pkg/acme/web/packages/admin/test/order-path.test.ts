// Run: npm test in packages/admin, node --test test/*.test.ts (make test-web).
//
// Full-width order and account IDs survive list decoding, and opening a
// listed order requests it under its exact IDs (#3137, #3207). Every other
// admin API answer with a 64-bit ID keeps its digits too.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { registerHooks } from 'node:module';

import { parseJSONLossless, quoteUnsafeIntegers } from '../../shared/src/api/lossless-json.ts';
import { orderView } from '../src/lib/api/order-path.ts';

// The GUI's modules use the bundler's resolution: the @trustedca/shared
// alias and extensionless relative imports. Map both onto the sources so
// the real admin API and shared client run here as the bundle runs them.
const sharedSrc = new URL('../../shared/src/', import.meta.url);
registerHooks({
  resolve(specifier, context, nextResolve) {
    let spec = specifier;
    if (spec.startsWith('@trustedca/shared/')) {
      spec = new URL(spec.slice('@trustedca/shared/'.length), sharedSrc).href;
    } else if (spec.startsWith('.') && context.parentURL?.endsWith('.ts')) {
      spec = new URL(spec, context.parentURL).href;
    }
    if (spec.startsWith('file:') && !/\.[cm]?[jt]s$/.test(spec)) spec += '.ts';
    return nextResolve(spec, context);
  },
});

// As the admin list handler serializes it: IDs as JSON numbers.
const fullWidthList =
  '{"data":[{"id":18446744073709551615,"account_id":9007199254740993,' +
  '"status":"valid","identifiers":["a.example"],"created_at":"2026-12-16T00:00:00Z"}],' +
  '"pagination":{"page":1,"per_page":20,"total":1}}';

test('opening a listed order with full-width IDs requests the exact order', async () => {
  const requests: string[] = [];
  const g = globalThis as any;
  g.window = { location: { origin: 'http://gui.test' } };
  g.fetch = async (url: string) => {
    requests.push(url);
    const u = new URL(url);
    const body =
      u.pathname === '/admin/orders'
        ? fullWidthList
        : '{"data":{"id":18446744073709551615,"account_id":9007199254740993,"status":"valid"}}';
    return new Response(body, { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  try {
    const { adminApi } = await import('../src/lib/api/admin-api.ts');

    const list = (await adminApi.listOrders()) as any;
    // A click on the row dispatches orderView(row) (views/Orders.svelte),
    // and the app opens it through getOrder (stores/orders.ts).
    const view = orderView(list.data[0]);
    const order = await adminApi.getOrder(view.id, view.accountId);

    assert.equal(requests.length, 2);
    const detail = new URL(requests[1]);
    assert.equal(detail.pathname, '/admin/orders/18446744073709551615');
    assert.equal(detail.search, '?account_id=9007199254740993');
    assert.equal(String(order.id), '18446744073709551615');
    assert.equal(list.pagination.total, 1, 'other numbers stay numbers');

    // What res.json() did: the account ID rounds to a different account.
    const rounded = JSON.parse(fullWidthList);
    assert.notEqual(String(rounded.data[0].account_id), '9007199254740993');
  } finally {
    delete g.fetch;
    delete g.window;
  }
});

test('every admin API answer with a 64-bit ID keeps its digits', async () => {
  const wide = '9007199254740993';
  const page = '"pagination":{"page":1,"per_page":20,"total":1}';
  const account = `{"id":${wide},"status":"valid","order_count":2}`;
  // As the server serializes each answer: 64-bit IDs as JSON numbers.
  const answers: Record<string, string> = {
    '/admin/accounts': `{"data":[${account}],${page}}`,
    [`/admin/accounts/${wide}`]: `{"data":${account}}`,
    '/admin/audit': `{"data":[{"id":${wide},"actor":"a","success":true}],${page}}`,
    '/api/v1/tenants/t1/eab': `{"items":[{"id":"kid-1","account_id":${wide}}],"total":1,"page":1,"per_page":20}`,
  };
  const g = globalThis as any;
  g.window = { location: { origin: 'http://gui.test' } };
  g.fetch = async (url: string) =>
    new Response(answers[new URL(url).pathname], {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  try {
    const { adminApi } = await import('../src/lib/api/admin-api.ts');
    const accounts = (await adminApi.listAccounts()) as any;
    const got = {
      listAccounts: String(accounts.data[0].id),
      getAccount: String((await adminApi.getAccount(wide)).id),
      listAuditLogs: String(((await adminApi.listAuditLogs()) as any).data[0].id),
      listEABCredentials: String(((await adminApi.listEABCredentials('t1')) as any).items[0].account_id),
    };
    assert.deepEqual(got, {
      listAccounts: wide,
      getAccount: wide,
      listAuditLogs: wide,
      listEABCredentials: wide,
    });
    assert.equal(accounts.data[0].order_count, 2, 'other numbers stay numbers');
    assert.equal(accounts.pagination.total, 1, 'other numbers stay numbers');
  } finally {
    delete g.fetch;
    delete g.window;
  }
});

test('small IDs keep their exact text', () => {
  assert.deepEqual(orderView({ id: 7, account_id: 42 }), { id: '7', accountId: '42' });
});

test('only the named members are decoded losslessly', () => {
  const ids = ['id', 'account_id'];
  const res = parseJSONLossless(fullWidthList, ids) as {
    data: { id: number | string; account_id: number | string }[];
  };
  assert.deepEqual(orderView(res.data[0]), { id: '18446744073709551615', accountId: '9007199254740993' });

  // Members the caller does not name keep JSON.parse's number, whatever
  // their width.
  const accounts = parseJSONLossless('{"data":[{"id":9007199254740993,"order_count":2}]}', ['account_id']) as {
    data: { id: unknown }[];
  };
  assert.equal(typeof accounts.data[0].id, 'number');

  assert.equal(quoteUnsafeIntegers('{"a":1,"b":-2.5e3,"c":true}', ids), '{"a":1,"b":-2.5e3,"c":true}');
  assert.equal(
    quoteUnsafeIntegers('{"s":"x 9007199254740993 \\" 9007199254740993","id":-9007199254740993}', ids),
    '{"s":"x 9007199254740993 \\" 9007199254740993","id":"-9007199254740993"}',
  );
  assert.equal(
    quoteUnsafeIntegers('{"id" : 9007199254740992, "n":9007199254740992}', ids),
    '{"id" : "9007199254740992", "n":9007199254740992}',
  );
  assert.equal(quoteUnsafeIntegers('{"id":[9007199254740992]}', ids), '{"id":[9007199254740992]}');
  assert.equal(quoteUnsafeIntegers('{"id":9007199254740991}', ids), '{"id":9007199254740991}');
  assert.deepEqual(parseJSONLossless('{"id":1.5,"account_id":12345678901234567890.5}', ids), {
    id: 1.5,
    account_id: 12345678901234567890.5,
  });
});

test('malformed responses stay parse errors', () => {
  const ids = ['id', 'account_id'];
  for (const bad of [
    '{"id":09007199254740993}', // leading zero
    '{"id":-09007199254740993}',
    '{9007199254740993:1}', // unquoted numeric key
    '{"id":9007199254740993', // truncated
    '[09007199254740993]',
  ]) {
    assert.throws(() => parseJSONLossless(bad, ids), SyntaxError, bad);
  }
  // The valid uint64 cases alongside them.
  assert.deepEqual(parseJSONLossless('{"id":18446744073709551615}', ids), { id: '18446744073709551615' });
  assert.deepEqual(parseJSONLossless('{"id":0}', ids), { id: 0 });
});
