// Run: node --test packages/admin/test/ (npm -w packages/admin test).
//
// Full-width order and account IDs survive list decoding, and clicking a
// listed order looks it up under its exact IDs (#3137).
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { parseJSONLossless, quoteUnsafeIntegers } from '../../shared/src/api/lossless-json.ts';
import { orderDetailPath, orderView } from '../src/lib/api/order-path.ts';

test('clicking a row with full-width IDs looks up the exact order', () => {
  // As the admin list handler serializes it: IDs as JSON numbers.
  const body =
    '{"data":[{"id":18446744073709551615,"account_id":9007199254740993,' +
    '"status":"valid","identifiers":["a.example"],"created_at":"2026-12-16T00:00:00Z"}],' +
    '"pagination":{"page":1,"per_page":20,"total":1}}';
  const res = parseJSONLossless(body) as {
    data: { id: number | string; account_id: number | string }[];
    pagination: { total: number };
  };
  const view = orderView(res.data[0]);
  assert.deepEqual(view, { id: '18446744073709551615', accountId: '9007199254740993' });
  assert.equal(
    orderDetailPath(view.id, view.accountId),
    '/admin/orders/18446744073709551615?account_id=9007199254740993',
  );
  assert.equal(res.pagination.total, 1, 'safe integers stay numbers');

  // What res.json() did: the account ID rounds to a different account.
  const rounded = JSON.parse(body) as typeof res;
  assert.notEqual(String(rounded.data[0].account_id), '9007199254740993');
});

test('small IDs keep their exact URL', () => {
  const view = orderView({ id: 7, account_id: 42 });
  assert.equal(orderDetailPath(view.id, view.accountId), '/admin/orders/7?account_id=42');
});

test('only unsafe integer literals outside strings are quoted', () => {
  assert.equal(quoteUnsafeIntegers('{"a":1,"b":-2.5e3,"c":true}'), '{"a":1,"b":-2.5e3,"c":true}');
  assert.equal(
    quoteUnsafeIntegers('{"s":"x 9007199254740993 \\" 9007199254740993","n":-9007199254740993}'),
    '{"s":"x 9007199254740993 \\" 9007199254740993","n":"-9007199254740993"}',
  );
  assert.equal(quoteUnsafeIntegers('[9007199254740991,9007199254740992]'), '[9007199254740991,"9007199254740992"]');
  assert.deepEqual(parseJSONLossless('[1.5,12345678901234567890.5]'), [1.5, 12345678901234567890.5]);
});
