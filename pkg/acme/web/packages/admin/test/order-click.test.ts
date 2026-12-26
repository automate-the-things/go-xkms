// Run: npm test in packages/admin, node --test test/*.test.ts (make test-web).
//
// A click on a row of the orders view requests that order's detail under its
// exact order and account IDs. The real App runs here, so the row's click
// handler, the app's viewOrder handler and the detail view all take part: the
// server answers 400 to a detail request without account_id (#3207). The
// committed bundle, which the server embeds, passes the same test.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { JSDOM } from 'jsdom';
import { build } from 'vite';

const root = new URL('../', import.meta.url);

const orderID = '18446744073709551615';
const accountID = '9007199254740993';
// As the server serializes an order: IDs as JSON numbers.
const order =
  `{"id":${orderID},"account_id":${accountID},"status":"valid",` +
  '"identifiers":["a.example"],"created_at":"2026-12-16T00:00:00Z"}';
const answers: Record<string, string> = {
  '/admin/setup/status': '{"status":"complete","mode":"embedded","ca_initialized":true}',
  '/admin/barrier/status': '{"sealed":false,"mode":"embedded"}',
  '/admin/orders': `{"data":[${order}],"pagination":{"page":1,"per_page":20,"total":1}}`,
  [`/admin/orders/${orderID}`]: `{"data":${order}}`,
};

// eventually returns the first value of probe that is not undefined.
async function eventually<T>(what: string, probe: () => T | undefined): Promise<T> {
  for (const deadline = Date.now() + 30_000; Date.now() < deadline; ) {
    const got = probe();
    if (got !== undefined) return got;
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.fail(`timed out waiting for ${what}`);
}

// openListedOrder runs the GUI's script in a browser window, opens the orders
// view and clicks the listed order's row. jsdom runs no ES modules; the
// bundle is one chunk without imports, so it runs as a function body.
async function openListedOrder(script: string): Promise<void> {
  const { window } = new JSDOM('<!doctype html><div id="app"></div>', {
    url: 'http://gui.test/',
    pretendToBeVisual: true,
    runScripts: 'outside-only',
  });
  const { document } = window;
  const requests: URL[] = [];
  // jsdom has neither fetch nor matchMedia, which the theme store calls.
  Object.assign(window, {
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
    fetch: (url: string) => {
      const u = new URL(url);
      requests.push(u);
      const body = answers[u.pathname];
      // What the test does not answer (the dashboard's requests) stays open.
      if (body === undefined) return new Promise(() => {});
      return Promise.resolve(
        new Response(body, { status: 200, headers: { 'Content-Type': 'application/json' } }),
      );
    },
  });

  const find = (selector: string, match: (text: string) => boolean) => () =>
    [...document.querySelectorAll<HTMLElement>(selector)].find((e) => match(e.textContent?.trim() ?? ''));
  const detailRequests = () => requests.filter((u) => u.pathname.startsWith('/admin/orders/'));
  try {
    window.eval(`(() => {${script}\n})()`);

    (await eventually('the Orders entry of the sidebar', find('nav button', (t) => t === 'Orders'))).click();
    (await eventually('the listed order', find('tbody tr', (t) => t.includes(orderID)))).click();

    const detail = await eventually('the order detail request', () => detailRequests()[0]);
    assert.equal(detail.pathname, `/admin/orders/${orderID}`);
    assert.equal(detail.search, `?account_id=${accountID}`);

    // The view renders the order that request returned.
    await eventually('the order detail view', find('h1', (t) => t === `Order #${orderID}`));
    assert.equal(detailRequests().length, 1);
  } finally {
    window.close();
  }
}

test('a click on an order row requests that order under its account', async () => {
  // The bundle of the sources as they are, built in memory: dist is not
  // written.
  const bundle = (await build({
    root: fileURLToPath(root),
    logLevel: 'error',
    build: { write: false, minify: false },
  })) as { output: { type: string; code?: string }[] };
  const chunks = bundle.output.filter((o) => o.type === 'chunk');
  assert.equal(chunks.length, 1, 'the GUI is one script');
  await openListedOrder(chunks[0].code!);
});

test('the committed bundle requests a clicked order under its account', async () => {
  const assets = new URL('dist/assets/', root);
  const scripts = readdirSync(assets).filter((name) => name.endsWith('.js'));
  assert.equal(scripts.length, 1, 'dist holds one script');
  await openListedOrder(readFileSync(new URL(scripts[0], assets), 'utf8'));
});
