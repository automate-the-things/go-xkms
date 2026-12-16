/**
 * The order detail lookup a click on an order row makes.
 *
 * Order and account IDs are 64-bit and reach the GUI as numbers when they
 * fit a double exactly, else as their decimal text (shared
 * api/lossless-json.ts): both turn into the exact ID through String. The
 * server finds an order only under its account, so the lookup names it.
 *
 * Type-only imports: this module runs under node --test as is.
 */

import type { OrderInfo } from '@trustedca/shared/api/types';

/** What a click on an order row asks the detail view to open. */
export interface OrderView {
  id: string;
  accountId: string;
}

/** orderView is the detail lookup for a listed order. */
export function orderView(order: Pick<OrderInfo, 'id' | 'account_id'>): OrderView {
  return { id: String(order.id), accountId: String(order.account_id) };
}

/** orderDetailPath is the admin API path of an order under its account. */
export function orderDetailPath(id: string, accountId: string): string {
  return `/admin/orders/${encodeURIComponent(id)}?account_id=${encodeURIComponent(accountId)}`;
}
