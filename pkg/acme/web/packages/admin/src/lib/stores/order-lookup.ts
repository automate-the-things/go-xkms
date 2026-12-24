/**
 * The order detail lookup behind the shared selectedOrder store.
 *
 * Opening an order clears the previous selection first, so a failed lookup
 * shows no order rather than the one opened before it; and only the latest
 * lookup may select, fail or end loading, so a late response to an earlier
 * click cannot replace the order the user opened last.
 *
 * No imports: this module runs under node --test as is.
 */

export interface OrderLookupDeps<T> {
  /** get fetches the order id under its account. */
  get(id: string, accountId: string): Promise<T>;
  /** select sets the selected order, or clears it with null. */
  select(order: T | null): void;
  /** loading reports whether a lookup is in flight. */
  loading(on: boolean): void;
  /** fail reports a failed lookup. */
  fail(message: string): void;
}

/** orderLookup returns the lookup function for deps. */
export function orderLookup<T>(deps: OrderLookupDeps<T>): (id: string, accountId: string) => Promise<void> {
  let latest = 0;
  return async (id: string, accountId: string): Promise<void> => {
    const mine = ++latest;
    deps.select(null);
    deps.loading(true);
    try {
      const order = await deps.get(id, accountId);
      if (mine === latest) deps.select(order);
    } catch (e) {
      if (mine === latest) deps.fail(`Failed to fetch order: ${(e as Error).message}`);
    } finally {
      if (mine === latest) deps.loading(false);
    }
  };
}
