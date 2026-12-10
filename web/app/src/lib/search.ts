// Search entries for the Ctrl K dialog: places, routes and readable lists.
import { navItems, visiblePlaces, itemVisible, type NavItem } from "./nav.ts";
import type { RouteName } from "$stores/router.svelte.ts";

export type SearchKind = "place" | "page" | "key" | "certificate" | "device" | "user";

export interface SearchEntry {
  kind: SearchKind;
  label: string;
  detail: string;
  path: string;
}

type Gate = (resource: string, action: string) => boolean;
type CapabilityGate = (name: string) => boolean;

/** The subset of the SDK client the search lists call. */
export interface SearchClient {
  keys: { list: (backend?: string) => Promise<{ keys: { key_id: string; backend: string }[] }> };
  certs: { list: (backend?: string) => Promise<{ certificates: { key_id: string; subject?: string }[] }> };
  tpmPolicies: { list: () => Promise<{ policies: { name: string; description?: string }[] }> };
  users: { list: () => Promise<{ users: { username: string; display_name?: string }[] }> };
  backends: { list: () => Promise<{ backends: { id: string }[] }> };
}

interface ListSource {
  kind: SearchKind;
  route: RouteName;
  /** perBackend sources are listed once for each backend ID; the REST API requires one. */
  perBackend?: boolean;
  load: (client: SearchClient, backend: string) => Promise<{ label: string; detail: string }[]>;
}

const listSources: ListSource[] = [
  {
    kind: "key",
    route: "keys",
    perBackend: true,
    load: async (c, b) => (await c.keys.list(b)).keys.map((k) => ({ label: k.key_id, detail: `Key · ${k.backend || b}` })),
  },
  {
    kind: "certificate",
    route: "certificates",
    perBackend: true,
    load: async (c, b) =>
      (await c.certs.list(b)).certificates.map((x) => ({ label: x.key_id, detail: `Certificate · ${x.subject ?? ""}`.trim() })),
  },
  {
    kind: "device",
    route: "tpmPolicies",
    load: async (c) =>
      (await c.tpmPolicies.list()).policies.map((p) => ({ label: p.name, detail: "Device · TPM policy" })),
  },
  {
    kind: "user",
    route: "users",
    load: async (c) =>
      (await c.users.list()).users.map((u) => ({ label: u.username, detail: `User · ${u.display_name ?? ""}`.trim() })),
  },
];

/** navEntries lists the visible places and pages. */
export function navEntries(can: Gate, hasCapability: CapabilityGate): SearchEntry[] {
  const out: SearchEntry[] = [];
  for (const p of visiblePlaces(can, hasCapability)) {
    const first = p.items[0];
    if (first) out.push({ kind: "place", label: p.label, detail: "Place", path: first.path });
    for (const i of p.items) out.push({ kind: "page", label: i.label, detail: `Page · ${p.label}`, path: i.path });
  }
  return out;
}

/** loadListEntries calls only the lists whose page the session can open. */
export async function loadListEntries(
  client: SearchClient,
  can: Gate,
  hasCapability: CapabilityGate,
): Promise<SearchEntry[]> {
  const canBackends = can("backends", "list");
  const readable = listSources.flatMap((s) => {
    const item: NavItem | undefined = navItems.find((i) => i.route === s.route);
    if (s.perBackend && !canBackends) return [];
    return item && itemVisible(item, can, hasCapability) ? [{ source: s, item }] : [];
  });
  let backendIds: Promise<string[]> | undefined;
  const backends = (): Promise<string[]> =>
    (backendIds ??= client.backends.list().then(
      (r) => r.backends.map((b) => b.id),
      () => [],
    ));
  const loadRows = async (source: ListSource, backend: string): Promise<{ label: string; detail: string }[]> => {
    try {
      return await source.load(client, backend);
    } catch {
      return [];
    }
  };
  const results = await Promise.all(
    readable.map(async ({ source, item }) => {
      const ids = source.perBackend ? await backends() : [""];
      const rows = (await Promise.all(ids.map((id) => loadRows(source, id)))).flat();
      return rows.map((r) => ({ kind: source.kind, label: r.label, detail: r.detail, path: item.path }));
    }),
  );
  return results.flat();
}

/** filterEntries keeps entries whose label or detail contains every query word. */
export function filterEntries(entries: SearchEntry[], query: string, limit = 50): SearchEntry[] {
  const words = query.toLowerCase().split(/\s+/).filter((w) => w.length > 0);
  if (words.length === 0) return entries.filter((e) => e.kind === "place").slice(0, limit);
  return entries
    .filter((e) => {
      const text = `${e.label} ${e.detail}`.toLowerCase();
      return words.every((w) => text.includes(w));
    })
    .slice(0, limit);
}
