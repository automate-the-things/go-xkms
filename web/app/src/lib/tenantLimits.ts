// Form state for the tenant detail Quotas and Entitlements tabs.
//
// The server offers no read of a tenant's current quotas or entitlements, and
// each PUT replaces every value: both forms therefore start with nothing
// stated and ask for every value, and only save a change. After a save the
// forms hold what the server answered, so the next edit starts from it.
import type { TenantEntitlements, TenantQuotas } from "@go-xkms/sdk";

export type QuotaKey = keyof TenantQuotas;

/** Every field of TenantQuotas, in the order the form shows them. */
export const quotaFields: ReadonlyArray<{ key: QuotaKey; label: string }> = [
  { key: "max_databases", label: "Max databases" },
  { key: "max_raft_groups", label: "Max Raft groups" },
  { key: "max_replicas_per_group", label: "Max replicas per group" },
  { key: "max_total_replicas", label: "Max total replicas" },
  { key: "max_collections", label: "Max collections" },
  { key: "max_keys", label: "Max keys" },
  { key: "max_storage_bytes", label: "Max storage (bytes)" },
  { key: "max_database_size_bytes", label: "Max database size (bytes)" },
  { key: "max_users", label: "Max users" },
  { key: "max_roles", label: "Max roles" },
  { key: "max_certificates", label: "Max certificates" },
  { key: "max_backups", label: "Max backups" },
  { key: "max_vector_dims", label: "Max vector dimensions" },
  { key: "max_ts_metrics", label: "Max time-series metrics" },
  { key: "system_barrier_quota", label: "System barrier quota" },
  { key: "max_dedicated_wal_groups", label: "Max dedicated WAL groups" },
];

/** The quota form: the text of each input. */
export type QuotaForm = Record<QuotaKey, string>;

export function emptyQuotaForm(): QuotaForm {
  return Object.fromEntries(quotaFields.map((f) => [f.key, ""])) as QuotaForm;
}

export function quotaFormFrom(q: TenantQuotas): QuotaForm {
  return Object.fromEntries(quotaFields.map((f) => [f.key, String(q[f.key] ?? 0)])) as QuotaForm;
}

/** A form's request body when it may be saved, else the reason it may not. */
export interface FormCheck<T> {
  value?: T;
  reason?: string;
}

function wholeNumber(text: string): number | undefined {
  const t = text.trim();
  if (!/^\d+$/.test(t)) {
    return undefined;
  }
  const n = Number(t);
  return Number.isSafeInteger(n) ? n : undefined;
}

/**
 * Checks the quota form. saved is what the server last answered, or null when
 * nothing was saved in this view (the server has no read of the quotas).
 */
export function checkQuotas(form: QuotaForm, saved: QuotaForm | null): FormCheck<TenantQuotas> {
  const out: Partial<TenantQuotas> = {};
  let missing = false;
  for (const f of quotaFields) {
    if (form[f.key].trim() === "") {
      missing = true;
      continue;
    }
    const n = wholeNumber(form[f.key]);
    if (n === undefined) {
      return { reason: `${f.label} must be a whole number of 0 or more.` };
    }
    out[f.key] = n;
  }
  if (missing) {
    return {
      reason: "Enter every quota: the server has no read of the current quotas, and Save replaces them all.",
    };
  }
  if (saved !== null && quotaFields.every((f) => wholeNumber(saved[f.key]) === out[f.key])) {
    return { reason: "Change a quota to save." };
  }
  return { value: out as TenantQuotas };
}

type FlagKey = "allow_dedicated_raft" | "allow_volume_storage" | "allow_system_managed_barrier" | "allow_dedicated_wal";
type ListKey = "allowed_isolation_modes" | "allowed_barrier_modes";

export const entitlementFlags: ReadonlyArray<{ key: FlagKey; label: string }> = [
  { key: "allow_dedicated_raft", label: "Allow dedicated Raft groups" },
  { key: "allow_volume_storage", label: "Allow volume storage" },
  { key: "allow_system_managed_barrier", label: "Allow system-managed barrier" },
  { key: "allow_dedicated_wal", label: "Allow dedicated WAL" },
];

export const entitlementLists: ReadonlyArray<{ key: ListKey; label: string }> = [
  { key: "allowed_isolation_modes", label: "Allowed isolation modes" },
  { key: "allowed_barrier_modes", label: "Allowed barrier modes" },
];

/** A flag's choice: "" until the operator states it. */
export type FlagChoice = "" | "yes" | "no";

/**
 * The entitlement form. Nothing starts as off: the server has no read of the
 * current entitlements, so a flag is "" and a list is neither listed nor
 * ticked None until the operator states it.
 */
export interface EntitlementForm {
  flags: Record<FlagKey, FlagChoice>;
  /** Comma-separated modes per list. */
  lists: Record<ListKey, string>;
  /** Ticked when a list is stated as empty; it wins over the text. */
  none: Record<ListKey, boolean>;
}

/**
 * The form holding e, the server's answer to a save; with no argument, the
 * form with nothing stated.
 */
export function entitlementFormFrom(e?: TenantEntitlements): EntitlementForm {
  const flags = {} as Record<FlagKey, FlagChoice>;
  for (const f of entitlementFlags) {
    flags[f.key] = e === undefined ? "" : e[f.key] ? "yes" : "no";
  }
  const lists = {} as Record<ListKey, string>;
  const none = {} as Record<ListKey, boolean>;
  for (const l of entitlementLists) {
    const modes = e?.[l.key] ?? [];
    lists[l.key] = modes.join(", ");
    none[l.key] = e !== undefined && modes.length === 0;
  }
  return { flags, lists, none };
}

function splitList(text: string): string[] {
  return text
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");
}

function sameEntitlements(a: Required<TenantEntitlements>, b: Required<TenantEntitlements>): boolean {
  return (
    entitlementFlags.every((f) => a[f.key] === b[f.key]) &&
    entitlementLists.every((l) => a[l.key].join("\n") === b[l.key].join("\n"))
  );
}

function listOf(form: EntitlementForm, key: ListKey): string[] {
  return form.none[key] ? [] : splitList(form.lists[key]);
}

function entitlementsOf(form: EntitlementForm): Required<TenantEntitlements> {
  return {
    allowed_isolation_modes: listOf(form, "allowed_isolation_modes"),
    allow_dedicated_raft: form.flags.allow_dedicated_raft === "yes",
    allow_volume_storage: form.flags.allow_volume_storage === "yes",
    allow_system_managed_barrier: form.flags.allow_system_managed_barrier === "yes",
    allowed_barrier_modes: listOf(form, "allowed_barrier_modes"),
    allow_dedicated_wal: form.flags.allow_dedicated_wal === "yes",
  };
}

/**
 * Checks the entitlement form. saved is what the server last answered, or
 * null when nothing was saved in this view (the server has no read of the
 * entitlements). Save replaces every entitlement, so it needs every flag and
 * every list stated: a flag left unstated is never sent as off.
 */
export function checkEntitlements(form: EntitlementForm, saved: EntitlementForm | null): FormCheck<TenantEntitlements> {
  const next = entitlementsOf(form);
  for (const l of entitlementLists) {
    const seen = new Set<string>();
    for (const mode of next[l.key]) {
      if (seen.has(mode)) {
        return { reason: `${l.label} lists ${mode} twice.` };
      }
      seen.add(mode);
    }
  }
  const unstated =
    entitlementFlags.some((f) => form.flags[f.key] === "") ||
    entitlementLists.some((l) => !form.none[l.key] && next[l.key].length === 0);
  if (unstated) {
    return {
      reason: "State every entitlement: the server has no read of the current entitlements, and Save replaces them all.",
    };
  }
  if (saved !== null && sameEntitlements(next, entitlementsOf(saved))) {
    return { reason: "Change an entitlement to save." };
  }
  return { value: next };
}
