// Tenant switcher and seal mark logic of the console top bar (row 2483).
//
// The seal mark shows the barrier state of the tenant the switcher has
// selected: wax when sealed, verdigris when unsealed, muted when the console
// cannot read it (the role cannot read the tenant, or the request failed).

import type { TenantInfoResponse } from "@go-xkms/sdk";

export type SealState = "sealed" | "unsealed" | "unknown";

/** The barrier state of a tenant record; no record is "unknown". */
export function sealState(t: Pick<TenantInfoResponse, "sealed"> | null | undefined): SealState {
  if (t === null || t === undefined || typeof t.sealed !== "boolean") {
    return "unknown";
  }
  return t.sealed ? "sealed" : "unsealed";
}

export interface SealMarkView {
  /** Text for the mark's tooltip and screen readers. */
  label: string;
  /** Tailwind text colour class: the AA text variant of the state colour. */
  textClass: string;
}

/** How the seal mark shows one state. */
export function sealMark(state: SealState): SealMarkView {
  switch (state) {
    case "sealed":
      return { label: "Barrier sealed", textClass: "text-wax-text" };
    case "unsealed":
      return { label: "Barrier unsealed", textClass: "text-verdigris-text" };
    default:
      return { label: "Barrier state unknown", textClass: "text-base-content/60" };
  }
}

/**
 * The tenant IDs the switcher offers: every listed tenant, and the session's
 * home tenant even when the list does not carry it. Sorted, no duplicates.
 */
export function tenantChoices(tenants: readonly TenantInfoResponse[], homeId: string): string[] {
  const ids = new Set(tenants.map((t) => t.id).filter((id) => id !== ""));
  if (homeId !== "") {
    ids.add(homeId);
  }
  return [...ids].sort();
}

/**
 * The tenant the switcher selects: the stored choice when it is still on
 * offer, else the home tenant, else the first choice, else "".
 */
export function pickActiveTenant(
  tenants: readonly TenantInfoResponse[],
  homeId: string,
  stored: string | null | undefined,
): string {
  const choices = tenantChoices(tenants, homeId);
  if (stored && choices.includes(stored)) {
    return stored;
  }
  if (homeId !== "") {
    return homeId;
  }
  return choices[0] ?? "";
}

/** The switcher's label for a tenant: its name and ID, or the ID alone. */
export function tenantLabel(tenants: readonly TenantInfoResponse[], id: string): string {
  const t = tenants.find((x) => x.id === id);
  if (t?.name && t.name !== id) {
    return `${t.name} (${id})`;
  }
  return id;
}
