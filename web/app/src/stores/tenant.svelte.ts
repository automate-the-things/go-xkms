// The tenant the console top bar has selected and that tenant's barrier
// state (row 2483). A role that can list tenants chooses among them; any
// other session sees its own tenant only.

import type { TenantInfoResponse } from "@go-xkms/sdk";
import { getSDKClient } from "./sdkClient.ts";
import { can, sessionStore } from "./session.svelte.ts";
import { pickActiveTenant, sealState, tenantChoices, type SealState } from "$lib/tenant.ts";

const STORAGE_KEY = "xkms.tenant";

let _tenants = $state<TenantInfoResponse[]>([]);
let _activeId = $state<string>("");
let _loading = $state<boolean>(false);

function homeTenant(): string {
  return sessionStore.me?.tenant_id ?? "";
}

function readStored(): string | null {
  try {
    return globalThis.sessionStorage?.getItem(STORAGE_KEY) ?? null;
  } catch {
    return null;
  }
}

function writeStored(id: string): void {
  try {
    globalThis.sessionStorage?.setItem(STORAGE_KEY, id);
  } catch {
    // Storage is optional: the choice then lasts until reload.
  }
}

export const tenantStore = {
  get tenants(): TenantInfoResponse[] {
    return _tenants;
  },
  get loading(): boolean {
    return _loading;
  },
  /** The selected tenant's ID; "" before a session loads. */
  get activeId(): string {
    return _activeId;
  },
  /** Every tenant ID the switcher offers. */
  get choices(): string[] {
    return tenantChoices(_tenants, homeTenant());
  },
  /** The selected tenant's barrier state. */
  get sealState(): SealState {
    return sealState(_tenants.find((t) => t.id === _activeId));
  },
};

/**
 * Loads the tenants the session can see: every tenant when the role can list
 * them, else the session's own. A refused or failed read leaves the barrier
 * state unknown; it never ends the session.
 */
export async function loadTenants(): Promise<void> {
  const home = homeTenant();
  _loading = true;
  try {
    const tenants = getSDKClient().tenants;
    if (can("tenants", "list")) {
      _tenants = (await tenants.list()).tenants ?? [];
    } else if (home !== "") {
      _tenants = [(await tenants.get(home)).tenant];
    } else {
      _tenants = [];
    }
  } catch {
    _tenants = [];
  } finally {
    _loading = false;
  }
  _activeId = pickActiveTenant(_tenants, home, readStored());
}

/** Selects a tenant the switcher offers; any other ID is ignored. */
export function switchTenant(id: string): void {
  if (!tenantStore.choices.includes(id)) {
    return;
  }
  _activeId = id;
  writeStored(id);
}

/** Forgets the tenants and the choice (sign-out). */
export function clearTenants(): void {
  _tenants = [];
  _activeId = "";
  try {
    globalThis.sessionStorage?.removeItem(STORAGE_KEY);
  } catch {
    // Nothing stored.
  }
}
