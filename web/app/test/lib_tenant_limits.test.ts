import { describe, it, expect } from "vitest";
import {
  checkEntitlements,
  checkQuotas,
  emptyQuotaForm,
  entitlementFlags,
  entitlementFormFrom,
  entitlementLists,
  quotaFields,
  quotaFormFrom,
  type EntitlementForm,
  type QuotaForm,
} from "../src/lib/tenantLimits.ts";
import type { TenantQuotas } from "@go-xkms/sdk";

function filled(text: string): QuotaForm {
  const form = emptyQuotaForm();
  for (const f of quotaFields) {
    form[f.key] = text;
  }
  return form;
}

describe("checkQuotas", () => {
  it("asks for every quota before the first save", () => {
    const form = filled("1");
    form.max_users = " ";
    expect(checkQuotas(form, null).reason).toMatch(/^Enter every quota/);
    expect(checkQuotas(emptyQuotaForm(), null).value).toBeUndefined();
  });

  it.each(["1.5", "-2", "1e3", "abc", "9007199254740993"])("refuses %s as a quota", (text) => {
    const form = filled("1");
    form.max_backups = text;
    expect(checkQuotas(form, null)).toEqual({ reason: "Max backups must be a whole number of 0 or more." });
  });

  it("returns every quota as a number, and refuses an unchanged save", () => {
    const got = checkQuotas(filled(" 4 "), null).value as TenantQuotas;
    expect(Object.keys(got)).toHaveLength(quotaFields.length);
    expect(got.max_keys).toBe(4);
    const saved = quotaFormFrom(got);
    expect(checkQuotas(filled("4"), saved).reason).toBe("Change a quota to save.");
    const next = filled("4");
    next.max_keys = "0";
    expect(checkQuotas(next, saved).value?.max_keys).toBe(0);
  });
});

function stated(): EntitlementForm {
  const form = entitlementFormFrom();
  for (const f of entitlementFlags) {
    form.flags[f.key] = "no";
  }
  for (const l of entitlementLists) {
    form.none[l.key] = true;
  }
  return form;
}

describe("checkEntitlements", () => {
  it("starts with nothing stated, not with every entitlement off", () => {
    const fresh = entitlementFormFrom();
    for (const f of entitlementFlags) {
      expect(fresh.flags[f.key]).toBe("");
    }
    for (const l of entitlementLists) {
      expect(fresh.lists[l.key]).toBe("");
      expect(fresh.none[l.key]).toBe(false);
    }
    expect(checkEntitlements(fresh, null)).toEqual({
      reason: "State every entitlement: the server has no read of the current entitlements, and Save replaces them all.",
    });
  });

  it("refuses a save that states only some entitlements", () => {
    const one = entitlementFormFrom();
    one.flags.allow_dedicated_wal = "yes";
    expect(checkEntitlements(one, null).value).toBeUndefined();
    expect(checkEntitlements(one, null).reason).toMatch(/^State every entitlement/);

    const listUnstated = stated();
    listUnstated.none.allowed_barrier_modes = false;
    listUnstated.lists.allowed_barrier_modes = " , ";
    expect(checkEntitlements(listUnstated, null).reason).toMatch(/^State every entitlement/);
  });

  it("refuses a mode listed twice", () => {
    const twice = stated();
    twice.none.allowed_barrier_modes = false;
    twice.lists.allowed_barrier_modes = "tpm, ,tpm";
    expect(checkEntitlements(twice, null).reason).toBe("Allowed barrier modes lists tpm twice.");
  });

  it("sends every stated entitlement, None as an empty list", () => {
    const form = stated();
    form.flags.allow_dedicated_raft = "yes";
    form.none.allowed_isolation_modes = false;
    form.lists.allowed_isolation_modes = "shared, dedicated";
    form.lists.allowed_barrier_modes = "ignored while None is ticked";
    expect(checkEntitlements(form, null).value).toEqual({
      allowed_isolation_modes: ["shared", "dedicated"],
      allow_dedicated_raft: true,
      allow_volume_storage: false,
      allow_system_managed_barrier: false,
      allowed_barrier_modes: [],
      allow_dedicated_wal: false,
    });
  });

  it("holds the server's answer, treats spacing as no change and refuses an unchanged save", () => {
    const saved = entitlementFormFrom({ allowed_barrier_modes: ["tpm", "kms"], allow_dedicated_wal: true });
    expect(saved.flags.allow_dedicated_wal).toBe("yes");
    expect(saved.flags.allow_dedicated_raft).toBe("no");
    expect(saved.lists.allowed_barrier_modes).toBe("tpm, kms");
    expect(saved.none.allowed_barrier_modes).toBe(false);
    expect(saved.none.allowed_isolation_modes).toBe(true);
    const spaced = { ...saved, lists: { ...saved.lists, allowed_barrier_modes: "tpm,kms " } };
    expect(checkEntitlements(spaced, saved)).toEqual({ reason: "Change an entitlement to save." });
    const off = { ...saved, flags: { ...saved.flags, allow_dedicated_wal: "no" as const } };
    expect(checkEntitlements(off, saved).value).toEqual({
      allowed_isolation_modes: [],
      allow_dedicated_raft: false,
      allow_volume_storage: false,
      allow_system_managed_barrier: false,
      allowed_barrier_modes: ["tpm", "kms"],
      allow_dedicated_wal: false,
    });
  });
});
