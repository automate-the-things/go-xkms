import { describe, it, expect } from "vitest";
import {
  checkEntitlements,
  checkQuotas,
  emptyQuotaForm,
  entitlementFormFrom,
  quotaFields,
  quotaFormFrom,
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

describe("checkEntitlements", () => {
  it("refuses an unchanged form and a mode listed twice", () => {
    const empty = entitlementFormFrom();
    expect(checkEntitlements(empty, empty).reason).toMatch(/^Change an entitlement/);
    const twice = { ...empty, allowed_barrier_modes: "tpm, ,tpm" };
    expect(checkEntitlements(twice, empty).reason).toBe("Allowed barrier modes lists tpm twice.");
  });

  it("treats spacing in a list as no change and sends every entitlement", () => {
    const saved = entitlementFormFrom({ allowed_barrier_modes: ["tpm", "kms"], allow_dedicated_wal: true });
    expect(saved.allowed_barrier_modes).toBe("tpm, kms");
    expect(checkEntitlements({ ...saved, allowed_barrier_modes: "tpm,kms " }, saved).value).toBeUndefined();
    expect(checkEntitlements({ ...saved, allow_dedicated_wal: false }, saved).value).toEqual({
      allowed_isolation_modes: [],
      allow_dedicated_raft: false,
      allow_volume_storage: false,
      allow_system_managed_barrier: false,
      allowed_barrier_modes: ["tpm", "kms"],
      allow_dedicated_wal: false,
    });
  });
});
