// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/svelte";
import type {
  GenerateKeyRequest,
  TPMPolicy,
  TPMPolicyCreateRequest,
  TPMPolicyListResponse,
  TPMPolicyObjectsResponse,
  TPMPolicyVerifyResponse,
  TPMAuthorityRotateResponse,
} from "@go-xkms/sdk";

const list = vi.fn<() => Promise<TPMPolicyListResponse>>();
const get = vi.fn<(name: string) => Promise<TPMPolicy>>();
const create = vi.fn<(req: TPMPolicyCreateRequest) => Promise<TPMPolicy>>();
const verify = vi.fn<(name: string) => Promise<TPMPolicyVerifyResponse>>();
const update = vi.fn<(name: string) => Promise<TPMPolicy>>();
const revoke = vi.fn<(name: string) => Promise<TPMPolicy>>();
const setAutoUnseal = vi.fn<(name: string, enabled: boolean) => Promise<TPMPolicy>>();
const objects = vi.fn<(name: string) => Promise<TPMPolicyObjectsResponse>>();
const del = vi.fn<(name: string) => Promise<void>>();
const rotateAuthority = vi.fn<() => Promise<TPMAuthorityRotateResponse>>();
const setDescription = vi.fn<(name: string, description: string) => Promise<TPMPolicy>>();
const me = vi.fn<() => Promise<unknown>>();
const generateKey = vi.fn<(req: GenerateKeyRequest) => Promise<unknown>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    auth: { me },
    keys: { generate: generateKey },
    tpmPolicies: {
      list,
      get,
      create,
      verify,
      update,
      revoke,
      setAutoUnseal,
      setDescription,
      objects,
      delete: del,
      rotateAuthority,
    },
  }),
  resetSDKClient: () => {},
}));

const toasts: Array<{ kind: string; message: string }> = [];
vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    toasts.push({ kind, message });
  },
}));

import { clearSession, loadSession } from "../src/stores/session.svelte.ts";
import TpmPoliciesView from "../src/views/TpmPoliciesView.svelte";

const ACTIONS = ["list", "get", "create", "delete", "update", "revoke", "verify", "rotate"];

/** signIn loads a session whose role holds tpm_policy:<action> for each action given. */
async function signIn(actions: string[] = ACTIONS, extra: string[] = ["keys:create"]): Promise<void> {
  const permissions: Record<string, boolean> = {};
  for (const a of actions) permissions[`tpm_policy:${a}`] = true;
  for (const p of extra) permissions[p] = true;
  me.mockResolvedValue({ user_id: "u", username: "op", roles: ["operator"], permissions, capabilities: {} });
  await loadSession();
}

function policy(over: Partial<TPMPolicy> = {}): TPMPolicy {
  return {
    name: "boot",
    branches: [{ conditions: [{ type: "pcr", bank: "sha256", pcrs: [0, 7] }], approved: true }],
    index: 1,
    approved: true,
    created_at: "2026-01-01T00:00:00Z",
    ...over,
  };
}

/** expectGated checks a control is disabled and names why, on hover and to assistive tech. */
function expectGated(button: HTMLElement, permission: string): void {
  expect(button).toBeDisabled();
  expect(button.getAttribute("title")).toContain(permission);
  const id = button.getAttribute("aria-describedby");
  expect(id).toBeTruthy();
  expect(document.getElementById(id!)).toHaveTextContent(permission);
}

beforeEach(async () => {
  vi.clearAllMocks();
  toasts.length = 0;
  objects.mockResolvedValue({ name: "", objects: [] });
  await signIn();
});

describe("TpmPoliciesView list", () => {
  it("shows a loading status while the list is in flight", async () => {
    list.mockReturnValue(new Promise(() => {}));

    render(TpmPoliciesView);

    expect(screen.getByRole("status", { name: "Loading TPM policies" })).toBeInTheDocument();
  });

  it("invites the first policy when there are none", async () => {
    list.mockResolvedValue({ policies: [] });

    render(TpmPoliciesView);

    expect(await screen.findByText("No TPM policies yet.")).toBeInTheDocument();
    expect(screen.getByText(/Create a policy to bind keys/)).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Create policy" }).length).toBeGreaterThanOrEqual(1);
  });

  it("says what failed and how to fix it, and retries", async () => {
    list.mockRejectedValueOnce(new Error("TPM not present"));
    list.mockResolvedValueOnce({ policies: [] });

    render(TpmPoliciesView);

    expect(await screen.findByText("Could not load TPM policies.")).toBeInTheDocument();
    expect(screen.getByText("TPM not present")).toBeInTheDocument();
    expect(screen.getByText(/try again/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("No TPM policies yet.")).toBeInTheDocument();
    expect(list).toHaveBeenCalledTimes(2);
  });

  it("lists each policy with its state, conditions and bound object count", async () => {
    list.mockResolvedValue({ policies: [policy(), policy({ name: "old", approved: false })] });
    objects.mockResolvedValue({ name: "boot", objects: ["key/db-key"] });

    render(TpmPoliciesView);

    expect(await screen.findByRole("heading", { level: 1, name: "TPM policies" })).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Open boot" })).toBeInTheDocument();
    expect(screen.getByText("Approved")).toBeInTheDocument();
    expect(screen.getByText("Revoked")).toBeInTheDocument();
    expect(screen.getAllByText("PCR sha256 [0, 7]")).toHaveLength(2);
  });

  it("shows a bound object count it cannot read as unknown, not zero", async () => {
    list.mockResolvedValue({ policies: [policy(), policy({ name: "old" })] });
    objects.mockImplementation(async (name: string) => {
      if (name === "boot") throw new Error("lookup failed");
      return { name, objects: ["key/a", "key/b"] };
    });

    render(TpmPoliciesView);

    await waitFor(() => expect(screen.getByRole("button", { name: "Objects bound to boot" })).toHaveTextContent("?"));
    expect(screen.getByRole("button", { name: "Objects bound to old" })).toHaveTextContent("2");
  });

  it("counts bound objects once a delayed session grants tpm_policy:get", async () => {
    clearSession();
    list.mockResolvedValue({ policies: [policy()] });
    objects.mockResolvedValue({ name: "boot", objects: ["key/db-key", "sealed/backup"] });

    render(TpmPoliciesView);

    const count = await screen.findByRole("button", { name: "Objects bound to boot" });
    expect(count).toHaveTextContent("–");
    expect(objects).not.toHaveBeenCalled();

    await signIn();

    await waitFor(() => expect(count).toHaveTextContent("2"));
    expect(objects).toHaveBeenCalledWith("boot");
    expect(list).toHaveBeenCalledTimes(1);
  });

  it("disables the actions a read-only role lacks, says why, and calls nothing", async () => {
    await signIn(["list", "get"]);
    list.mockResolvedValue({ policies: [policy()] });

    render(TpmPoliciesView);
    await screen.findByRole("button", { name: "Open boot" });

    const gated: Array<[string, string]> = [
      ["Create policy", "tpm_policy:create"],
      ["Rotate authority", "tpm_policy:rotate"],
      ["Verify boot", "tpm_policy:verify"],
      ["Revoke boot", "tpm_policy:revoke"],
      ["Delete boot", "tpm_policy:delete"],
      ["Toggle auto-unseal for boot", "tpm_policy:update"],
      ["Edit description of boot", "tpm_policy:update"],
    ];
    for (const [name, permission] of gated) {
      const button = screen.getByRole("button", { name });
      expectGated(button, permission);
      await fireEvent.click(button);
    }

    expect(screen.queryByRole("button", { name: "Update boot" })).toBeNull();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    for (const fn of [create, verify, update, revoke, del, setAutoUnseal, setDescription, rotateAuthority]) {
      expect(fn).not.toHaveBeenCalled();
    }
  });

  it("disables Re-approve of a policy with no PCR condition for a role without tpm_policy:update", async () => {
    await signIn(["list", "get"]);
    list.mockResolvedValue({
      policies: [policy({ approved: false, branches: [{ conditions: [{ type: "auth_value" }], approved: false }] })],
    });

    render(TpmPoliciesView);
    await screen.findByRole("button", { name: "Open boot" });

    const button = screen.getByRole("button", { name: "Re-approve boot" });
    expectGated(button, "tpm_policy:update");
    await fireEvent.click(button);
    expect(update).not.toHaveBeenCalled();
  });
});

describe("TpmPoliciesView detail", () => {
  it("opens a policy and shows what it binds and which objects use it", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    get.mockResolvedValue(policy({ description: "firmware", auto_unseal: true }));
    objects.mockResolvedValue({ name: "boot", objects: ["key/db-key", "sealed/backup"] });

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Open boot" }));

    expect(await screen.findByRole("heading", { name: 'TPM policy "boot"', hidden: true })).toBeInTheDocument();
    await waitFor(() => expect(get).toHaveBeenCalledWith("boot"));
    expect(await screen.findByText("key/db-key")).toBeInTheDocument();
    expect(screen.getByText("sealed/backup")).toBeInTheDocument();
    expect(screen.getByText("firmware")).toBeInTheDocument();
    expect(screen.getByText("Used by")).toBeInTheDocument();
    expect(screen.getByText("Auto-unseal on")).toBeInTheDocument();
  });

  it("shows a loading status while the policy loads", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    get.mockReturnValue(new Promise(() => {}));

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Open boot" }));

    expect(await screen.findByRole("status", { name: "Loading policy boot", hidden: true })).toBeInTheDocument();
  });

  it("says when no object uses the policy yet", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    get.mockResolvedValue(policy());
    objects.mockResolvedValue({ name: "boot", objects: [] });

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Open boot" }));

    expect(await screen.findByText(/No keys or sealed objects use this policy yet/)).toBeInTheDocument();
  });

  it("says what failed when the policy cannot be loaded", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    get.mockRejectedValue(new Error("policy not found"));

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Open boot" }));

    expect(await screen.findByText('Could not load policy "boot".')).toBeInTheDocument();
    expect(screen.getByText("policy not found")).toBeInTheDocument();
    expect(screen.getByText(/Refresh the list/)).toBeInTheDocument();
  });

  it("gates the detail on tpm_policy:get and calls nothing", async () => {
    await signIn(["list"]);
    list.mockResolvedValue({ policies: [policy()] });

    render(TpmPoliciesView);
    const open = await screen.findByRole("button", { name: "Open boot" });
    expectGated(open, "tpm_policy:get");
    await fireEvent.click(open);

    expect(get).not.toHaveBeenCalled();
    expect(screen.queryByRole("heading", { name: 'TPM policy "boot"', hidden: true })).not.toBeInTheDocument();
  });

  it("discards a closed policy's late response instead of showing it under the next policy", async () => {
    list.mockResolvedValue({ policies: [policy(), policy({ name: "old", approved: false })] });
    const pending = new Map<string, { resolve: (p: TPMPolicy) => void; reject: (e: Error) => void }>();
    get.mockImplementation(
      (name: string) => new Promise<TPMPolicy>((resolve, reject) => pending.set(name, { resolve, reject })),
    );
    objects.mockImplementation(async (name: string) => ({ name, objects: name === "boot" ? ["key/boot-key"] : [] }));

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Open boot" }));
    await waitFor(() => expect(pending.has("boot")).toBe(true));
    const closes = within(screen.getByRole("dialog", { hidden: true })).getAllByRole("button", {
      name: "Close",
      hidden: true,
    });
    await fireEvent.click(closes[closes.length - 1]!);
    await fireEvent.click(screen.getByRole("button", { name: "Open old" }));
    await waitFor(() => expect(pending.has("old")).toBe(true));

    pending.get("old")!.resolve(policy({ name: "old", approved: false, auto_unseal: false, description: "legacy" }));
    expect(await screen.findByText("legacy")).toBeInTheDocument();
    pending.get("boot")!.resolve(policy({ description: "firmware", auto_unseal: true }));
    await new Promise((r) => setTimeout(r, 0));

    expect(screen.getByRole("heading", { name: 'TPM policy "old"', hidden: true })).toBeInTheDocument();
    expect(screen.getByText("legacy")).toBeInTheDocument();
    expect(screen.queryByText("firmware")).not.toBeInTheDocument();
    expect(screen.getByText("Auto-unseal off")).toBeInTheDocument();
    expect(screen.queryByText("key/boot-key")).not.toBeInTheDocument();
  });

  it("keeps the next policy's detail when a closed policy's request fails late", async () => {
    list.mockResolvedValue({ policies: [policy(), policy({ name: "old", approved: false })] });
    const pending = new Map<string, { resolve: (p: TPMPolicy) => void; reject: (e: Error) => void }>();
    get.mockImplementation(
      (name: string) => new Promise<TPMPolicy>((resolve, reject) => pending.set(name, { resolve, reject })),
    );

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Open boot" }));
    await waitFor(() => expect(pending.has("boot")).toBe(true));
    const closes = within(screen.getByRole("dialog", { hidden: true })).getAllByRole("button", {
      name: "Close",
      hidden: true,
    });
    await fireEvent.click(closes[closes.length - 1]!);
    await fireEvent.click(screen.getByRole("button", { name: "Open old" }));
    await waitFor(() => expect(pending.has("old")).toBe(true));

    pending.get("boot")!.reject(new Error("boot gone"));
    await new Promise((r) => setTimeout(r, 0));

    expect(screen.queryByText("boot gone")).not.toBeInTheDocument();
    expect(screen.getByRole("status", { name: "Loading policy old", hidden: true })).toBeInTheDocument();
    pending.get("old")!.resolve(policy({ name: "old", approved: false, description: "legacy" }));
    expect(await screen.findByText("legacy")).toBeInTheDocument();
  });
});

/** dialogButton finds a button inside the open dialog (jsdom leaves <dialog> content hidden). */
function dialogButton(name: string): HTMLElement {
  return within(screen.getByRole("dialog", { hidden: true })).getByRole("button", { name, hidden: true });
}

describe("TpmPoliciesView create", () => {
  it("keeps one name from the button to the dialog to the submit, and creates the policy", async () => {
    list.mockResolvedValue({ policies: [] });
    create.mockResolvedValue(policy());

    render(TpmPoliciesView);
    await screen.findByText("No TPM policies yet.");
    await fireEvent.click(screen.getAllByRole("button", { name: "Create policy" })[0]!);

    expect(screen.getByRole("heading", { name: "Create policy", hidden: true })).toBeInTheDocument();
    const submit = dialogButton("Create policy");
    expect(submit).toBeDisabled();
    await fireEvent.input(screen.getByRole("textbox", { name: "Name", hidden: true }), { target: { value: "boot" } });
    expect(submit).toBeEnabled();
    await fireEvent.click(submit);

    await waitFor(() => expect(create).toHaveBeenCalledOnce());
    expect(create.mock.calls[0]![0].name).toBe("boot");
    await waitFor(() => expect(toasts).toContainEqual({ kind: "success", message: 'Policy "boot" created.' }));
    expect(list).toHaveBeenCalledTimes(2);
    expect(screen.queryByRole("heading", { name: "Create policy", hidden: true })).not.toBeInTheDocument();
  });

  it("disables the submit and says so while the policy is being created", async () => {
    list.mockResolvedValue({ policies: [] });
    create.mockReturnValue(new Promise(() => {}));

    render(TpmPoliciesView);
    await screen.findByText("No TPM policies yet.");
    await fireEvent.click(screen.getAllByRole("button", { name: "Create policy" })[0]!);
    await fireEvent.input(screen.getByRole("textbox", { name: "Name", hidden: true }), { target: { value: "boot" } });
    await fireEvent.click(dialogButton("Create policy"));

    expect(await screen.findByText("Creating…")).toBeInTheDocument();
    expect(dialogButton("Create policy")).toBeDisabled();
  });

  it("keeps the dialog open and says what failed and how to fix it", async () => {
    list.mockResolvedValue({ policies: [] });
    create.mockRejectedValue(new Error("policy name already exists"));

    render(TpmPoliciesView);
    await screen.findByText("No TPM policies yet.");
    await fireEvent.click(screen.getAllByRole("button", { name: "Create policy" })[0]!);
    await fireEvent.input(screen.getByRole("textbox", { name: "Name", hidden: true }), { target: { value: "boot" } });
    await fireEvent.click(dialogButton("Create policy"));

    expect(await screen.findByText("Could not create the policy.")).toBeInTheDocument();
    expect(screen.getByText("policy name already exists")).toBeInTheDocument();
    expect(screen.getByText(/Check the name and conditions/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Create policy", hidden: true })).toBeInTheDocument();
  });

  it("gates create on tpm_policy:create in the empty state too, and calls nothing", async () => {
    await signIn(["list", "get"]);
    list.mockResolvedValue({ policies: [] });

    render(TpmPoliciesView);
    await screen.findByText("No TPM policies yet.");

    for (const button of screen.getAllByRole("button", { name: "Create policy" })) {
      expectGated(button, "tpm_policy:create");
      await fireEvent.click(button);
    }
    expect(screen.queryByRole("heading", { name: "Create policy", hidden: true })).not.toBeInTheDocument();
    expect(create).not.toHaveBeenCalled();
  });
});

describe("TpmPoliciesView delete", () => {
  it("asks for the policy name before Delete policy is enabled, then deletes and reloads", async () => {
    list.mockResolvedValueOnce({ policies: [policy()] });
    list.mockResolvedValueOnce({ policies: [] });
    del.mockResolvedValue(undefined);

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Delete boot" }));

    expect(screen.getByRole("heading", { name: 'Delete policy "boot"?', hidden: true })).toBeInTheDocument();
    const confirm = screen.getByRole("textbox", { name: "Type boot to confirm", hidden: true });
    const submit = dialogButton("Delete policy");
    expect(submit).toBeDisabled();
    await fireEvent.input(confirm, { target: { value: "boo" } });
    expect(submit).toBeDisabled();
    await fireEvent.click(submit);
    expect(del).not.toHaveBeenCalled();
    await fireEvent.input(confirm, { target: { value: "boot" } });
    expect(submit).toBeEnabled();
    await fireEvent.click(submit);

    await waitFor(() => expect(del).toHaveBeenCalledWith("boot"));
    expect(await screen.findByText("No TPM policies yet.")).toBeInTheDocument();
    expect(toasts).toContainEqual({ kind: "success", message: 'Policy "boot" deleted.' });
    expect(screen.queryByRole("heading", { name: 'Delete policy "boot"?', hidden: true })).not.toBeInTheDocument();
  });

  it("cancels without calling the API", async () => {
    list.mockResolvedValue({ policies: [policy()] });

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Delete boot" }));
    await fireEvent.click(dialogButton("Cancel"));

    expect(del).not.toHaveBeenCalled();
    expect(screen.queryByRole("heading", { name: 'Delete policy "boot"?', hidden: true })).not.toBeInTheDocument();
  });

  it("keeps the dialog open on a refusal and says how to fix it", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    del.mockRejectedValue(new Error('policy "boot" is assigned to key/db-key'));

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Delete boot" }));
    await fireEvent.input(screen.getByRole("textbox", { name: "Type boot to confirm", hidden: true }), {
      target: { value: "boot" },
    });
    await fireEvent.click(dialogButton("Delete policy"));

    expect(await screen.findByText('Could not delete policy "boot".')).toBeInTheDocument();
    expect(screen.getByText('policy "boot" is assigned to key/db-key')).toBeInTheDocument();
    expect(screen.getByText(/Unbind the keys and sealed objects/)).toBeInTheDocument();
  });

  it("says Deleting… and disables the submit while the delete is in flight", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    del.mockReturnValue(new Promise(() => {}));

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Delete boot" }));
    await fireEvent.input(screen.getByRole("textbox", { name: "Type boot to confirm", hidden: true }), {
      target: { value: "boot" },
    });
    await fireEvent.click(dialogButton("Delete policy"));

    expect(await screen.findByText("Deleting…")).toBeInTheDocument();
    expect(dialogButton("Delete policy")).toBeDisabled();
  });

  it("keeps the dialog open on Escape or a backdrop click while the delete is in flight", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    del.mockReturnValue(new Promise(() => {}));

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Delete boot" }));
    await fireEvent.input(screen.getByRole("textbox", { name: "Type boot to confirm", hidden: true }), {
      target: { value: "boot" },
    });
    await fireEvent.click(dialogButton("Delete policy"));
    expect(await screen.findByText("Deleting…")).toBeInTheDocument();

    const dialog = screen.getByRole("dialog", { hidden: true }) as HTMLDialogElement;
    await fireEvent.keyDown(dialog, { key: "Escape" });
    await fireEvent.click(dialog);

    expect(dialog.open).toBe(true);
    expect(screen.getByText("Deleting…")).toBeInTheDocument();
  });
});

describe("TpmPoliciesView bind", () => {
  it("binds a new TPM key to the policy and shows it among the bound objects", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    objects.mockResolvedValueOnce({ name: "boot", objects: [] });
    objects.mockResolvedValue({ name: "boot", objects: ["key/db-key"] });
    generateKey.mockResolvedValue({ key_id: "db-key", backend: "tpm2" });

    render(TpmPoliciesView);
    await waitFor(() => expect(screen.getByRole("button", { name: "Objects bound to boot" })).toHaveTextContent("0"));
    await fireEvent.click(screen.getByRole("button", { name: "Bind a key to boot" }));

    expect(screen.getByRole("heading", { name: 'Bind a key to "boot"', hidden: true })).toBeInTheDocument();
    const submit = dialogButton("Bind key");
    expect(submit).toBeDisabled();
    await fireEvent.input(screen.getByRole("textbox", { name: "Key ID", hidden: true }), { target: { value: "db-key" } });
    await fireEvent.click(submit);

    await waitFor(() =>
      expect(generateKey).toHaveBeenCalledWith({
        key_id: "db-key",
        backend: "tpm2",
        key_type: "ecdsa",
        algorithm: "ecdsa",
        curve: "P-256",
        tpm_policy: "boot",
      }),
    );
    await waitFor(() =>
      expect(toasts).toContainEqual({ kind: "success", message: 'Key "db-key" bound to policy "boot".' }),
    );
    expect(list).toHaveBeenCalledTimes(2);
    await waitFor(() => expect(screen.getByRole("button", { name: "Objects bound to boot" })).toHaveTextContent("1"));
    expect(screen.queryByRole("heading", { name: 'Bind a key to "boot"', hidden: true })).not.toBeInTheDocument();
  });

  it("binds an RSA key with its size when RSA is picked", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    generateKey.mockResolvedValue({ key_id: "rsa-key", backend: "tpm2" });

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Bind a key to boot" }));
    await fireEvent.input(screen.getByRole("textbox", { name: "Key ID", hidden: true }), { target: { value: "rsa-key" } });
    await fireEvent.change(screen.getByRole("combobox", { name: "Key type", hidden: true }), { target: { value: "rsa" } });
    await fireEvent.click(dialogButton("Bind key"));

    await waitFor(() => expect(generateKey).toHaveBeenCalledOnce());
    expect(generateKey.mock.calls[0]![0]).toEqual({
      key_id: "rsa-key",
      backend: "tpm2",
      key_type: "rsa",
      algorithm: "rsa",
      key_size: 2048,
      tpm_policy: "boot",
    });
  });

  it("keeps the dialog open and says what failed and how to fix it", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    generateKey.mockRejectedValue(new Error("key db-key already exists"));

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Bind a key to boot" }));
    await fireEvent.input(screen.getByRole("textbox", { name: "Key ID", hidden: true }), { target: { value: "db-key" } });
    await fireEvent.click(dialogButton("Bind key"));

    expect(await screen.findByText('Could not bind a key to "boot".')).toBeInTheDocument();
    expect(screen.getByText("key db-key already exists")).toBeInTheDocument();
    expect(screen.getByText(/Check the key ID is unused/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: 'Bind a key to "boot"', hidden: true })).toBeInTheDocument();
    expect(list).toHaveBeenCalledTimes(1);
  });

  it("says Binding… and disables the submit while the key is generated", async () => {
    list.mockResolvedValue({ policies: [policy()] });
    generateKey.mockReturnValue(new Promise(() => {}));

    render(TpmPoliciesView);
    await fireEvent.click(await screen.findByRole("button", { name: "Bind a key to boot" }));
    await fireEvent.input(screen.getByRole("textbox", { name: "Key ID", hidden: true }), { target: { value: "db-key" } });
    await fireEvent.click(dialogButton("Bind key"));

    expect(await screen.findByText("Binding…")).toBeInTheDocument();
    expect(dialogButton("Bind key")).toBeDisabled();
  });

  it("gates bind on keys:create, says why, and calls nothing", async () => {
    await signIn(ACTIONS, []);
    list.mockResolvedValue({ policies: [policy()] });

    render(TpmPoliciesView);
    const button = await screen.findByRole("button", { name: "Bind a key to boot" });
    expectGated(button, "keys:create");
    await fireEvent.click(button);

    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(generateKey).not.toHaveBeenCalled();
  });
});
