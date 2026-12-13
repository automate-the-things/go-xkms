import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/svelte";
import type { VerifyPINRequest, SuccessResponse } from "@go-xkms/sdk";

// The PIN verdict belongs to the role it was verified against.

const verifySO = vi.fn<(req: VerifyPINRequest) => Promise<SuccessResponse>>();
const verifyUser = vi.fn<(req: VerifyPINRequest) => Promise<SuccessResponse>>();

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({ pin: { setSO: vi.fn(), setUser: vi.fn(), verifySO, verifyUser } }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({ showToast: () => {} }));

import PinSetupView from "../src/views/PinSetupView.svelte";

function deferred<T>(): { promise: Promise<T>; resolve: (v: T) => void; reject: (e: unknown) => void } {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function startVerify(role: "SO" | "User"): Promise<void> {
  await fireEvent.click(screen.getByRole("radio", { name: role }));
  await fireEvent.input(screen.getByLabelText("PIN to verify"), { target: { value: "13572468" } });
  await fireEvent.click(screen.getByRole("button", { name: "Verify" }));
}

const settle = (): Promise<void> => new Promise((r) => setTimeout(r, 0));

beforeEach(() => {
  vi.clearAllMocks();
});

describe("PinSetupView verify role binding", () => {
  it("discards an SO success that lands after the role moved to User", async () => {
    const pending = deferred<SuccessResponse>();
    verifySO.mockReturnValue(pending.promise);
    render(PinSetupView);
    await startVerify("SO");
    await waitFor(() => expect(verifySO).toHaveBeenCalled());

    await fireEvent.click(screen.getByRole("radio", { name: "User" }));
    pending.resolve({ success: true } as SuccessResponse);
    await settle();

    expect(screen.queryByText("PIN verified")).toBeNull();
    expect(screen.queryByText("PIN not verified")).toBeNull();
  });

  it("discards an SO failure that lands after the role moved to User", async () => {
    const pending = deferred<SuccessResponse>();
    verifySO.mockReturnValue(pending.promise);
    render(PinSetupView);
    await startVerify("SO");
    await waitFor(() => expect(verifySO).toHaveBeenCalled());

    await fireEvent.click(screen.getByRole("radio", { name: "User" }));
    pending.reject(new Error("wrong PIN"));
    await settle();

    expect(screen.queryByText("PIN not verified")).toBeNull();
  });

  it("clears the verdict when the role changes after a success", async () => {
    verifyUser.mockResolvedValue({ success: true } as SuccessResponse);
    render(PinSetupView);
    await startVerify("User");
    expect(await screen.findByText("PIN verified")).toBeInTheDocument();

    await fireEvent.click(screen.getByRole("radio", { name: "SO" }));
    expect(screen.queryByText("PIN verified")).toBeNull();
  });
});
