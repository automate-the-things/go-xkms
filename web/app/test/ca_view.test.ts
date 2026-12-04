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

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/svelte";
import { tick } from "svelte";
import { XkmsApiError, type GetCACertificateResponse } from "@go-xkms/sdk";
import { textToB64 } from "../src/lib/b64.ts";

const m = vi.hoisted(() => ({
  certificate: vi.fn(),
  issue: vi.fn(),
  signCSR: vi.fn(),
  revoke: vi.fn(),
  isRevoked: vi.fn(),
  bundle: vi.fn(),
  generateCRL: vi.fn(),
  perms: new Set<string>(),
  toasts: [] as { kind: string; message: string }[],
}));

vi.mock("../src/stores/sdkClient.ts", () => ({
  getSDKClient: () => ({
    ca: {
      certificate: m.certificate,
      issue: m.issue,
      signCSR: m.signCSR,
      revoke: m.revoke,
      isRevoked: m.isRevoked,
      bundle: m.bundle,
      generateCRL: m.generateCRL,
    },
  }),
  resetSDKClient: () => {},
}));

vi.mock("../src/stores/toast.svelte.ts", () => ({
  showToast: (kind: string, message: string) => {
    m.toasts.push({ kind, message });
  },
}));

vi.mock("../src/stores/session.svelte.ts", () => ({
  can: (resource: string, action: string) => m.perms.has(`${resource}:${action}`),
}));

import CaView from "../src/views/CaView.svelte";

const DER = Uint8Array.from([1, 2, 3, 4]);
const PEM = "-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
async function expectedFingerprint(): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", DER));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0").toUpperCase()).join(":");
}

const DAY = 24 * 60 * 60 * 1000;
const NOT_BEFORE = "2026-01-01T00:00:00Z";
const NOT_AFTER = "2036-01-01T00:00:00Z";

function caCert(over: Partial<GetCACertificateResponse> = {}): GetCACertificateResponse {
  return {
    certificate_pem: textToB64(PEM),
    subject: "CN=xKMS Root CA",
    issuer: "CN=xKMS Root CA",
    serial_number: "01",
    not_before: NOT_BEFORE,
    not_after: NOT_AFTER,
    is_ca: true,
    ...over,
  };
}

function allow(...perms: string[]): void {
  m.perms.clear();
  for (const p of perms) m.perms.add(p);
}

const ALL = ["certs:read", "certs:issue", "certs:revoke"];

beforeEach(() => {
  vi.clearAllMocks();
  m.toasts.length = 0;
  allow(...ALL);
  URL.createObjectURL = vi.fn(() => "blob:fake") as unknown as typeof URL.createObjectURL;
  URL.revokeObjectURL = vi.fn();
  HTMLAnchorElement.prototype.click = vi.fn();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("CA status", () => {
  it("shows a loading state that names what is loading", async () => {
    m.certificate.mockReturnValue(new Promise(() => {}));
    render(CaView);

    const status = screen.getByRole("status");
    expect(status.textContent).toContain("Loading the CA certificate");
    expect(screen.getByRole("heading", { level: 1, name: "Certificate authority" })).toBeInTheDocument();
  });

  it("shows the subject, issuer, serial, validity and SHA-256 fingerprint", async () => {
    m.certificate.mockResolvedValue(caCert());
    render(CaView);

    const card = await screen.findByRole("region", { name: "CA certificate" });
    expect(within(card).getAllByText("CN=xKMS Root CA", { selector: "dd" })).toHaveLength(2);
    expect(within(card).getByText("01")).toBeInTheDocument();
    expect(within(card).getByText(/2026-01-01/)).toBeInTheDocument();
    expect(within(card).getByText(/2036-01-01/)).toBeInTheDocument();
    expect(await within(card).findByText(await expectedFingerprint())).toBeInTheDocument();
  });

  // The server answers GET /api/v1/ca/certificate with 503 and its JSON error
  // envelope when no CA is wired (xkms.ErrNotConfigured) or the CA is not yet
  // initialized (ca.ErrNotInitialized); the SDK surfaces both as XkmsApiError.
  for (const text of ["keystore: subsystem not configured", "ca: get certificate: ca: not initialized"]) {
    it(`shows an empty state that invites setting up the CA when the server reports "${text}"`, async () => {
      m.certificate.mockRejectedValue(new XkmsApiError(503, text, text, undefined, { error: text, code: 503 }));
      render(CaView);

      expect(await screen.findByText("No CA certificate yet")).toBeInTheDocument();
      expect(screen.getByText(/Set up the certificate authority on the server/)).toBeInTheDocument();
      expect(screen.queryByRole("alert")).toBeNull();
      expect(screen.queryByRole("region", { name: "CA certificate" })).toBeNull();
      expect(screen.queryByText(/Could not load the CA certificate/)).toBeNull();
      expect(screen.queryByRole("button", { name: "Try again" })).toBeNull();
    });
  }

  it("keeps the error and retry for a server fault that is not a missing CA", async () => {
    const text = "internal server error";
    m.certificate.mockRejectedValue(new XkmsApiError(500, text, text, undefined, { error: text, code: 500 }));
    render(CaView);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not load the CA certificate: internal server error");
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
    expect(screen.queryByText("No CA certificate yet")).toBeNull();
  });

  it("keeps the error and retry for a 503 without the server's error envelope", async () => {
    m.certificate.mockRejectedValue(new XkmsApiError(503, "http_503", "Service Unavailable"));
    render(CaView);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not load the CA certificate: Service Unavailable");
    expect(screen.queryByText("No CA certificate yet")).toBeNull();
  });

  // A gateway in front of the server can answer 503 with its own JSON body.
  // The SDK parses any JSON object into an envelope, so only the CA handler's
  // own missing-CA errors mean "no CA yet".
  it("keeps the error and retry for a gateway 503 with a JSON body that is not a missing CA", async () => {
    const text = "upstream unavailable";
    m.certificate.mockRejectedValue(
      new XkmsApiError(503, "http_503", text, undefined, { error: "", message: text }),
    );
    render(CaView);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not load the CA certificate: upstream unavailable");
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
    expect(screen.queryByText("No CA certificate yet")).toBeNull();
  });

  it("keeps the error and retry for a 503 envelope with an error other than a missing CA", async () => {
    const text = "tenant barrier is sealed";
    m.certificate.mockRejectedValue(new XkmsApiError(503, text, text, undefined, { error: text, code: 503 }));
    render(CaView);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not load the CA certificate: tenant barrier is sealed");
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
    expect(screen.queryByText("No CA certificate yet")).toBeNull();
  });

  it("says what failed and offers a retry that loads again", async () => {
    m.certificate.mockRejectedValueOnce(new Error("CA not initialized"));
    m.certificate.mockResolvedValueOnce(caCert());
    render(CaView);

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not load the CA certificate: CA not initialized");
    expect(alert.textContent).toContain("Check that the server is reachable");

    await fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("region", { name: "CA certificate" })).toBeInTheDocument();
    expect(m.certificate).toHaveBeenCalledTimes(2);
  });

  it("makes no call and says why when the role cannot read certificates", async () => {
    allow("certs:issue");
    render(CaView);

    expect(await screen.findByText(/Your role cannot view the CA certificate/)).toBeInTheDocument();
    expect(m.certificate).not.toHaveBeenCalled();
  });
});

describe("CA certificate expiry state", () => {
  async function stateAt(now: number): Promise<HTMLElement> {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(now);
    m.certificate.mockResolvedValue(caCert());
    render(CaView);
    const card = await screen.findByRole("region", { name: "CA certificate" });
    return within(card).getByTestId("ca-expiry");
  }

  it("follows the clock across the warning and expiry boundaries while mounted", async () => {
    vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] });
    vi.setSystemTime(Date.parse(NOT_AFTER) - 30 * DAY - 1);
    m.certificate.mockResolvedValue(caCert());
    render(CaView);
    const card = await screen.findByRole("region", { name: "CA certificate" });
    const el = (): HTMLElement => within(card).getByTestId("ca-expiry");
    expect(el().textContent).toContain("Valid");

    await vi.advanceTimersByTimeAsync(1);
    await tick();
    expect(el().textContent).toContain("Expires in 30 days");
    expect(el().className).toContain("badge-warning");

    await vi.advanceTimersByTimeAsync(29 * DAY);
    await tick();
    expect(el().textContent).toContain("Expires in 1 day");

    await vi.advanceTimersByTimeAsync(DAY);
    await tick();
    expect(el().textContent).toContain("Expired");
    expect(el().className).toContain("badge-error");
  });

  it("is valid more than 30 days before expiry", async () => {
    const el = await stateAt(Date.parse(NOT_AFTER) - 30 * DAY - 1);
    expect(el.textContent).toContain("Valid");
    expect(el.className).toContain("badge-success");
  });

  it("expires soon exactly 30 days before expiry", async () => {
    const el = await stateAt(Date.parse(NOT_AFTER) - 30 * DAY);
    expect(el.textContent).toContain("Expires in 30 days");
    expect(el.className).toContain("badge-warning");
  });

  it("expires soon one millisecond before expiry", async () => {
    const el = await stateAt(Date.parse(NOT_AFTER) - 1);
    expect(el.textContent).toContain("Expires in 1 day");
    expect(el.className).toContain("badge-warning");
  });

  it("is expired at the expiry instant", async () => {
    const el = await stateAt(Date.parse(NOT_AFTER));
    expect(el.textContent).toContain("Expired");
    expect(el.className).toContain("badge-error");
  });

  it("is not yet valid one millisecond before the start", async () => {
    const el = await stateAt(Date.parse(NOT_BEFORE) - 1);
    expect(el.textContent).toContain("Not yet valid");
    expect(el.className).toContain("badge-warning");
  });

  it("is valid at the start instant", async () => {
    const el = await stateAt(Date.parse(NOT_BEFORE));
    expect(el.textContent).toContain("Valid");
    expect(el.className).toContain("badge-success");
  });
});

function expectGated(button: HTMLElement, reason: RegExp): void {
  expect(button).toBeDisabled();
  expect(button.getAttribute("title")).toMatch(reason);
  const id = button.getAttribute("aria-describedby");
  expect(id).toBeTruthy();
  expect(document.getElementById(id!)?.textContent).toMatch(reason);
}

async function rendered(): Promise<void> {
  m.certificate.mockResolvedValue(caCert());
  render(CaView);
  await screen.findByRole("region", { name: "CA certificate" });
}

describe("Issue flow", () => {
  it("issues a certificate from the labelled form and shows its serial", async () => {
    m.issue.mockResolvedValue({ certificate_pem: textToB64(PEM), chain_pem: textToB64(PEM), serial_number: "0a" });
    await rendered();

    await fireEvent.input(screen.getByLabelText("Common name"), { target: { value: "host.example.com" } });
    await fireEvent.input(screen.getByLabelText(/Subject alternative names/), {
      target: { value: "a.example.com, b.example.com" },
    });
    await fireEvent.click(screen.getByRole("button", { name: "Issue certificate" }));

    await waitFor(() => expect(m.issue).toHaveBeenCalledOnce());
    expect(m.issue.mock.calls[0]![0]).toEqual({
      profile: "server",
      common_name: "host.example.com",
      organization: undefined,
      sans: ["a.example.com", "b.example.com"],
      validity_days: 365,
    });
    const result = await screen.findByRole("region", { name: "Issued certificate" });
    expect(result.textContent).toContain("Serial 0a");
  });

  it("says what failed and how to fix it when the issue is refused", async () => {
    m.issue.mockRejectedValue(new Error("profile not permitted"));
    await rendered();

    await fireEvent.input(screen.getByLabelText("Common name"), { target: { value: "host.example.com" } });
    await fireEvent.click(screen.getByRole("button", { name: "Issue certificate" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not issue the certificate: profile not permitted");
    expect(alert.textContent).toContain("Check the common name and profile");
    expect((screen.getByLabelText("Common name") as HTMLInputElement).value).toBe("host.example.com");
  });

  it("disables issue with the reason and makes no call when the role lacks certs:issue", async () => {
    allow("certs:read");
    await rendered();

    await fireEvent.input(screen.getByLabelText("Common name"), { target: { value: "host.example.com" } });
    const button = screen.getByRole("button", { name: "Issue certificate" });
    expectGated(button, /Your role cannot issue certificates/);
    await fireEvent.click(button);
    expect(m.issue).not.toHaveBeenCalled();
  });
});

const CSR = "-----BEGIN CERTIFICATE REQUEST-----\nMIIC\n-----END CERTIFICATE REQUEST-----";

describe("Sign flow", () => {
  it("signs a pasted request and offers the certificate and chain for download", async () => {
    m.signCSR.mockResolvedValue({ certificate_pem: textToB64(PEM), chain_pem: textToB64(PEM), serial_number: "0b" });
    await rendered();

    await fireEvent.click(screen.getByRole("tab", { name: "Sign CSR" }));
    await fireEvent.input(screen.getByLabelText("Certificate signing request (PEM)"), { target: { value: CSR } });
    await fireEvent.click(screen.getByRole("button", { name: "Sign CSR" }));

    await waitFor(() => expect(m.signCSR).toHaveBeenCalledOnce());
    expect(m.signCSR.mock.calls[0]![0]).toEqual({ csr_pem: textToB64(CSR), profile: "server", validity_days: 365 });
    const result = await screen.findByRole("region", { name: "Signed certificate" });
    expect(result.textContent).toContain("Serial 0b");
    await fireEvent.click(within(result).getByRole("button", { name: "Download chain" }));
    expect(HTMLAnchorElement.prototype.click).toHaveBeenCalled();
  });

  it("says what failed and how to fix it when signing is refused", async () => {
    m.signCSR.mockRejectedValue(new Error("unsupported key type"));
    await rendered();

    await fireEvent.click(screen.getByRole("tab", { name: "Sign CSR" }));
    await fireEvent.input(screen.getByLabelText("Certificate signing request (PEM)"), { target: { value: CSR } });
    await fireEvent.click(screen.getByRole("button", { name: "Sign CSR" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not sign the request: unsupported key type");
    expect(alert.textContent).toContain("Check the request and profile");
  });

  it("disables signing with the reason and makes no call when the role lacks certs:issue", async () => {
    allow("certs:read");
    await rendered();

    await fireEvent.click(screen.getByRole("tab", { name: "Sign CSR" }));
    await fireEvent.input(screen.getByLabelText("Certificate signing request (PEM)"), { target: { value: CSR } });
    const button = screen.getByRole("button", { name: "Sign CSR" });
    expectGated(button, /Your role cannot sign certificate requests/);
    await fireEvent.click(button);
    expect(m.signCSR).not.toHaveBeenCalled();
  });
});

describe("Download flow", () => {
  it("downloads the CA certificate from the status card", async () => {
    await rendered();

    const card = screen.getByRole("region", { name: "CA certificate" });
    await fireEvent.click(within(card).getByRole("button", { name: "Download CA certificate" }));
    expect(HTMLAnchorElement.prototype.click).toHaveBeenCalledOnce();
  });

  it("downloads the CA chain and says how many certificates it holds", async () => {
    m.bundle.mockResolvedValue({
      bundle_pem: textToB64(PEM + PEM),
      certificates: [textToB64("a"), textToB64("b")],
      content_type: "application/x-pem-file",
    });
    await rendered();

    await fireEvent.click(screen.getByRole("button", { name: "Download chain" }));
    await waitFor(() => expect(m.bundle).toHaveBeenCalledOnce());
    expect(HTMLAnchorElement.prototype.click).toHaveBeenCalledOnce();
    expect(m.toasts).toContainEqual({ kind: "success", message: "CA chain downloaded (2 certificates)." });
  });

  it("says what failed and what to do when the chain download fails", async () => {
    m.bundle.mockRejectedValue(new Error("bundle unavailable"));
    await rendered();

    await fireEvent.click(screen.getByRole("button", { name: "Download chain" }));
    await waitFor(() =>
      expect(m.toasts).toContainEqual({
        kind: "error",
        message: "Could not download the CA chain: bundle unavailable. Try again in a moment.",
      }),
    );
  });

  it("disables the chain download with the reason and makes no call when the role lacks certs:read", async () => {
    allow("certs:issue");
    render(CaView);

    const button = await screen.findByRole("button", { name: "Download chain" });
    expectGated(button, /Your role cannot download the CA chain/);
    await fireEvent.click(button);
    expect(m.bundle).not.toHaveBeenCalled();
  });
});

describe("Revoke flow", () => {
  async function openRevoke(): Promise<void> {
    await rendered();
    await fireEvent.click(screen.getByRole("tab", { name: /Revoke/ }));
    await fireEvent.input(screen.getByLabelText("Serial number"), { target: { value: "0a" } });
  }

  it("keeps revoke disabled until the serial number is typed again to confirm", async () => {
    m.revoke.mockResolvedValue({ success: true });
    m.isRevoked.mockResolvedValue({ revoked: true, reason: 1 });
    await openRevoke();

    expect(screen.getByText(/Type 0a to confirm/)).toBeInTheDocument();
    const button = screen.getByRole("button", { name: "Revoke" });
    expect(button).toBeDisabled();

    const confirm = screen.getByLabelText(/Type the serial number to confirm/);
    await fireEvent.input(confirm, { target: { value: "0b" } });
    expect(button).toBeDisabled();
    await fireEvent.click(button);
    expect(m.revoke).not.toHaveBeenCalled();

    await fireEvent.input(confirm, { target: { value: "0a" } });
    expect(button).toBeEnabled();
    await fireEvent.click(button);
    await waitFor(() => expect(m.revoke).toHaveBeenCalledWith({ serial_number: "0a", reason: 1 }));
  });

  it("says what failed and how to fix it when the revoke is refused", async () => {
    m.revoke.mockRejectedValue(new Error("serial not found"));
    await openRevoke();

    await fireEvent.input(screen.getByLabelText(/Type the serial number to confirm/), { target: { value: "0a" } });
    await fireEvent.click(screen.getByRole("button", { name: "Revoke" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Could not revoke 0a: serial not found");
    expect(alert.textContent).toContain("Check the serial number");
  });

  it("disables revoke with the reason and makes no call when the role lacks certs:revoke", async () => {
    allow("certs:read");
    await openRevoke();

    await fireEvent.input(screen.getByLabelText(/Type the serial number to confirm/), { target: { value: "0a" } });
    const button = screen.getByRole("button", { name: "Revoke" });
    expectGated(button, /Your role cannot revoke certificates/);
    await fireEvent.click(button);
    expect(m.revoke).not.toHaveBeenCalled();
  });
});
