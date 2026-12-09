<script lang="ts">
  import { tick } from "svelte";
  import { setAuthenticated, type AuthTokens } from "@go-xkms/svelte-auth";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { getAuthContext } from "$lib/auth.ts";
  import {
    SIGNIN_COPY,
    classifyCeremonyError,
    errorStatus,
    isUnreachable,
    loadSignInOptions,
    type SignInOptions,
  } from "$lib/signin.ts";
  import { loadSession } from "$stores/session.svelte.ts";
  import { navigateTo } from "$stores/router.svelte.ts";

  const client = getSDKClient();
  const provider = getAuthContext().provider;

  // Every rejection on begin or finish shares one message, so the screen cannot reveal which accounts exist.
  const REJECTED = "Sign-in failed. Check your details and try again.";
  // WebAuthn reports a closed prompt and an unknown account's missing credential alike.
  const CANCELLED =
    "Sign-in failed. Check your details and try again. If you closed the passkey prompt, select Sign in with passkey to try again.";
  const EMPTY_EMAIL = "Enter your email address to sign in with a passkey.";
  const NO_TOKEN =
    "Sign-in did not return a session. Try again, and if it happens again ask your administrator.";
  const NO_METHOD =
    "Sign-in is not turned on for this server. Ask your administrator to turn on passkey or certificate sign-in.";

  type Busy = "" | "passkey" | "certificate";

  let options = $state<SignInOptions | null>(null);
  let email = $state("");
  let busy = $state<Busy>("");
  let prompting = $state(false);
  let errorMessage = $state("");
  let emailInput = $state<HTMLInputElement | null>(null);
  let alertBox = $state<HTMLDivElement | null>(null);

  $effect(() => {
    let cancelled = false;
    void loadSignInOptions(provider, client).then(async (loaded) => {
      if (cancelled) return;
      options = loaded;
      await tick();
      if (emailInput) emailInput.focus();
      else document.getElementById("signin-first-action")?.focus();
    });
    return () => {
      cancelled = true;
    };
  });

  const hasPasskey = $derived(options?.methods.includes("passkey") ?? false);
  const hasCertificate = $derived(options?.methods.includes("certificate") ?? false);

  async function showError(message: string): Promise<void> {
    errorMessage = message;
    await tick();
    alertBox?.focus();
  }

  async function finish(tokens: AuthTokens): Promise<void> {
    setAuthenticated(tokens);
    await loadSession();
    navigateTo("/dashboard");
  }

  async function signInWithPasskey(event?: SubmitEvent): Promise<void> {
    event?.preventDefault();
    if (busy) return;
    errorMessage = "";
    const address = email.trim();
    if (!address) {
      await showError(EMPTY_EMAIL);
      return;
    }
    busy = "passkey";
    try {
      let begin;
      try {
        begin = await client.auth.webAuthnBeginLogin({ email: address });
      } catch (e: unknown) {
        await showError(isUnreachable(e) ? SIGNIN_COPY.unreachable : REJECTED);
        return;
      }

      let credential;
      prompting = true;
      try {
        credential = await provider.getAssertion(begin.options);
      } catch (e: unknown) {
        const problem = classifyCeremonyError(e);
        await showError(
          problem === "cancelled" ? CANCELLED : problem === "no-passkey" ? SIGNIN_COPY.noPasskey : REJECTED,
        );
        return;
      } finally {
        prompting = false;
      }

      let resp;
      try {
        resp = await client.auth.webAuthnFinishLogin(begin.sessionId, credential);
      } catch (e: unknown) {
        await showError(isUnreachable(e) ? SIGNIN_COPY.unreachable : REJECTED);
        return;
      }
      if (!resp.token) {
        await showError(NO_TOKEN);
        return;
      }
      await finish({ access_token: resp.token, refresh_token: resp.refresh_token });
    } finally {
      busy = "";
    }
  }

  async function signInWithCertificate(): Promise<void> {
    if (busy) return;
    errorMessage = "";
    busy = "certificate";
    try {
      const pair = await provider.loginCertificate();
      await finish({ access_token: pair.access_token, refresh_token: pair.refresh_token });
    } catch (e: unknown) {
      const status = errorStatus(e);
      if (status === 401 || status === 403) {
        await showError("Your certificate isn't recognised. Ask your administrator to confirm it is enrolled.");
      } else if (status === 400) {
        await showError(
          "Your browser did not send a certificate. Insert your smart card, allow the browser to use it, then try again.",
        );
      } else if (isUnreachable(e)) {
        await showError(SIGNIN_COPY.unreachable);
      } else {
        await showError("Certificate sign-in failed. Try again, and if it happens again ask your administrator.");
      }
    } finally {
      busy = "";
    }
  }
</script>

<div class="min-h-screen flex items-center justify-center bg-base-200 p-4">
  <section
    class="card bg-base-100 w-full max-w-md shadow-sm border border-base-300"
    aria-labelledby="signin-title"
  >
    <div class="card-body gap-5">
      <header class="space-y-1">
        <h1 id="signin-title" class="text-2xl font-semibold text-base-content">Sign in to xKMS Console</h1>
        <p class="text-sm text-base-content/80">Use your passkey or an enrolled certificate.</p>
      </header>

      {#if errorMessage}
        <div
          bind:this={alertBox}
          id="signin-error"
          class="alert alert-error text-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-base-content"
          role="alert"
          tabindex="-1"
        >
          <span>{errorMessage}</span>
        </div>
      {/if}

      {#if options === null}
        <div class="flex items-center gap-3 py-4" role="status" aria-live="polite">
          <span class="loading loading-spinner loading-sm motion-reduce:hidden" aria-hidden="true"></span>
          <span class="text-sm text-base-content/80">Checking sign-in options…</span>
        </div>
      {:else if options.methods.length === 0}
        <div class="py-2 space-y-2">
          <p class="text-sm text-base-content">{NO_METHOD}</p>
          {#if options.passkeyUnsupported}
            <p class="text-sm text-base-content/80">{SIGNIN_COPY.noPasskey}</p>
          {/if}
        </div>
      {:else}
        {#if hasPasskey}
          <form class="flex flex-col gap-3" onsubmit={(e) => void signInWithPasskey(e)} novalidate>
            <div class="flex flex-col gap-1">
              <label for="signin-email" class="text-sm font-medium text-base-content">Email address</label>
              <input
                bind:this={emailInput}
                bind:value={email}
                id="signin-email"
                type="email"
                class="input input-bordered w-full"
                autocomplete="username webauthn"
                autocapitalize="none"
                spellcheck="false"
                aria-describedby={errorMessage ? "signin-error" : undefined}
                aria-invalid={errorMessage === EMPTY_EMAIL ? "true" : undefined}
              />
            </div>
            <button type="submit" class="btn btn-primary w-full" disabled={busy !== ""}>
              {#if busy === "passkey"}
                <span class="loading loading-spinner loading-sm motion-reduce:hidden" aria-hidden="true"></span>
              {/if}
              Sign in with passkey
            </button>
            {#if prompting}
              <p class="text-sm text-base-content/80" role="status" aria-live="polite">{SIGNIN_COPY.prompt}</p>
            {/if}
          </form>
        {:else if options.passkeyUnsupported}
          <p class="text-sm text-base-content/80">{SIGNIN_COPY.noPasskey}</p>
        {/if}

        {#if hasCertificate}
          {#if hasPasskey}
            <div class="divider my-0 text-xs text-base-content/80">or</div>
          {/if}
          <div class="flex flex-col gap-1">
            <button
              id={hasPasskey ? undefined : "signin-first-action"}
              type="button"
              class="btn btn-outline w-full"
              disabled={busy !== ""}
              aria-describedby="signin-cert-help"
              onclick={() => void signInWithCertificate()}
            >
              {#if busy === "certificate"}
                <span class="loading loading-spinner loading-sm motion-reduce:hidden" aria-hidden="true"></span>
              {/if}
              Sign in with certificate
            </button>
            <p id="signin-cert-help" class="text-xs text-base-content/80">
              Uses a PIV smart card or a client certificate your browser holds.
            </p>
          </div>
        {/if}

        {#if hasPasskey}
          <p class="text-sm text-base-content/80 text-center">
            No passkey yet?
            <button
              type="button"
              class="link link-primary font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
              onclick={() => navigateTo("/register")}
            >Create an account</button>
          </p>
        {/if}
      {/if}
    </div>
  </section>
</div>
