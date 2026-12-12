<script lang="ts">
  // Sign server page of the Keys place (#/sign-server, keys list permission).
  // The sign server is embedded in a daemon and serves a sign-only subset of
  // the keystore service on an exclusive unix socket (docs/sign-server/api.md):
  // it has no REST route, so this page describes it and calls no API.
  import PageHeader from "$components/PageHeader.svelte";

  const consumerConfig = [
    "export XKMS_PKCS11_TARGET=unix:///run/<daemon>/ike.sock",
    "export XKMS_PKCS11_STORAGE_TYPE=remote",
    "export XKMS_PKCS11_TOKEN_LABEL=ike",
    "export XKMS_PKCS11_DEFAULT_BACKEND=tpm2",
  ].join("\n");
</script>

<PageHeader title="Sign server" subtitle="Node-local signing for a PKCS#11 consumer" />

<div class="grid gap-6 lg:grid-cols-2">
  <section class="card bg-base-100 border border-base-300" aria-labelledby="sign-server-what-title">
    <div class="card-body space-y-3">
      <h2 id="sign-server-what-title" class="font-semibold">What it is</h2>
      <p class="text-sm">
        A daemon that owns a node's keys embeds the sign server so that one other program on the same host,
        typically an IKE daemon, signs with those keys through the PKCS#11 module in remote mode.
      </p>
      <p class="text-sm">
        It is reached only over a unix socket on the daemon's host, by the uids and gids the daemon allows. It has
        no network route, so this console cannot show or change it.
      </p>
      <p class="text-sm">
        The embedding daemon creates each key a slot names and serves it; the consumer signs with CKM_ECDSA on
        P-256 or P-384.
      </p>
    </div>
  </section>

  <section class="card bg-base-100 border border-base-300" aria-labelledby="sign-server-consumer-title">
    <div class="card-body space-y-3">
      <h2 id="sign-server-consumer-title" class="font-semibold">Consumer configuration</h2>
      <p class="text-sm">Point the consumer's PKCS#11 module at the daemon's socket:</p>
      <pre class="bg-base-200 rounded p-3 text-xs overflow-x-auto" aria-label="Consumer environment">{consumerConfig}</pre>
      <p class="text-sm">
        Load <code>libxkms_pkcs11.so</code>, log in with the user PIN and select the key by its CKA_ID or CKA_LABEL.
      </p>
    </div>
  </section>
</div>
