<script lang="ts">
  // The top bar's seal mark: the selected tenant's barrier state, wax when
  // sealed, verdigris when unsealed, muted when unknown (row 2483).
  import { Lock, LockOpen, CircleDashed } from "@lucide/svelte";
  import { sealMark, type SealState } from "$lib/tenant.ts";

  interface Props {
    state: SealState;
  }
  let { state }: Props = $props();

  const view = $derived(sealMark(state));
</script>

<span
  class="inline-flex items-center {view.textClass}"
  role="img"
  aria-label={view.label}
  title={view.label}
  data-seal={state}
  data-testid="seal-mark"
>
  {#if state === "sealed"}
    <Lock size={18} aria-hidden="true" />
  {:else if state === "unsealed"}
    <LockOpen size={18} aria-hidden="true" />
  {:else}
    <CircleDashed size={18} aria-hidden="true" />
  {/if}
</span>
