<script module lang="ts">
  let nextId = 0;
</script>

<script lang="ts">
  import Modal from "./Modal.svelte";
  import Alert from "./Alert.svelte";

  // Confirmation for a destructive action: the confirm button stays disabled
  // until the object's name is typed exactly.
  interface Props {
    open: boolean;
    action: string;
    name: string;
    description?: string;
    busy?: boolean;
    error?: string | null;
    onConfirm: () => void;
    onCancel: () => void;
  }
  let { open, action, name, description = "", busy = false, error = null, onConfirm, onCancel }: Props = $props();

  const uid = ++nextId;
  const titleId = `typed-confirm-title-${uid}`;
  const inputId = `typed-confirm-input-${uid}`;
  let typed = $state("");
  const matches = $derived(typed === name);
</script>

<Modal {open} onClose={onCancel} labelledby={titleId}>
  <h3 id={titleId} class="text-lg font-semibold mb-2">{action} <span class="font-mono">{name}</span></h3>
  {#if description}<p class="text-sm mb-3">{description}</p>{/if}
  {#if error}<Alert kind="error" class="mb-3"><span>{error}</span></Alert>{/if}
  <label for={inputId} class="label text-sm">Type {name} to confirm</label>
  <input id={inputId} class="input input-bordered w-full font-mono" autocomplete="off" spellcheck="false" bind:value={typed} />
  <div class="modal-action">
    <button type="button" class="btn btn-ghost" onclick={onCancel} disabled={busy}>Cancel</button>
    <button type="button" class="btn btn-error" onclick={onConfirm} disabled={busy || !matches}>{action}</button>
  </div>
</Modal>
