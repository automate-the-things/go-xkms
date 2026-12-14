<script lang="ts">
  import { glyph } from "$lib/glyph.ts";

  interface Props {
    fingerprint: string;
    /** Rendered size in pixels. */
    size?: number;
    /** Hide from assistive technology when the fingerprint text is shown beside it. */
    decorative?: boolean;
  }
  let { fingerprint, size = 20, decorative = false }: Props = $props();

  const g = $derived(glyph(fingerprint));
</script>

<svg
  role={decorative ? undefined : "img"}
  aria-label={decorative ? undefined : `Fingerprint ${fingerprint}`}
  aria-hidden={decorative ? "true" : undefined}
  width={size}
  height={size}
  viewBox="0 0 5 5"
  class="inline-block shrink-0 rounded-sm bg-base-200 align-middle"
  shape-rendering="crispEdges"
>
  {#each g.cells as on, i (i)}
    {#if on}
      <rect x={i % 5} y={Math.floor(i / 5)} width="1" height="1" fill={g.colour} />
    {/if}
  {/each}
</svg>
