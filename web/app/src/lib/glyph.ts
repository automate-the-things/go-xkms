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

/** Glyph colour bounds: ink-tinted slate greys, clear of the state hues. */
export const GLYPH_HUE = { min: 195, max: 235 } as const;
export const GLYPH_SATURATION = { min: 6, max: 20 } as const;
export const GLYPH_LIGHTNESS = { min: 44, max: 56 } as const;

function pick(n: number, range: { min: number; max: number }): number {
  return range.min + (n % (range.max - range.min + 1));
}

export interface Glyph {
  /** 25 cells, row by row; columns 3 and 4 mirror columns 1 and 0. */
  cells: boolean[];
  /** An hsl() colour in the glyph bounds, derived from the fingerprint. */
  colour: string;
}

// fnv1a is the 32-bit FNV-1a hash of the UTF-16 code units of s.
function fnv1a(s: string, seed: number): number {
  let h = seed >>> 0;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h;
}

/** glyph draws a 5x5 mirrored identicon from a fingerprint string. */
export function glyph(fingerprint: string): Glyph {
  const bits = fnv1a(fingerprint, 0x811c9dc5);
  const hue = fnv1a(fingerprint, 0x01000193);
  const cells: boolean[] = new Array<boolean>(25).fill(false);
  for (let r = 0; r < 5; r++) {
    for (let c = 0; c < 3; c++) {
      const on = ((bits >>> (r * 3 + c)) & 1) === 1;
      cells[r * 5 + c] = on;
      cells[r * 5 + (4 - c)] = on;
    }
  }
  if (!cells.some(Boolean)) cells[12] = true;
  const h = pick(hue, GLYPH_HUE);
  const s = pick(hue >>> 8, GLYPH_SATURATION);
  const l = pick(hue >>> 16, GLYPH_LIGHTNESS);
  return { cells, colour: `hsl(${h} ${s}% ${l}%)` };
}
