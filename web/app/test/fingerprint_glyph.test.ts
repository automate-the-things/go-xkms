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

import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/svelte";
import { glyph, GLYPH_COLOURS } from "../src/lib/glyph.ts";
import FingerprintGlyph from "../src/components/FingerprintGlyph.svelte";

describe("glyph", () => {
  it("is deterministic: the same fingerprint gives the same pattern and colour", () => {
    const a = glyph("SHA256:3f9a0c11d2e4b5f6");
    const b = glyph("SHA256:3f9a0c11d2e4b5f6");
    expect(a).toEqual(b);
    expect(a.cells).toHaveLength(25);
    expect(GLYPH_COLOURS).toContain(a.colour);
  });

  it("differs for different fingerprints", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const g = glyph(`key-${i}`);
      seen.add(g.cells.map((c) => (c ? "1" : "0")).join(""));
    }
    expect(seen.size).toBeGreaterThan(45);
    expect(glyph("a").cells).not.toEqual(glyph("b").cells);
  });

  it("mirrors each row and never draws an empty square", () => {
    for (const fp of ["", "x", "key-7", "SHA256:00"]) {
      const { cells } = glyph(fp);
      for (let r = 0; r < 5; r++) {
        expect(cells[r * 5 + 0]).toBe(cells[r * 5 + 4]);
        expect(cells[r * 5 + 1]).toBe(cells[r * 5 + 3]);
      }
      expect(cells.some(Boolean)).toBe(true);
    }
  });

  it("only uses palette colours", () => {
    for (const c of GLYPH_COLOURS) expect(c).toMatch(/^var\(--xkms-[a-z]+\)$/);
  });
});

describe("FingerprintGlyph", () => {
  it("labels the image with the fingerprint and draws the set cells", () => {
    const { container } = render(FingerprintGlyph, { props: { fingerprint: "key-7" } });
    const img = screen.getByRole("img", { name: "Fingerprint key-7" });
    expect(img).toBeInTheDocument();
    expect(container.querySelectorAll("rect")).toHaveLength(glyph("key-7").cells.filter(Boolean).length);
  });
});
