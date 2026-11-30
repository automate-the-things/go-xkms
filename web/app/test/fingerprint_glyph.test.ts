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
import { glyph } from "../src/lib/glyph.ts";
import FingerprintGlyph from "../src/components/FingerprintGlyph.svelte";

describe("glyph", () => {
  it("is deterministic: the same fingerprint gives the same pattern and colour", () => {
    const a = glyph("SHA256:3f9a0c11d2e4b5f6");
    const b = glyph("SHA256:3f9a0c11d2e4b5f6");
    expect(a).toEqual(b);
    expect(a.cells).toHaveLength(25);
    expect(a.colour).toMatch(/^hsl\(\d+ \d+% \d+%\)$/);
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

  it("only uses colours from the glyph bounds", () => {
    for (const fp of ["", "x", "key-7", "SHA256:00"]) expect(glyph(fp).colour).toMatch(/^hsl\(\d+ \d+% \d+%\)$/);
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

describe("glyph colour", () => {
  const stateColours = [/verdigris/i, /ochre/i, /wax/i, /#1F6F63/i, /#9C7A2E/i, /#A23B2C/i];
  const ids = Array.from({ length: 200 }, (_, i) => `key-${i}`);

  it("never uses a state colour", () => {
    for (const id of ids) {
      const { colour } = glyph(id);
      for (const s of stateColours) expect(colour, id).not.toMatch(s);
    }
    const { container } = render(FingerprintGlyph, { props: { fingerprint: "key-7" } });
    for (const rect of container.querySelectorAll("rect")) {
      for (const s of stateColours) expect(rect.getAttribute("fill") ?? "").not.toMatch(s);
    }
  });

  it("is an ink-tinted grey in a neutral hue range derived from the key id", () => {
    const seen = new Set<string>();
    for (const id of ids) {
      const { colour } = glyph(id);
      const m = /^hsl\((\d+) (\d+)% (\d+)%\)$/.exec(colour);
      expect(m, colour).not.toBeNull();
      const [h, s, l] = [Number(m?.[1]), Number(m?.[2]), Number(m?.[3])];
      expect(h).toBeGreaterThanOrEqual(190);
      expect(h).toBeLessThanOrEqual(250);
      expect(s).toBeLessThanOrEqual(25);
      expect(l).toBeGreaterThanOrEqual(40);
      expect(l).toBeLessThanOrEqual(60);
      seen.add(colour);
    }
    expect(seen.size).toBeGreaterThan(10);
    expect(glyph("key-1").colour).toBe(glyph("key-1").colour);
  });
});
