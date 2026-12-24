/**
 * Lossless JSON decoding for API responses.
 *
 * The servers serialize 64-bit identifiers (ACME order IDs are random
 * uint64s, account IDs take 64 bits of a hash) as JSON numbers. JSON.parse,
 * and so Response.json(), turns every number into an IEEE double, which
 * holds integers exactly only up to Number.MAX_SAFE_INTEGER (2^53 - 1):
 * 9007199254740993 decodes as 9007199254740992, and a detail URL built from
 * it names an order that does not exist.
 *
 * parseJSONLossless keeps every integer literal a double cannot hold exactly
 * as its decimal string, and decodes everything else as JSON.parse does.
 * Callers treat such an identifier as opaque text (String(id) is the same
 * either way), which is all the GUI ever does with one.
 *
 * This module has no imports so it runs under node --test as is.
 */

/** A 64-bit identifier: a number when it fits a double exactly, else its decimal text. */
export type WideId = number | string;

/**
 * parseJSONLossless parses text as JSON, decoding each integer literal
 * outside Number's safe range as a string holding its exact digits.
 */
export function parseJSONLossless(text: string): unknown {
  return JSON.parse(quoteUnsafeIntegers(text));
}

/**
 * quoteUnsafeIntegers rewrites each integer literal of the JSON text that is
 * not a safe integer into a JSON string of the same digits. String contents,
 * fractions and exponents are left untouched.
 */
export function quoteUnsafeIntegers(text: string): string {
  let out = '';
  let last = 0;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text.charCodeAt(i);
    if (c === 0x22 /* " */) {
      // Skip the whole string literal, escapes included.
      i++;
      while (i < n) {
        const s = text.charCodeAt(i);
        if (s === 0x5c /* \ */) {
          i += 2;
          continue;
        }
        i++;
        if (s === 0x22) break;
      }
      continue;
    }
    if (c === 0x2d /* - */ || (c >= 0x30 && c <= 0x39)) {
      const start = i;
      i++;
      while (i < n && isNumberChar(text.charCodeAt(i))) i++;
      const token = text.slice(start, i);
      if (/^-?\d+$/.test(token) && !Number.isSafeInteger(Number(token))) {
        out += text.slice(last, start) + '"' + token + '"';
        last = i;
      }
      continue;
    }
    i++;
  }
  return last === 0 ? text : out + text.slice(last);
}

function isNumberChar(c: number): boolean {
  return (
    (c >= 0x30 && c <= 0x39) ||
    c === 0x2e /* . */ ||
    c === 0x65 /* e */ ||
    c === 0x45 /* E */ ||
    c === 0x2b /* + */ ||
    c === 0x2d /* - */
  );
}
