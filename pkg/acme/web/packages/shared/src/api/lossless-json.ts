/**
 * Lossless JSON decoding of 64-bit identifiers in API responses.
 *
 * The servers serialize 64-bit identifiers (ACME order IDs are random
 * uint64s, account IDs take 64 bits of a hash) as JSON numbers. JSON.parse,
 * and so Response.json(), turns every number into an IEEE double, which
 * holds integers exactly only up to Number.MAX_SAFE_INTEGER (2^53 - 1):
 * 9007199254740993 decodes as 9007199254740992, and a detail URL built from
 * it names an order that does not exist.
 *
 * parseJSONLossless decodes the value of each object member a caller names
 * (the order API's "id" and "account_id") as its decimal string when it is
 * an integer a double cannot hold exactly, and everything else as JSON.parse
 * does: no other field of any response changes type. Callers treat such an
 * identifier as opaque text (String(id) is the same either way), which is
 * all the GUI ever does with one.
 *
 * The text is validated by JSON.parse before anything is rewritten, so a
 * malformed response (a number with a leading zero, an unquoted key) stays
 * a parse error.
 *
 * This module has no imports so it runs under node --test as is.
 */

/** A 64-bit identifier: a number when it fits a double exactly, else its decimal text. */
export type WideId = number | string;

/**
 * parseJSONLossless parses text as JSON, decoding each integer value of a
 * member named in wideKeys that lies outside Number's safe range as a string
 * holding its exact digits. It throws a SyntaxError for any text JSON.parse
 * refuses.
 */
export function parseJSONLossless(text: string, wideKeys: Iterable<string>): unknown {
  const plain = JSON.parse(text);
  const quoted = quoteUnsafeIntegers(text, wideKeys);
  return quoted === text ? plain : JSON.parse(quoted);
}

/**
 * quoteUnsafeIntegers rewrites each integer literal of the (valid) JSON text
 * that is the value of a member named in wideKeys and is not a safe integer
 * into a JSON string of the same digits. String contents, other members,
 * array elements, fractions and exponents are left untouched. Validate the
 * text with JSON.parse first: on malformed text the result is unspecified.
 */
export function quoteUnsafeIntegers(text: string, wideKeys: Iterable<string>): string {
  const keys = new Set(wideKeys);
  let out = '';
  let last = 0;
  let i = 0;
  // The name of the member whose value comes next: set by a string followed
  // by ':', cleared by any other token.
  let member: string | null = null;
  const n = text.length;
  while (i < n) {
    const c = text.charCodeAt(i);
    if (isSpace(c)) {
      i++;
      continue;
    }
    if (c === 0x22 /* " */) {
      // The whole string literal, escapes included.
      const start = i;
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
      let j = i;
      while (j < n && isSpace(text.charCodeAt(j))) j++;
      member = j < n && text.charCodeAt(j) === 0x3a /* : */ ? (JSON.parse(text.slice(start, i)) as string) : null;
      if (member !== null) i = j + 1;
      continue;
    }
    if (c === 0x2d /* - */ || (c >= 0x30 && c <= 0x39)) {
      const start = i;
      i++;
      while (i < n && isNumberChar(text.charCodeAt(i))) i++;
      const token = text.slice(start, i);
      if (member !== null && keys.has(member) && /^-?\d+$/.test(token) && !Number.isSafeInteger(Number(token))) {
        out += text.slice(last, start) + '"' + token + '"';
        last = i;
      }
      member = null;
      continue;
    }
    member = null;
    i++;
  }
  return last === 0 ? text : out + text.slice(last);
}

function isSpace(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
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
