// A JSON reader that does not lose 64-bit integers. The wire carries int64 as bare JSON numbers, and
// `JSON.parse` turns one above 2^53 into a different number rather than an error.

/**
 * A parsed JSON value. Integers become `bigint` above the safe range (2^53-1); exponent/decimal forms
 * become `bigint` only when the double would actually have lost the value. So `bigint` marks "a double
 * cannot be trusted to hold this", conservatively for the bare-integer form the int64 wire uses (a rare
 * exactly-representable value past the boundary is promoted too) and precisely for the rest.
 */
export type JsonValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE = -MAX_SAFE;

/**
 * Digit budget for exact (bigint) handling. An int64 is at most 20 characters with its sign, so this is
 * generous by half; past it a value is not something to hold precisely and the double is used instead.
 * The cap is what keeps a hostile 1 MB number from forcing a megabyte-wide `BigInt`.
 */
const MAX_EXACT_DIGITS = 40;

/**
 * Nesting limit, so a deeply nested body fails as the documented `SyntaxError` rather than as a
 * `RangeError: Maximum call stack size exceeded` from this recursive-descent parser. Measured: the
 * stack gives out around 4,700 levels, and `pbliteParse` has no catch, so without this a hostile
 * `"[".repeat(5000)` escapes the codec as an error no caller is looking for. Real bodies nest single
 * digits deep.
 */
const MAX_DEPTH = 512;

/**
 * Parse JSON, promoting integers to `bigint` only when they exceed the safe range.
 *
 * Below that boundary the output is identical to `JSON.parse`, which matters: callers should not have to
 * handle `bigint` for ordinary small numbers, and tests comparing against `JSON.parse` stay meaningful.
 *
 * Throws `SyntaxError` on malformed input, with the byte offset.
 */
export function parseLossless(text: string): JsonValue {
  const parser = new Parser(text);
  parser.skipWhitespace();
  const value = parser.parseValue();
  parser.skipWhitespace();
  if (!parser.atEnd()) parser.fail("unexpected trailing content");
  return value;
}

class Parser {
  private i = 0;
  private depth = 0;
  constructor(private readonly src: string) {}

  /** Enter a nested container, refusing to recurse past the point the stack gives out. */
  private enter(): void {
    if (++this.depth > MAX_DEPTH) this.fail(`nesting deeper than ${MAX_DEPTH}`);
  }

  atEnd(): boolean {
    return this.i >= this.src.length;
  }

  fail(msg: string): never {
    throw new SyntaxError(`json: ${msg} at index ${this.i}`);
  }

  skipWhitespace(): void {
    while (this.i < this.src.length) {
      const c = this.src.charCodeAt(this.i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) this.i++;
      else break;
    }
  }

  parseValue(): JsonValue {
    const c = this.src[this.i];
    if (c === undefined) this.fail("unexpected end of input");
    switch (c) {
      case "{":
        return this.parseObject();
      case "[":
        return this.parseArray();
      case '"':
        return this.parseString();
      case "t":
      case "f":
        return this.parseBool();
      case "n":
        return this.parseNull();
      default:
        return this.parseNumber();
    }
  }

  private parseObject(): { [key: string]: JsonValue } {
    this.enter();
    this.i++;
    const obj: { [key: string]: JsonValue } = {};
    this.skipWhitespace();
    if (this.src[this.i] === "}") {
      this.i++;
      this.depth--;
      return obj;
    }
    for (;;) {
      this.skipWhitespace();
      if (this.src[this.i] !== '"') this.fail("expected object key");
      const key = this.parseString();
      this.skipWhitespace();
      if (this.src[this.i] !== ":") this.fail("expected ':'");
      this.i++;
      this.skipWhitespace();
      const value = this.parseValue();
      if (key === "__proto__") {
        // Bracket assignment to "__proto__" runs Object.prototype's setter and sets the object's
        // PROTOTYPE instead of storing the value: the key's whole subtree silently vanishes (and the
        // prototype is polluted). `defineProperty` stores it as an ordinary own property, which is what
        // the wire encoded and what every `Object.entries` walk downstream then sees.
        Object.defineProperty(obj, key, { value, writable: true, enumerable: true, configurable: true });
      } else {
        obj[key] = value;
      }
      this.skipWhitespace();
      const sep = this.src[this.i];
      if (sep === ",") {
        this.i++;
        continue;
      }
      if (sep === "}") {
        this.i++;
        this.depth--;
        return obj;
      }
      this.fail("expected ',' or '}'");
    }
  }

  private parseArray(): JsonValue[] {
    this.enter();
    this.i++;
    const arr: JsonValue[] = [];
    this.skipWhitespace();
    if (this.src[this.i] === "]") {
      this.i++;
      this.depth--;
      return arr;
    }
    for (;;) {
      this.skipWhitespace();
      arr.push(this.parseValue());
      this.skipWhitespace();
      const sep = this.src[this.i];
      if (sep === ",") {
        this.i++;
        continue;
      }
      if (sep === "]") {
        this.i++;
        this.depth--;
        return arr;
      }
      this.fail("expected ',' or ']'");
    }
  }

  private parseString(): string {
    this.i++;
    let out = "";
    for (;;) {
      const c = this.src[this.i];
      if (c === undefined) this.fail("unterminated string");
      if (c === '"') {
        this.i++;
        return out;
      }
      if (c === "\\") {
        this.i++;
        const esc = this.src[this.i];
        switch (esc) {
          case '"':
          case "\\":
          case "/":
            out += esc;
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const hex = this.src.slice(this.i + 1, this.i + 5);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) this.fail("bad \\u escape");
            // Surrogate pairs are left as separate code units, which is what the input encoded. Joining
            // them here would change the string the wire carried.
            out += String.fromCharCode(parseInt(hex, 16));
            this.i += 4;
            break;
          }
          default:
            this.fail("bad escape");
        }
        this.i++;
        continue;
      }
      // RFC 8259 forbids an unescaped U+0000..U+001F inside a string, and `JSON.parse` refuses one. This
      // module promises to differ from `JSON.parse` on precision alone, and the number grammar above is
      // strict for exactly this reason — accepting a raw newline or NUL here while rejecting `1e` would
      // be strict about values and lenient about the framing that delimits them.
      if (c.charCodeAt(0) < 0x20) this.fail("unescaped control character in string");
      out += c;
      this.i++;
    }
  }

  private parseBool(): boolean {
    if (this.src.startsWith("true", this.i)) {
      this.i += 4;
      return true;
    }
    if (this.src.startsWith("false", this.i)) {
      this.i += 5;
      return false;
    }
    this.fail("invalid literal");
  }

  private parseNull(): null {
    if (this.src.startsWith("null", this.i)) {
      this.i += 4;
      return null;
    }
    this.fail("invalid literal");
  }

  private parseNumber(): number | bigint {
    const start = this.i;
    const digits = (): void => {
      while (this.i < this.src.length && this.src[this.i]! >= "0" && this.src[this.i]! <= "9") this.i++;
    };
    if (this.src[this.i] === "-") this.i++;
    digits();

    let isInteger = true;
    if (this.src[this.i] === ".") {
      isInteger = false;
      this.i++;
      digits();
    }
    if (this.src[this.i] === "e" || this.src[this.i] === "E") {
      isInteger = false;
      this.i++;
      if (this.src[this.i] === "+" || this.src[this.i] === "-") this.i++;
      digits();
    }

    const token = this.src.slice(start, this.i);
    // Validate the exact JSON grammar (RFC 8259), which the scan above is deliberately loose about:
    // no leading zeros, a fraction needs a digit, an exponent needs a digit. Without this, `1e` scans
    // to a token that `Number` turns into a SILENT NaN, and `007` / `.5` / `1.` — all rejected by
    // `JSON.parse` — would be accepted and coerced. The wire never sends these; a peer that does is
    // malformed and is refused rather than reinterpreted.
    if (!/^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?$/.test(token)) this.fail("invalid number");

    if (!isInteger) {
      // A decimal or exponent token. Promote to bigint ONLY when a double genuinely loses the value:
      // the token must denote an exact integer, that integer must be outside the safe range, AND the
      // double round-trip must fail to reproduce it. The canonical case is `9007199254740993e0`, which
      // `Number` rounds down by one.
      //
      // That last test is load-bearing. Without it, values a double holds EXACTLY — `1e21`, which is
      // what `JSON.stringify` emits for 10^21, and every larger power of ten with a small mantissa —
      // were promoted purely for being written in exponent form. That breaks this module's contract
      // ("bigint appears only where a double would have lost precision") and silently flips a caller's
      // arithmetic from number to bigint, where `value + 1` throws.
      const exact = exactIntegerValue(token);
      if (exact !== null && (exact > MAX_SAFE || exact < MIN_SAFE)) {
        const asDouble = Number(token);
        if (!Number.isFinite(asDouble) || !Number.isInteger(asDouble) || BigInt(asDouble) !== exact) {
          return exact;
        }
      }
      return Number(token);
    }

    // Past this many digits the value cannot be an int64 — the only thing this module must hold exactly
    // — and `BigInt` over a hostile million-digit token costs ~100 ms and hundreds of KB. Fall back to
    // the double, which is what `JSON.parse` yields for such a token anyway, so nothing diverges.
    if (token.length > MAX_EXACT_DIGITS) return Number(token);

    // Bare-integer form: promote on the safe-range boundary, conservatively. This is looser than the
    // exponent path's promote-only-on-actual-loss (an even integer past 2^53 is exactly representable
    // yet still becomes bigint here), and that is deliberate — the int64 wire uses this form, a bigint
    // over it is always safe, and the simple boundary is the predictable rule for it. The exponent form,
    // which the wire does not use for int64, gets the precise rule so it does not promote an ordinary
    // float like `1e21`.
    const big = BigInt(token);
    // `BigInt("-0")` is `0n` and `Number(0n)` is `+0`, so routing zero through the bigint would drop the
    // sign that `JSON.parse` keeps. The fractional path above already preserves it; this makes the
    // integer path agree rather than being the one place `-0` becomes `+0`.
    if (big === 0n) return Number(token);
    return big > MAX_SAFE || big < MIN_SAFE ? big : Number(big);
  }
}

/**
 * The exact integer a decimal/exponent token denotes, or null when it is fractional.
 *
 * Bounded on purpose: no int64 — the only value this module must preserve exactly — exceeds 19 digits,
 * so a token whose integer magnitude runs past ~40 digits is not something to hold precisely, and an
 * unbounded `10n ** exp` would let `1e999999999` allocate a ruinous bigint. Past the bound it returns
 * null and the caller falls back to `Number`.
 */
function exactIntegerValue(token: string): bigint | null {
  const m = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(token);
  if (m === null) return null;
  const negative = m[1] === "-";
  const digits = m[2]! + (m[3] ?? "");
  const scale = Number(m[4] ?? "0") - (m[3]?.length ?? 0); // net power of ten applied to `digits`
  if (digits.length + Math.max(scale, 0) > 40) return null;
  let value: bigint;
  if (scale >= 0) {
    value = BigInt(digits) * 10n ** BigInt(scale);
  } else {
    const drop = -scale;
    // Fractional unless every digit the negative scale discards is a zero (e.g. "100e-2" = 1).
    if (drop >= digits.length || /[^0]/.test(digits.slice(digits.length - drop))) {
      if (drop >= digits.length && !/[^0]/.test(digits)) value = 0n;
      else return null;
    } else {
      value = BigInt(digits.slice(0, digits.length - drop));
    }
  }
  return negative ? -value : value;
}
