import { describe, expect, test } from "vitest";
import { parseLossless } from "../src/codec/json.js";

describe("agreement with JSON.parse below the safe boundary", () => {
  test("ordinary values come back identical, so callers never see a surprise bigint", () => {
    for (const text of [
      "null",
      "true",
      "false",
      "0",
      "-1",
      "3.5",
      "1e3",
      '"hi"',
      "[]",
      "{}",
      '[1,2,{"a":[true,null]}]',
      '{"a":{"b":{"c":1}}}',
    ]) {
      expect(parseLossless(text), text).toEqual(JSON.parse(text));
    }
  });

  test("whitespace anywhere is accepted", () => {
    expect(parseLossless(' \n\t{ "a" : [ 1 , 2 ] } \r\n')).toEqual({ a: [1, 2] });
  });
});

describe("64-bit integers survive", () => {
  test("a value past the safe boundary becomes bigint rather than a wrong number", () => {
    // The whole reason this module exists. The comparison has to be against the STRING: writing the
    // expected number as a literal is impossible, because the literal itself rounds to...992. That is
    // the hazard in miniature.
    const text = "9007199254740993";
    expect(parseLossless(text)).toBe(9007199254740993n);
    expect(String(parseLossless(text))).toBe(text);
    expect(String(JSON.parse(text))).not.toBe(text);
  });

  test("a microsecond timestamp round-trips exactly", () => {
    expect(parseLossless("1785987929055000")).toBe(1785987929055000);
    expect(parseLossless("18446744073709551615")).toBe(18446744073709551615n);
  });

  test("the boundary itself stays a number, one past it does not", () => {
    expect(parseLossless(String(Number.MAX_SAFE_INTEGER))).toBe(Number.MAX_SAFE_INTEGER);
    expect(typeof parseLossless(String(Number.MAX_SAFE_INTEGER))).toBe("number");
    expect(typeof parseLossless("9007199254740992")).toBe("bigint");
  });

  test("negatives cross the boundary the same way", () => {
    expect(typeof parseLossless(String(-Number.MAX_SAFE_INTEGER))).toBe("number");
    expect(parseLossless("-9007199254740993")).toBe(-9007199254740993n);
  });

  test("a float is never promoted, however large", () => {
    // Only INTEGERS are at risk of silent truncation; a float was already lossy by construction.
    expect(typeof parseLossless("9007199254740993.5")).toBe("number");
    expect(typeof parseLossless("1e400")).toBe("number");
  });
});

describe("strings", () => {
  test("escapes decode", () => {
    expect(parseLossless('"a\\"b\\\\c\\/d\\be\\ff\\ng\\rh\\ti"')).toBe('a"b\\c/d\be\ff\ng\rhti'.replace("ti", "\ti"));
  });

  test("a \\u escape decodes to its code unit", () => {
    expect(parseLossless('"\\u0041\\u00e9"')).toBe("Aé");
  });

  test("emoji survive as the code units the input carried", () => {
    // A surrogate pair is left as two units rather than recombined: the wire encoded it that way.
    expect(parseLossless('"\\ud83d\\ude02"')).toBe("😂");
    expect(parseLossless('"😂"')).toBe("😂");
  });
});

describe("malformed input fails loudly, with an offset", () => {
  test("every kind of break throws SyntaxError", () => {
    for (const bad of [
      "",
      "{",
      "[",
      '{"a"}',
      '{"a":}',
      "[1,]",
      "[1 2]",
      '{"a":1,}',
      '"unterminated',
      '"\\q"',
      '"\\u12"',
      "tru",
      "nul",
      "-",
      "01x",
      "{} extra",
    ]) {
      expect(() => parseLossless(bad), JSON.stringify(bad)).toThrow(SyntaxError);
    }
  });

  test("the message names the position, so a long body is debuggable", () => {
    expect(() => parseLossless('{"a":1,"b":]}')).toThrow(/at index 11/);
  });

  test("trailing content is rejected rather than ignored", () => {
    // Silently accepting the first value would hide a framing bug upstream.
    expect(() => parseLossless("[1][2]")).toThrow(/trailing/);
  });
});

describe("the promotion rule is about lost precision, not notation", () => {
  test("-0 keeps its sign, as JSON.parse does", () => {
    // `BigInt("-0")` is `0n` and `Number(0n)` is `+0`, so the integer path was the one place the sign
    // was dropped while the fractional path kept it.
    expect(Object.is(parseLossless("-0"), -0)).toBe(true);
    expect(Object.is(parseLossless("-0"), JSON.parse("-0"))).toBe(true);
  });

  test("an exponent-form value a double holds EXACTLY stays a number", () => {
    // `JSON.stringify` emits exponent form for anything >= 1e21, so these are ordinary wire values.
    // Promoting them for their notation alone would flip a caller's arithmetic to bigint for no gain.
    for (const token of ["1e21", "1.0e19", "1e5", "0e0"]) {
      expect(typeof parseLossless(token), token).toBe("number");
    }
  });

  test("an exponent-form value a double LOSES becomes a bigint", () => {
    // The case the rule exists for: `Number("9007199254740993e0")` rounds down by one.
    expect(parseLossless("9007199254740993e0")).toBe(9007199254740993n);
    // Past the exact-digit budget the double stands, so a float stays a float however large.
    expect(typeof parseLossless("1e400")).toBe("number");
  });

  test("a hostile million-digit integer does not force a million-digit bigint", () => {
    expect(typeof parseLossless(`1${"0".repeat(1_000_000)}`)).toBe("number");
  });
});

describe("the framing is as strict as the numbers", () => {
  test("an unescaped control character in a string is refused, as JSON.parse refuses it", () => {
    const raw = (code: number): string => `"a${String.fromCharCode(code)}b"`;
    for (const code of [0x00, 0x09, 0x0a, 0x1f]) {
      expect(() => parseLossless(raw(code)), `U+${code.toString(16)}`).toThrow(SyntaxError);
    }
    // The ESCAPED form is still accepted and still decodes to the control character.
    expect(parseLossless('"a\\nb"')).toBe(`a${String.fromCharCode(0x0a)}b`);
  });

  test("deep nesting fails as a SyntaxError, not a RangeError from the stack", () => {
    // `pbliteParse` has no catch, so a stack overflow here would escape the codec as an error type no
    // caller is looking for.
    expect(() => parseLossless(`${"[".repeat(5000)}${"]".repeat(5000)}`)).toThrow(SyntaxError);
  });
});
