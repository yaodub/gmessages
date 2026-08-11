// Each test names a wire fact the codec has to get right, so it would fail if the fact were wrong rather
// than merely if the code changed.

import { describe, expect, test } from "vitest";
import { create } from "@bufbuild/protobuf";
import { pbliteDecode, pbliteEncode, pbliteParse, pbliteSerialize } from "../src/codec/pblite.js";
import {
  HeaderSchema,
  M_HTcSchema,
  M_QgbSchema,
  M_TrSchema,
  M_nsaSchema,
  TachyonEnvelopeSchema,
} from "../src/protocol/gen/bugle_pb.js";
import { SendMessageRequestSchema } from "../src/protocol/gen/relay_pb.js";

describe("scalars", () => {
  test("bool encodes as 1, never the literal true", () => {
    // `M_Tr` is 33 bool fields, so setting f1 alone must give exactly [1] and nothing else.
    const encoded = pbliteEncode(create(M_TrSchema, { f1: true }), M_TrSchema);
    expect(encoded).toEqual([1]);
    expect(JSON.stringify(encoded)).toBe("[1]");
  });

  test("bool decodes from 1 and also from true", () => {
    // A peer sending the literal is not worth rejecting a whole message over.
    expect(pbliteDecode([1], M_TrSchema).f1).toBe(true);
    expect(pbliteDecode([true], M_TrSchema).f1).toBe(true);
  });

  test("the array stops at the highest SET field, not the descriptor's highest", () => {
    // Padding to the descriptor would make every message differ from the server's encoding.
    expect(pbliteEncode(create(M_TrSchema, { f1: true }), M_TrSchema)).toHaveLength(1);
  });

  test("interior gaps become null; trailing gaps disappear", () => {
    const sparse = create(M_TrSchema);
    (sparse as unknown as Record<string, unknown>).f3 = true;
    expect(pbliteEncode(sparse, M_TrSchema)).toEqual([null, null, 1]);
  });

  test("bytes are standard-alphabet base64 and round-trip", () => {
    // 0xfa 0xff exercises the `+` and `/` characters, which base64url would have encoded differently.
    const bytes = new Uint8Array([1, 2, 250, 255]);
    const encoded = pbliteEncode(create(M_nsaSchema, { f1: bytes }), M_nsaSchema);
    expect(encoded[0]).toBe("AQL6/w==");
    expect(pbliteDecode(encoded, M_nsaSchema).f1).toEqual(bytes);
  });
});

describe("64-bit fields", () => {
  test("small int64 rides as a number, large as a decimal string", () => {
    expect(pbliteEncode(create(M_QgbSchema, { f1: 42n }), M_QgbSchema)[0]).toBe(42);
    expect(pbliteEncode(create(M_QgbSchema, { f1: 1234567890123456789n }), M_QgbSchema)[0]).toBe(
      "1234567890123456789",
    );
  });

  test("a large int64 survives a full serialize and parse cycle exactly", () => {
    const id = 9007199254740993671n;
    const body = pbliteSerialize(create(M_HTcSchema, { f3: id }), M_HTcSchema);
    expect(pbliteParse(body, M_HTcSchema).f3).toBe(id);
  });

  test("a 64-bit value arriving as a bare JSON number is not corrupted", () => {
    // What a naive peer emits. Routed through a double it loses its low digits; this must not.
    const body = "[null,null,9007199254740993671,null]";
    expect(String(JSON.parse(body)[2])).not.toBe("9007199254740993671");
    expect(pbliteParse(body, M_HTcSchema).f3).toBe(9007199254740993671n);
  });

  test("the decoder accepts a 64-bit value as either a number or a string", () => {
    expect(pbliteDecode([42], M_QgbSchema).f1).toBe(42n);
    expect(pbliteDecode(["1234567890123456789"], M_QgbSchema).f1).toBe(1234567890123456789n);
  });
});

describe("structure", () => {
  test("repeated scalars round-trip", () => {
    const encoded = pbliteEncode(create(M_QgbSchema, { f1: 7n, f2: ["a", "b", "c"] }), M_QgbSchema);
    expect(encoded).toEqual([7, ["a", "b", "c"]]);
    expect(pbliteDecode(encoded, M_QgbSchema).f2).toEqual(["a", "b", "c"]);
  });

  test("nested messages become nested arrays and round-trip", () => {
    const msg = create(SendMessageRequestSchema, {
      message: create(TachyonEnvelopeSchema, {}),
      header: create(HeaderSchema, {}),
    });
    const encoded = pbliteEncode(msg, SendMessageRequestSchema);
    expect(encoded).toEqual([null, [], []]);
    const decoded = pbliteDecode(encoded, SendMessageRequestSchema);
    expect(decoded.message).toBeDefined();
    expect(decoded.header).toBeDefined();
  });

  test("an unset field decodes to the proto default", () => {
    const decoded = pbliteDecode([null], M_QgbSchema);
    expect(decoded.f1).toBe(0n);
    expect(decoded.f2).toEqual([]);
  });

  test("a body that is not a JSON array is rejected", () => {
    expect(() => pbliteParse('{"not":"an array"}', M_QgbSchema)).toThrow();
  });

  test("an out-of-range slot is ignored rather than throwing", () => {
    // A server that adds a field must not break an older client.
    expect(() => pbliteDecode([7, [], null, "unknown-future-field"], M_QgbSchema)).not.toThrow();
  });
});
