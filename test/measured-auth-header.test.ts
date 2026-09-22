// Pins the auth header's measured shape, and the correction / forced: field 7 is a
// SUBMESSAGE, not bytes.
//
// The four field numbers were established by marshalling a request the live relay accepted
// (2026-08-04) and are also recoverable from the bundle's setters over `_.$y` (the bundle).
// What binary protobuf cannot show is that field 7 is a submessage: bytes and a submessage are the
// same length-delimited wire type there. pblite is where they diverge — a bytes field serializes to
// a base64 STRING, a submessage to a nested ARRAY — and the live relay proved the distinction load
// bearing: an empty config version is HTTP 501 UNIMPLEMENTED, a populated one is HTTP 200.
//
// So this suite checks two wires. The binary walker pins the field NUMBERS offline (a silent
// renumbering during regeneration fails here, not at connect time). The pblite differential pins the
// SHAPE against Google's own client — and builds the expected side INDEPENDENTLY, through Google's
// `LRa` class and its own `_.lo`/`_.ko` setters, never from this proto or a hand-written array. That
// independence is the whole point: the defect this fixes rode past a 30,218-slot differential
// precisely because that test built Google's side empty too, so both sides agreed on a shape the
// relay rejects ("An oracle must be INDEPENDENTLY constructed").
//
// The minified names in these comments (`_.$y`, `LRa`, `_.lo`, `_.ko`, `SRa`) are build 20260730's;
// the code reads each by role from oracle-symbols.ts, per build.

import { describe, expect, test } from "vitest";
import { create, toBinary } from "@bufbuild/protobuf";
import { AuthHeaderSchema, ConfigVersionSchema } from "../src/measured/gen/measured_pb.js";
import { pbliteEncode } from "../src/codec/pblite.js";
import { loadOracle } from "./js-oracle.js";
import { S } from "./oracle-symbols.js";

// The client version the header carries. The triple 2026/7/30 was observed on the live wire
//; the constants 4 and 6 are literal in the bundle at `_.ko(b, 7, 4)` and
// `_.ko(b, 9, 6)` (the bundle). Fed to BOTH encoders below — shared input, independent paths.
const VERSION = { f3: 2026, f4: 7, f5: 30, f7: 4, f9: 6 } as const;

/** Read field numbers and wire types off encoded bytes. Deliberately independent of the schema. */
function fieldsOf(bytes: Uint8Array): Array<{ field: number; wire: number; len?: number }> {
  const out: Array<{ field: number; wire: number; len?: number }> = [];
  let i = 0;
  const varint = () => {
    let r = 0, shift = 0;
    for (;;) {
      const b = bytes[i++]!;
      r |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return r;
      shift += 7;
    }
  };
  while (i < bytes.length) {
    const tag = varint();
    const field = tag >>> 3, wire = tag & 7;
    if (wire === 2) {
      const len = varint();
      i += len;
      out.push({ field, wire, len });
    } else if (wire === 0) {
      varint();
      out.push({ field, wire });
    } else break;
  }
  return out;
}

const sample = () =>
  create(AuthHeaderSchema, {
    requestId: "00000000-0000-4000-8000-000000000000",
    network: "GDitto",
    tachyonAuthToken: new Uint8Array(104).fill(7),
    configVersion: create(ConfigVersionSchema, VERSION),
  });

/**
 * The config version as Google's own client builds it: a real `clientInfo` (`LRa` in 20260730), its
 * five fields set through Google's own `setInt32` (fields 3/4/5) and `setEnum` (fields 7/9) setters,
 * then its own `toJSON()`. This is the expected side, constructed with nothing from this proto — the
 * check is whether the recovered descriptor reproduces the array Google's serializer emits from the
 * same values.
 */
function googleClientVersion(): unknown[] {
  const oracle = loadOracle();
  const ClientInfo = oracle.local<new () => { toJSON(): unknown[] }>(S.clientInfo);
  const setInt32 = oracle.get<(m: object, field: number, value: number) => void>(S.setInt32);
  const setEnum = oracle.get<(m: object, field: number, value: number) => void>(S.setEnum);
  const clientInfo = new ClientInfo();
  setInt32(clientInfo, 3, VERSION.f3);
  setInt32(clientInfo, 4, VERSION.f4);
  setInt32(clientInfo, 5, VERSION.f5);
  setEnum(clientInfo, 7, VERSION.f7);
  setEnum(clientInfo, 9, VERSION.f9);
  return clientInfo.toJSON();
}

describe("measured auth header — binary field numbers", () => {
  test("encodes exactly the four measured field numbers", () => {
    const fields = fieldsOf(toBinary(AuthHeaderSchema, sample())).map((f) => f.field);
    expect(fields.sort((a, b) => a - b)).toEqual([1, 3, 6, 7]);
  });

  test("the token is field 6 — its absence is what the relay rejects", () => {
    const token = fieldsOf(toBinary(AuthHeaderSchema, sample())).find((f) => f.field === 6);
    expect(token).toBeDefined();
    expect(token!.wire).toBe(2);
    expect(token!.len).toBe(104);
  });

  test("scalar field lengths match what the live relay accepted", () => {
    // 36-byte UUID, 6-byte network, 104-byte token. Field 7 is a submessage now, so its length is
    // its own encoding rather than the 11 opaque bytes the bytes declaration measured.
    const byField = new Map(fieldsOf(toBinary(AuthHeaderSchema, sample())).map((f) => [f.field, f]));
    expect(byField.get(1)!.len).toBe(36);
    expect(byField.get(3)!.len).toBe(6);
    expect(byField.get(6)!.len).toBe(104);
  });

  test("omitting the token omits field 6 entirely rather than sending an empty one", () => {
    // proto3 does not emit an empty bytes field. A header that silently drops the credential must be
    // distinguishable from one that sends a zero-length credential.
    const header = create(AuthHeaderSchema, { requestId: "x", network: "GDitto" });
    const fields = fieldsOf(toBinary(AuthHeaderSchema, header)).map((f) => f.field);
    expect(fields).not.toContain(6);
  });
});

describe("measured auth header — config version is a submessage on the pblite wire", () => {
  test("field 7 renders as a nested array, never a base64 string", () => {
    // The defect: `bytes` would have serialized to a base64 string here, a shape Google never
    // sends. `SRa = _.U(a, 7, b)` (the bundle) is the submessage setter, so it is a nested array.
    const field7 = pbliteEncode(sample(), AuthHeaderSchema)[6];
    expect(Array.isArray(field7)).toBe(true);
    expect(typeof field7).not.toBe("string");
  });

  test("matches Google's own client-info array, built through Google's own setters", () => {
    // The independent differential. Expected side is `googleClientVersion` — Google's `LRa` +
    // `_.lo`/`_.ko` + `toJSON()` — with nothing from this proto in it. If the descriptor put a field at
    // the wrong number, or rendered field 7 as bytes, the arrays would diverge here.
    const ours = pbliteEncode(sample(), AuthHeaderSchema)[6];
    expect(JSON.stringify(ours)).toBe(JSON.stringify(googleClientVersion()));
  });

  test("the version triple and the two constants land at their measured slots", () => {
    // Slots are field-number minus one. `_.lo` at 3/4/5 -> slots 2/3/4; `_.ko` at 7/9 -> slots 6/8;
    // slots 0/1/5/7 are holes. Observed live: [null,null,2026,7,30,null,4,null,6].
    const field7 = pbliteEncode(sample(), AuthHeaderSchema)[6] as unknown[];
    expect(field7[2]).toBe(VERSION.f3);
    expect(field7[3]).toBe(VERSION.f4);
    expect(field7[4]).toBe(VERSION.f5);
    expect(field7[6]).toBe(VERSION.f7);
    expect(field7[8]).toBe(VERSION.f9);
    expect(field7[0]).toBeNull();
    expect(field7[1]).toBeNull();
    expect(field7[5]).toBeNull();
    expect(field7[7]).toBeNull();
  });

  test("an empty config version is the exact shape the relay answered 501 to", () => {
    // The falsifier, pinned as a test: an all-default ConfigVersion encodes to `[]`, which the live
    // bisect got HTTP 501 UNIMPLEMENTED for. The populated array Google sends is not
    // `[]`, so a differential that built both sides empty would have agreed on a rejected shape — the
    // mistake this whole correction exists to undo. These two must never be equal.
    const empty = create(AuthHeaderSchema, {
      requestId: "x",
      network: "GDitto",
      tachyonAuthToken: new Uint8Array(104).fill(7),
      configVersion: create(ConfigVersionSchema, {}),
    });
    expect(pbliteEncode(empty, AuthHeaderSchema)[6]).toEqual([]);
    expect(JSON.stringify(googleClientVersion())).not.toBe("[]");
  });
});
