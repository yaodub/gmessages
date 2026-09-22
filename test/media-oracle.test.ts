// The media shapes, checked against Google's own binary serializer.
//
// Everything in the generated tree is already verified this way by descriptor-oracle.test.ts. The media
// shapes were not, because the recovery produced hollow stubs for them: `M_Dyc` and `M_yyc` kept one field
// each and `M_tyc` none, so their fields were read by hand.
//
// But the DESCRIPTORS are in the bundle regardless of what the recovery made of them. So the same oracle
// applies: plant one type-appropriate value in one slot, ask GOOGLE to serialize, and read the tag back.
// That replaces "the spec says field 2 is a message" with "Google's compiler emits field 2 as
// length-delimited", which is a different class of evidence.
//
// The second direction matters as much as the first: a field number the descriptor never declared must come
// back EMPTY. That is what catches a shape which invented a slot, and it is the check a hand transcription
// most needs.

import { describe, expect, test } from "vitest";
import { loadOracle } from "./js-oracle.js";
import { S } from "./oracle-symbols.js";

const VARINT = 0;
const DELIMITED = 2;

interface Tag {
  num: number;
  wt: number;
}

function readTags(b: Uint8Array): Tag[] {
  const out: Tag[] = [];
  let i = 0;
  const varint = (): number => {
    let shift = 0;
    let value = 0;
    for (;;) {
      const byte = b[i++];
      if (byte === undefined) return value;
      value += (byte & 0x7f) * 2 ** shift;
      if (!(byte & 0x80)) return value;
      shift += 7;
    }
  };
  while (i < b.length) {
    const tag = varint();
    const num = Math.floor(tag / 8);
    const wt = tag % 8;
    if (wt === VARINT) varint();
    else if (wt === DELIMITED) i += varint();
    else if (wt === 1) i += 8;
    else if (wt === 5) i += 4;
    else break;
    out.push({ num, wt });
  }
  return out;
}

const oracle = loadOracle();
const Base = oracle.get<new (a: unknown[]) => unknown>(S.messageBase);
const serializerFor = oracle.get<(d: unknown) => (m: unknown) => Uint8Array>(S.serializerFactory);

/**
 * Ask Google to serialize a message carrying one planted value at one field number.
 *
 * Probe values are FACTORIES for the reason the sibling oracle documents: Google's kernel stamps state onto
 * a nested array it serializes, so a shared literal comes back marked and every later probe using it emits
 * nothing — which looks exactly like a wrong recovery.
 */
function probe(descriptor: unknown, field: number, value: () => unknown): Tag[] {
  const backing: unknown[] = [];
  backing[field - 1] = value();
  return readTags(serializerFor(descriptor)(new Base(backing)));
}

/** The wire type Google emits for this field, or null when it emits nothing at all. */
function wireTypeOf(descriptor: unknown, field: number): number | null {
  for (const make of [() => 1, () => "s", () => [], () => [[]]]) {
    const tags = probe(descriptor, field, make);
    const hit = tags.find((t) => t.num === field);
    if (hit) return hit.wt;
  }
  return null;
}

/** A media descriptor, resolved as an export or as a module local. */
function descriptor(name: string): unknown {
  const direct = oracle.exports[name];
  if (direct !== undefined) return direct;
  return oracle.local(name);
}

describe("the media descriptors resolve in Google's own bundle", () => {
  test("StartMediaUploadRequest's descriptor is there", () => {
    // If this fails on a Google rebuild it means the minified name moved, not that the protocol changed.
    expect(descriptor(S.startMediaUpload)).toBeDefined();
  });
});

describe("StartMediaUploadRequest, against Google's serializer", () => {
  const d = descriptor(S.startMediaUpload);

  test("field 1 is a VARINT, which is the bug that cost the most", () => {
    // this library first wrote the device's field 1 as a string because pblite tolerates it. Google's compiler
    // settles the wire type without needing a live 400 to discover it.
    expect(wireTypeOf(d, 1)).toBe(VARINT);
  });

  test("fields 2 and 3 are length-delimited, as the auth header and device submessages", () => {
    expect(wireTypeOf(d, 2)).toBe(DELIMITED);
    expect(wireTypeOf(d, 3)).toBe(DELIMITED);
  });

  test("a field this library does NOT send is still declared, so omitting it is a choice", () => {
    // Arms 4 and 5 of the oneof, and field 6. The spec records them as `could not determine`, and this library omits
    // them. This asserts they exist — so their absence is deliberate rather than an unnoticed gap.
    for (const f of [4, 5]) expect(wireTypeOf(d, f), `field ${f}`).toBe(DELIMITED);
  });

  test("a field number the descriptor never declared emits NOTHING", () => {
    // The direction that catches an invented slot. 99 is not in any recovery of this message.
    expect(wireTypeOf(d, 99)).toBeNull();
  });
});

describe("this library's measured media shapes agree with the bundle field for field", () => {
  /**
   * The claim under test: for every field this library writes, Google's compiler emits the same wire class. A
   * mismatch here means this library is sending something the real client cannot, which is the failure that produced
   * an empty-bodied HTTP 400 and no explanation.
   */
  const CLAIMS: [string, string, [number, number][]][] = [
    // descriptor, label, [field, expected wire type]
    [S.startMediaUpload, "StartMediaUploadRequest", [[1, VARINT], [2, DELIMITED], [3, DELIMITED]]],
    [S.mediaInfo, "MediaInfo", [[1, DELIMITED], [2, VARINT]]],
    [S.uploadMediaResponse, "UploadMediaResponse", [[1, DELIMITED]]],
  ];

  for (const [symbol, label, fields] of CLAIMS) {
    test(`${label} (${symbol})`, () => {
      const d = descriptor(symbol);
      expect(d, `${symbol} did not resolve`).toBeDefined();
      for (const [field, wt] of fields) {
        expect(wireTypeOf(d, field), `${label} field ${field}`).toBe(wt);
      }
    });
  }
});
