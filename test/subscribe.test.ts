// The outbound RPC envelope and the SUBSCRIBE subscribe.
//
// Two oracle differentials plus a full-body round-trip, all offline. The differentials serialize
// through Google's own code — the serializer factory over the `OutgoingRPCData` descriptor, and
// Google's own `getUpdatesSerializer` for the `gCa` plaintext —
// so a wrong field number or wire type is caught by Google's compiler, not laundered by a
// shape-blind `toJSON()` (the standing hazard `descriptor-oracle.test.ts` documents). The round-trip
// parses the body back through the lossless parser and reads the wire shape the relay sees.
//
// Coordinates that move on a Google rebuild: `messageBase`, `serializerFactory`, `outgoingRpcData`
// (the OutgoingRPCData descriptor) and the module-local `getUpdatesSerializer`, named per build in
// oracle-symbols.ts. A failed lookup means re-point the name, not that the protocol changed.

import { describe, expect, test } from "vitest";
import { fromBinary } from "@bufbuild/protobuf";
import { M_gAaSchema } from "../src/protocol/gen/bugle_pb.js";
import { parseLossless } from "../src/codec/json.js";
import { createAuthHeader } from "../src/session/transport.js";
import {
  buildGetUpdatesPlaintext,
  buildSubscribeRequest,
  buildRpcRequestBody,
  GET_UPDATES_ACTION,
  SubscribeError,
} from "../src/dispatch/subscribe.js";
import { loadOracle } from "./js-oracle.js";
import { S } from "./oracle-symbols.js";

interface Tag {
  num: number;
  wt: number;
  value?: number; // varint
  body?: Uint8Array; // length-delimited
}

/** Read protobuf tags off encoded bytes, independent of any schema. */
function readTags(b: Uint8Array): Tag[] {
  const out: Tag[] = [];
  let i = 0;
  const varint = (): number => {
    let shift = 0;
    let value = 0;
    for (;;) {
      const byte = b[i++]!;
      value += (byte & 0x7f) * 2 ** shift;
      if (!(byte & 0x80)) return value;
      shift += 7;
    }
  };
  while (i < b.length) {
    const tag = varint();
    const num = Math.floor(tag / 8);
    const wt = tag % 8;
    if (wt === 0) {
      out.push({ num, wt, value: varint() });
    } else if (wt === 2) {
      const len = varint();
      out.push({ num, wt, body: b.slice(i, i + len) });
      i += len;
    } else if (wt === 1) {
      i += 8;
      out.push({ num, wt });
    } else if (wt === 5) {
      i += 4;
      out.push({ num, wt });
    } else {
      break;
    }
  }
  return out;
}

const eq = (a: Uint8Array | undefined, b: Uint8Array | undefined): boolean =>
  a !== undefined && b !== undefined && a.length === b.length && a.every((x, i) => x === b[i]);

// Fixtures. Factories, never shared literals: Google's kernel stamps its state onto an array it
// serializes in place, so a reused backing array comes back mutated (the hazard and the
// descriptor oracle both record).
const SESSION_ID = "11111111-1111-4111-8111-1111abcdef00";
const CIPHER = (): Uint8Array => new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 250, 128, 64]);
const authHeader = () =>
  createAuthHeader({
    requestId: "22222222-2222-4222-8222-2222abcdef00",
    tachyonAuthToken: new Uint8Array(104).fill(7),
  });

/** The binary `OutgoingRPCData` the module really emits, pulled out of the SendMessage body. */
/**
 * this library's own `OutgoingRPCData` bytes for action 16 WITH a payload, taken from the general builder.
 *
 * Routed through `buildRpcRequestBody` rather than `buildSubscribeRequest` since :
 * the subscribe sends NO payload (the working client omits it, and sending one was answered HTTP
 * 400). The differential's claim is unchanged and still worth pinning — given a payload, do this client
 * serialize it exactly as Google's own descriptor serializer does — so it now asks the builder that
 * still takes one.
 */
function moduleRpcData(cipher: Uint8Array): Uint8Array {
  const parsed = parseLossless(
    buildRpcRequestBody({
      auth: authHeader(),
      requestId: SESSION_ID,
      sessionId: SESSION_ID,
      action: 16,
      encryptedPayload: cipher,
    }),
  );
  if (!Array.isArray(parsed)) throw new Error("body is not a pblite array");
  const envelope = parsed[1] as unknown[]; // SendMessageRequest field 2
  return new Uint8Array(Buffer.from(envelope[11] as string, "base64")); // TachyonEnvelope field 12
}

describe("OutgoingRPCData — the outbound RPC envelope", () => {
  // What Google's own descriptor serializer emits for the same fields. Bytes go in as base64
  // strings, the JSPB backing representation the descriptor oracle plants (bytes -> "delimited").
  function oracleBytes(sessionId: string, action: number, cipher: Uint8Array): Uint8Array {
    const oracle = loadOracle();
    const Base = oracle.get<new (a: unknown[]) => unknown>(S.messageBase);
    const serialize = oracle.get<(d: unknown) => (m: unknown) => Uint8Array>(S.serializerFactory)(
      oracle.get(S.outgoingRpcData),
    );
    // field 1 -> index 0, field 2 -> 1, field 5 -> 4, field 6 -> 5.
    const arr: unknown[] = [];
    arr[0] = sessionId;
    arr[1] = action;
    arr[4] = Buffer.from(cipher).toString("base64");
    arr[5] = sessionId;
    return serialize(new Base(arr));
  }

  test("the module's own envelope is byte-for-byte what Google emits for action 16", () => {
    // Compares the REAL module output (extracted from the SendMessage body) against Google's
    // serializer keyed to the literal 16 — so mutating GET_UPDATES_ACTION moves only one side.
    const cipher = CIPHER();
    expect([...moduleRpcData(cipher)]).toEqual([...oracleBytes(SESSION_ID, 16, cipher)]);
  });

  test("Google agrees on every field number and wire type", () => {
    const tags = readTags(oracleBytes(SESSION_ID, 16, CIPHER()));
    const byNum = new Map(tags.map((t) => [t.num, t]));
    expect(byNum.get(1)!.wt).toBe(2); // requestId  string
    expect(byNum.get(2)!.wt).toBe(0); // action     varint
    expect(byNum.get(2)!.value).toBe(16);
    expect(byNum.get(5)!.wt).toBe(2); // payload    bytes
    expect(byNum.get(6)!.wt).toBe(2); // sessionId  string
    expect(eq(byNum.get(5)!.body, CIPHER())).toBe(true);
  });

  test("the probe is sensitive: action at the wrong field changes Google's bytes", () => {
    // Non-vacuity against the live oracle. If the differential could not tell field 2 from field 4,
    // mutation 2 would pass for free.
    const oracle = loadOracle();
    const Base = oracle.get<new (a: unknown[]) => unknown>(S.messageBase);
    const serialize = oracle.get<(d: unknown) => (m: unknown) => Uint8Array>(S.serializerFactory)(
      oracle.get(S.outgoingRpcData),
    );
    const atField2: unknown[] = [];
    atField2[1] = GET_UPDATES_ACTION;
    const atField4: unknown[] = [];
    atField4[3] = GET_UPDATES_ACTION;
    expect([...serialize(new Base(atField2))]).not.toEqual([...serialize(new Base(atField4))]);
  });
});

describe("SUBSCRIBE plaintext gCa{2: correctedNowMs}", () => {
  function oraclePlaintext(nowMs: number): Uint8Array {
    const oracle = loadOracle();
    const Base = oracle.get<new (a: unknown[]) => unknown>(S.messageBase);
    const serializeGetUpdates = oracle.local<(m: unknown) => Uint8Array>(S.getUpdatesSerializer);
    // int64 at field 2 -> backing index 1.
    const arr: unknown[] = [];
    arr[1] = nowMs;
    return serializeGetUpdates(new Base(arr));
  }

  test("matches Google's own gCa serializer across timestamps", () => {
    for (const ms of [0, 1, 1000, 1_754_000_000_000, 4_503_599_627_370_495]) {
      expect([...buildGetUpdatesPlaintext(BigInt(ms))]).toEqual([...oraclePlaintext(ms)]);
    }
  });

  test("the int64 rides at field 2, varint", () => {
    const tags = readTags(buildGetUpdatesPlaintext(1_754_000_000_000n));
    expect(tags).toHaveLength(1);
    expect(tags[0]!.num).toBe(2);
    expect(tags[0]!.wt).toBe(0);
  });

  test("the probe is sensitive: field 1 instead of field 2 is a different message", () => {
    const oracle = loadOracle();
    const Base = oracle.get<new (a: unknown[]) => unknown>(S.messageBase);
    const serializeGetUpdates = oracle.local<(m: unknown) => Uint8Array>(S.getUpdatesSerializer);
    const atField1: unknown[] = [];
    atField1[0] = 1_754_000_000_000;
    // gCa has no field 1, so Google emits nothing for it — distinct from the field-2 output.
    expect([...serializeGetUpdates(new Base(atField1))]).not.toEqual([...buildGetUpdatesPlaintext(1_754_000_000_000n)]);
  });

  test("a negative time is refused", () => {
    expect(() => buildGetUpdatesPlaintext(-1n)).toThrow(SubscribeError);
  });
});

describe("the SendMessage body", () => {
  const body = (): unknown[] => {
    const text = buildSubscribeRequest({
      auth: authHeader(),
      sessionId: SESSION_ID,
      encryptedPayload: CIPHER(),
    });
    const parsed = parseLossless(text);
    if (!Array.isArray(parsed)) throw new Error("body is not a pblite array");
    return parsed;
  };

  test("carries the auth header at field 3 with the token present at header field 6", () => {
    // SendMessageRequest field 3 -> index 2. The header's field 6 (token) absence is what the relay
    // rejects.
    const header = body()[2];
    expect(Array.isArray(header)).toBe(true);
    const token = (header as unknown[])[5]; // header field 6 -> index 5
    expect(typeof token).toBe("string");
    expect(token).toBe(Buffer.from(new Uint8Array(104).fill(7)).toString("base64"));
  });

  test("carries the TachyonEnvelope at field 2, routed as a data event", () => {
    const envelope = body()[1]; // SendMessageRequest field 2 -> index 1
    expect(Array.isArray(envelope)).toBe(true);
    const env = envelope as unknown[];
    expect(env[0]).toBe(SESSION_ID); // envelope field 1  requestId
    expect(env[1]).toBe(19); // envelope field 2  bugleRoute = 19 (literal, not the module constant)
    expect(typeof env[11]).toBe("string"); // envelope field 12  binary OutgoingRPCData, base64
    expect(env[22]).toEqual([null, 2]); // envelope field 23  CSa{2: 2}
  });

  test("the inner envelope decodes to action 16 with requestId === sessionId", () => {
    const env = body()[1] as unknown[];
    const rpcData = fromBinary(M_gAaSchema, new Uint8Array(Buffer.from(env[11] as string, "base64")));
    expect(rpcData.f2).toBe(16); // action 16 (literal, not the module constant)
    expect(rpcData.f1).toBe(SESSION_ID); // requestId
    expect(rpcData.f6).toBe(SESSION_ID); // sessionID
    expect(rpcData.f1).toBe(rpcData.f6); // requestId === sessionId (confirmed L61249)
    // NO payload at field 5. : the working client sends none on SUBSCRIBE, and
    // sending one is what the relay answered HTTP 400 to for this library's whole life. Dropping it turned
    // the subscribe into a 200 against the live account.
    expect(rpcData.f5.length).toBe(0);
  });

  test("an empty session id is refused; an empty payload is now NORMAL", () => {
    expect(() => buildSubscribeRequest({ auth: authHeader(), sessionId: "" })).toThrow(SubscribeError);
    // The payload guard is gone on purpose: SUBSCRIBE carries no payload, so demanding one
    // was demanding the very thing that made the relay refuse the call.
    expect(() => buildSubscribeRequest({ auth: authHeader(), sessionId: SESSION_ID })).not.toThrow();
  });
});
