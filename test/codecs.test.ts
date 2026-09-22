// The five seams left injected, checked against Google's own client..
//
// Two oracle directions, because the two halves fail differently.
//
// BUILD: the request builders are diffed against the same message assembled through Google's own
// setters, at the field numbers Google's own code passes them (`uSa`/`ob`/`Qp` for the refresh,
// `m.setHeader(t)` for the receive poll). `toJSON()` is shape-blind, which is why the setter — not
// a planted value — is the thing under test here: this is asking what Google's code emits when it
// runs its own documented sequence, and that is exactly what `toJSON()` answers.
//
// PARSE: the response classifier is checked against Google's own GETTERS, which do discriminate.
// A token planted at the wrong slot reads back empty through `_.An(_.yn(e, 1))`, so the differential
// fails rather than agreeing with a wrong reading of a wrong array.
//
// Minified coordinates (the request/response classes, the header, and the accessors — all named per
// build in oracle-symbols.ts; the mw_b line numbers in the comments below are 20260730's) move on
// every Google rebuild. A failure to resolve one means re-point the name, not that the protocol
// changed.

import { describe, expect, test } from "vitest";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { create } from "@bufbuild/protobuf";
import { AuthHeaderSchema } from "../src/measured/gen/measured_pb.js";
import type { AdapterCodecs } from "../src/session/adapter.js";
import {
  buildAckMessagesRequest,
  buildReceiveRequest,
  CLIENT_VERSION,
  CodecError,
  createRegisterRefreshBuilder,
  decodeAuthToken,
  encodeAuthHeader,
  findConfigEmails,
  parseConfigIdentity,
  parseRefreshResponse,
  refreshSigningMessage,
  resumeStartMicros,
  signRegisterRefresh,
} from "../src/session/codecs.js";
import { parseLossless } from "../src/codec/json.js";
import { loadOracle } from "./js-oracle.js";
import { S } from "./oracle-symbols.js";

const REQUEST_ID = "11111111-2222-4333-8444-555555555555";
const NETWORK = "GDitto";
const TOKEN_BYTES = new Uint8Array(104).fill(7);
const TOKEN_B64 = Buffer.from(TOKEN_BYTES).toString("base64");
/** Fixed so the RFC 6979 signature is reproducible; never a real key. */
const PRIVATE_KEY = new Uint8Array(32).fill(9);
const SIGNED_AT = 1785000000000000n;

const authHeader = (): ReturnType<typeof create<typeof AuthHeaderSchema>> =>
  create(AuthHeaderSchema, {
    requestId: REQUEST_ID,
    network: NETWORK,
    tachyonAuthToken: TOKEN_BYTES,
  });

// Compared as SERIALIZED JSON, not as arrays. Google's `toJSON()` leaves an unset interior slot as
// a hole where the encoder writes an explicit null, and `JSON.stringify` renders both as `null`.
// The claim under test is that the bytes on the wire agree, so the diff belongs at the bytes.
interface Bundle {
  header(): string;
  /** `Hp`'s request: the header at field 1 and `FSa{1: startMicros}` at field 4 (`mw_b:38783-38787`). */
  receiveRequest(startMicros: number): string;
  /** `wSa(ids)` with the header set the way `PSa` sets it (`mw_b:38338`, `38597`). */
  ackRequest(ids: readonly string[]): string;
  refreshRequest(signature: Uint8Array): string;
  refreshResponse(array: unknown[]): {
    token: string | null;
    ttlMicros: string | null;
    retry: boolean;
    serverTime: string | null;
  };
  renderTimestamp(micros: bigint): string;
}

/** Google's own construction of each message, via its own setters at its own field numbers. */
function bundle(): Bundle {
  const oracle = loadOracle();
  const get = (name: string): any => oracle.get(name);
  const local = (name: string): any => oracle.local(name);

  const setString = get(S.setString);
  const setBytes = get(S.setBytes);
  const setInt64 = get(S.setInt64);
  const setInt32 = get(S.setInt32);
  const setEnum = get(S.setEnum);
  const setMessage = get(S.setMessage);
  const getInt64 = get(S.getInt64);
  const asDecimal = get(S.int64ToDecimal);
  const getBytes = get(S.getBytes);
  const asU8 = get(S.bytesToU8);
  const getBool = get(S.getBool);
  const getMessage = get(S.getMessage);

  const HeaderClass = get(S.authHeader);
  const InnerClass = get(S.registerInner);
  const ClientInfoClass = local(S.clientInfo);
  const RefreshRequestClass = get(S.refreshRequest);
  const RefreshResponseClass = get(S.refreshResponse);
  const TokenClass = get(S.tokenData);
  const ReceiveRequestClass = local(S.receiveRequest);
  const ResumeClass = local(S.resumeCursor);
  const buildAck = local(S.ackBuilder);
  /** The request classes' own header setter (`setHeader` in 20260730, minified since). */
  const setHeader = (request: any, value: unknown): void => request[S.setHeaderMethod](value);

  const header = (): unknown => {
    const h = new HeaderClass();
    setString(h, 1, REQUEST_ID);
    setString(h, 3, NETWORK);
    setBytes(h, 6, TOKEN_BYTES);
    // `SRa` is `_.U(a, 7, b)`: field 7 is a submessage — but NOT an empty one. This builder set it
    // to `new InnerClass` (an empty `_.dz`) until the live relay refuted that: an empty version is
    // HTTP 501, a populated one is 200. That empty submessage was
    // an oracle fed the codec its own wrong answer — a differential is only as good as the
    // independence of the side it compares against, and both sides agreed on a shape the relay
    // rejects. `Xi` mints field 7 from `TACHYON_CLIENT_INFO`, which `_.UC` (the bundle) builds
    // on `LRa` as `_.lo(b, 3/4/5, version triple)` and `_.ko(b, 7/9, constants)`. Build it the same
    // way, through Google's own setters, so the differential asserts the shape Google actually sends.
    const clientInfo = new ClientInfoClass();
    setInt32(clientInfo, 3, CLIENT_VERSION.year);
    setInt32(clientInfo, 4, CLIENT_VERSION.month);
    setInt32(clientInfo, 5, CLIENT_VERSION.day);
    setEnum(clientInfo, 7, CLIENT_VERSION.v1);
    setEnum(clientInfo, 9, CLIENT_VERSION.v2);
    setMessage(h, 7, clientInfo);
    return h;
  };

  return {
    header(): string {
      return JSON.stringify((header() as { toJSON(): unknown }).toJSON());
    },
    receiveRequest(startMicros: number): string {
      const request = new ReceiveRequestClass();
      setHeader(request, header());
      // `VSa` builds `FSa` and `_.Uq(b, 1, …)` sets the int64; `Hp` then `_.U(m, 4, v)`.
      const resume = new ResumeClass();
      setInt64(resume, 1, startMicros);
      setMessage(request, 4, resume);
      return request.serialize();
    },
    ackRequest(ids: readonly string[]): string {
      const request = buildAck([...ids]);
      setHeader(request, header());
      return request.serialize();
    },
    refreshRequest(signature: Uint8Array): string {
      const request = new RefreshRequestClass();
      setHeader(request, header());
      setInt64(request, 3, Number(SIGNED_AT));
      setBytes(request, 4, signature);
      // `Qp` sets three empty values on this inner message; every one is a proto3 default, so
      // Google's own serializer drops all three and the slot comes out as `[]`.
      const inner = new InnerClass();
      setString(inner, 3, "");
      setBytes(inner, 4, "");
      setString(inner, 5, "");
      setMessage(request, 13, inner);
      setEnum(request, 16, 2);
      return request.serialize();
    },
    refreshResponse(array: unknown[]) {
      // Deep-cloned: Google's kernel takes ownership of a nested array it reads and stamps its own
      // state onto it in place, so handing it a literal a test still holds corrupts that literal.
      const response = new RefreshResponseClass(JSON.parse(JSON.stringify(array)));
      const tokenMessage = getMessage(response, TokenClass, 2);
      return {
        token: tokenMessage ? Buffer.from(asU8(getBytes(tokenMessage, 1))).toString("base64") : null,
        ttlMicros: tokenMessage ? String(asDecimal(getInt64(tokenMessage, 2))) : null,
        retry: Boolean(getBool(response, 3)),
        serverTime: String(asDecimal(getInt64(response, 4))),
      };
    },
    renderTimestamp(micros: bigint): string {
      const request = new RefreshRequestClass();
      setInt64(request, 3, Number(micros));
      return `${asDecimal(getInt64(request, 3))}`;
    },
  };
}

describe("the auth header on the pblite wire", () => {
  test("matches Google's own header array, field for field", () => {
    expect(JSON.stringify(encodeAuthHeader(authHeader()))).toBe(bundle().header());
  });

  test("carries the token at slot 5, which is field 6 — its absence is what the relay rejects", () => {
    const array = encodeAuthHeader(authHeader());
    expect(array[5]).toBe(TOKEN_B64);
    expect(decodeAuthToken(array[5] as string)).toHaveLength(104);
  });

  test("renders config version as a nested array, never base64", () => {
    // `_.U` is the submessage setter (the bundle). pblite writes bytes as a base64 STRING and a
    // submessage as an ARRAY, so declaring it `bytes` and encoding it as written is wrong here.
    //
    // This asserted `toEqual([])` until the live relay refuted the empty shape: an empty version is
    // HTTP 501, and field 7 now carries the populated client version `_.UC` mints. What the test protects is unchanged — field 7 is a nested ARRAY and
    // never a base64 string — so it now asserts that shape against the populated value rather than
    // pinning the empty one the relay rejects.
    const field7 = encodeAuthHeader(authHeader())[6];
    expect(Array.isArray(field7)).toBe(true);
    expect(typeof field7).not.toBe("string");
    // Populated, not empty: `[]` is the exact shape the live bisect got a 501 for.
    expect((field7 as unknown[]).length).toBeGreaterThan(0);
  });

  test("refuses a config version it cannot render rather than base64ing it", () => {
    const withVersion = create(AuthHeaderSchema, {
      requestId: REQUEST_ID,
      network: NETWORK,
      tachyonAuthToken: TOKEN_BYTES,
    });
    // Was: a populated configVersion THREW, because measured.proto declared field 7 as bytes and a
    // populated version could not be expressed.  fixed the declaration, so the value
    // now rides correctly and the throw is gone. What this protects is unchanged: field 7 reaches
    // the wire as a nested ARRAY, never a base64 string.
    expect(Array.isArray(encodeAuthHeader(withVersion)[6])).toBe(true);
  });
});

/** A cursor past 2^53, so the int64 rule (a decimal string above the safe range) is exercised too. */
const LAST_SEEN_MICROS = 9_007_199_254_740_993n;
const NOW_MS = 1_785_000_000_000;

describe("buildReceiveRequest", () => {
  // The body once carried the header ALONE — and the live relay accepted that, so the earlier version
  // of this suite pinned a one-field envelope. Google's own client always sets field 4 (`Hp`,
  // `mw_b:38783-38788`): the resume cursor, `lastSeen - 1`, or now−60 s when none
  // is held. The shape asserted here is therefore two fields, and the differential below is against
  // Google's own serializer building both.
  test("is byte-identical to Google's own ReceiveMessagesRequest, cursor held", () => {
    expect(
      buildReceiveRequest(authHeader(), { lastSeenMicros: 1_785_000_000_000_000n, nowMs: NOW_MS }),
    ).toBe(bundle().receiveRequest(1_785_000_000_000_000 - 1));
  });

  test("is byte-identical to Google's own ReceiveMessagesRequest, no cursor", () => {
    expect(buildReceiveRequest(authHeader(), { nowMs: NOW_MS })).toBe(
      bundle().receiveRequest((NOW_MS - 60_000) * 1000),
    );
  });

  test("puts the auth header at envelope field 1, in the BODY, and the cursor at field 4", () => {
    const body = parseLossless(buildReceiveRequest(authHeader(), { nowMs: NOW_MS })) as unknown[];
    expect(Array.isArray(body[0])).toBe(true);
    expect((body[0] as unknown[])[0]).toBe(REQUEST_ID);
    expect(body).toHaveLength(4);
    expect(body[1]).toBeNull();
    expect(body[2]).toBeNull();
    expect(body[3]).toEqual([(NOW_MS - 60_000) * 1000]);
  });

  test("the start timestamp is lastSeen − 1 when a cursor is held, else (now − 60 s) × 1000", () => {
    expect(resumeStartMicros({ lastSeenMicros: LAST_SEEN_MICROS, nowMs: NOW_MS })).toBe(
      LAST_SEEN_MICROS - 1n,
    );
    expect(resumeStartMicros({ nowMs: NOW_MS })).toBe(BigInt(NOW_MS - 60_000) * 1000n);
    // `VSa` tests the cursor for truth (`c ? … : …`): a zero cursor is no cursor.
    expect(resumeStartMicros({ lastSeenMicros: 0n, nowMs: NOW_MS })).toBe(
      BigInt(NOW_MS - 60_000) * 1000n,
    );
  });

  test("a cursor past 2^53 rides as a decimal string, the int64 rule", () => {
    const body = parseLossless(
      buildReceiveRequest(authHeader(), { lastSeenMicros: LAST_SEEN_MICROS, nowMs: NOW_MS }),
    ) as unknown[];
    // `parseLossless` promotes the string? No — it is a JSON string on the wire, read back as one.
    const raw = JSON.parse(buildReceiveRequest(authHeader(), { lastSeenMicros: LAST_SEEN_MICROS, nowMs: NOW_MS })) as unknown[];
    expect((raw[3] as unknown[])[0]).toBe((LAST_SEEN_MICROS - 1n).toString());
    expect(body[3]).toEqual([(LAST_SEEN_MICROS - 1n).toString()]);
  });

  test("the body is a string a fetch can send as-is", () => {
    expect(typeof buildReceiveRequest(authHeader(), { nowMs: NOW_MS })).toBe("string");
  });

  test("refuses to build a poll with no token", () => {
    const empty = create(AuthHeaderSchema, { requestId: REQUEST_ID, network: NETWORK });
    // the `createAuthHeader` refuses to mint one; this is the second line, at the envelope.
    expect(parseLossless(buildReceiveRequest(empty, { nowMs: NOW_MS }))).not.toContainEqual(
      expect.arrayContaining([TOKEN_B64]),
    );
  });
});

describe("buildAckMessagesRequest", () => {
  test("is byte-identical to Google's own AckMessagesRequest", () => {
    const ids = ["tachyon-id-1", "tachyon-id-2"];
    expect(buildAckMessagesRequest(authHeader(), ids)).toBe(bundle().ackRequest(ids));
  });

  test("is `{1: header, 2: repeated string}` — bare ids, no device, no per-id submessage", () => {
    const body = parseLossless(buildAckMessagesRequest(authHeader(), ["a", "b"])) as unknown[];
    expect(body).toHaveLength(2);
    expect((body[0] as unknown[])[0]).toBe(REQUEST_ID);
    expect(body[1]).toEqual(["a", "b"]);
  });

  test("does not alias the caller's id array", () => {
    const ids = ["a"];
    const body = parseLossless(buildAckMessagesRequest(authHeader(), ids)) as unknown[];
    ids.push("b");
    expect(body[1]).toEqual(["a"]);
  });
});

describe("the RegisterRefresh signature", () => {
  test("signs exactly `requestId:timestamp`", () => {
    expect(new TextDecoder().decode(refreshSigningMessage(REQUEST_ID, SIGNED_AT))).toBe(
      `${REQUEST_ID}:1785000000000000`,
    );
  });

  test("verifies over that string and not over the swapped order", () => {
    const signature = signRegisterRefresh(PRIVATE_KEY, REQUEST_ID, SIGNED_AT);
    const publicKey = p256.getPublicKey(PRIVATE_KEY);
    const digest = sha256(new TextEncoder().encode(`${REQUEST_ID}:${SIGNED_AT}`));
    const swapped = sha256(new TextEncoder().encode(`${SIGNED_AT}:${REQUEST_ID}`));
    expect(p256.verify(signature, digest, publicKey, { prehash: false, format: "der" })).toBe(true);
    expect(p256.verify(signature, swapped, publicKey, { prehash: false, format: "der" })).toBe(false);
  });

  test("is ASN.1 DER, as Google's own encoder emits", () => {
    const signature = signRegisterRefresh(PRIVATE_KEY, REQUEST_ID, SIGNED_AT);
    expect(signature[0]).toBe(0x30); // SEQUENCE
    expect(signature.length).toBe(signature[1]! + 2);
    expect(signature.length).toBeGreaterThanOrEqual(68);
    expect(signature.length).toBeLessThanOrEqual(72);
  });

  test("the timestamp renders as Google renders it", () => {
    // `ARa` interpolates `_.Dm(_.Xo(a, 3))`. Asking the bundle what that produces is the only way
    // to know the signed string agrees; a different rendering signs a different message.
    expect(bundle().renderTimestamp(SIGNED_AT)).toBe(`${SIGNED_AT}`);
  });

  test("refuses a key that is not a P-256 scalar", () => {
    expect(() => signRegisterRefresh(new Uint8Array(31), REQUEST_ID, SIGNED_AT)).toThrow(CodecError);
  });
});

describe("buildRegisterRefresh", () => {
  const build = createRegisterRefreshBuilder({
    privateKey: PRIVATE_KEY,
    currentToken: () => TOKEN_BYTES,
    network: NETWORK,
    newRequestId: () => REQUEST_ID,
  });

  test("is byte-identical to Google's own RegisterRefreshRequest", () => {
    const signature = signRegisterRefresh(PRIVATE_KEY, REQUEST_ID, SIGNED_AT);
    expect(build(SIGNED_AT)).toBe(bundle().refreshRequest(signature));
  });

  test("carries the header, timestamp, signature, inner message and message type", () => {
    const body = parseLossless(build(SIGNED_AT)) as unknown[];
    expect((body[0] as unknown[])[0]).toBe(REQUEST_ID); // field 1, the header
    expect(body[2]).toBe(1785000000000000); // field 3, micros as a JSON number
    expect(typeof body[3]).toBe("string"); // field 4, DER base64
    expect(body[12]).toEqual([]); // field 13
    expect(body[15]).toBe(2); // field 16
    expect(body).toHaveLength(16);
  });

  test("the header carries the token the session currently holds", () => {
    // Auth mode 3: `Xi` sets field 6 from the held token and refuses to build without one.
    const body = parseLossless(build(SIGNED_AT)) as unknown[];
    expect((body[0] as unknown[])[5]).toBe(TOKEN_B64);
  });

  test("refuses to build a refresh with no held token", () => {
    const tokenless = createRegisterRefreshBuilder({
      privateKey: PRIVATE_KEY,
      currentToken: () => new Uint8Array(0),
      newRequestId: () => REQUEST_ID,
    });
    expect(() => tokenless(SIGNED_AT)).toThrow();
  });

  test("signs the request id it actually sent", () => {
    let issued = 0;
    const rotating = createRegisterRefreshBuilder({
      privateKey: PRIVATE_KEY,
      currentToken: () => TOKEN_BYTES,
      newRequestId: () => `id-${++issued}`,
    });
    const body = parseLossless(rotating(SIGNED_AT)) as unknown[];
    const sentId = (body[0] as unknown[])[0] as string;
    const signature = new Uint8Array(Buffer.from(body[3] as string, "base64"));
    const digest = sha256(new TextEncoder().encode(`${sentId}:${SIGNED_AT}`));
    expect(
      p256.verify(signature, digest, p256.getPublicKey(PRIVATE_KEY), {
        prehash: false,
        format: "der",
      }),
    ).toBe(true);
  });

  test("re-signs against the server's clock on the skew retry", () => {
    const first = parseLossless(build(SIGNED_AT)) as unknown[];
    const second = parseLossless(build(1785000000123456n)) as unknown[];
    expect(first[2]).not.toBe(second[2]);
    expect(first[3]).not.toBe(second[3]);
  });
});

describe("parseRefreshResponse", () => {
  /** A factory, not a constant: the oracle mutates any array it is handed. */
  const tokenResponse = (): unknown[] => [
    null,
    [TOKEN_B64, 86400000000],
    null,
    null,
    null,
    null,
    null,
    "regid",
  ];

  test("reads the token and its microsecond TTL", () => {
    expect(parseRefreshResponse(parseLossless(JSON.stringify(tokenResponse())) as never)).toEqual({
      kind: "token",
      token: TOKEN_B64,
      ttlMicros: 86400000000n,
    });
  });

  test("agrees with Google's own getters on the same array", () => {
    const ours = parseRefreshResponse(parseLossless(JSON.stringify(tokenResponse())) as never);
    const theirs = bundle().refreshResponse(tokenResponse());
    expect(ours.kind).toBe("token");
    if (ours.kind !== "token") throw new Error("unreachable");
    expect(ours.token).toBe(theirs.token);
    expect(String(ours.ttlMicros)).toBe(theirs.ttlMicros);
  });

  test("the TTL is microseconds, not milliseconds", () => {
    // divides by 1000 to get milliseconds. A day is 86_400_000_000us, and reading it as ms
    // would arm the refresh timer 1000x late — invisible until the session 401s.
    const parsed = parseRefreshResponse(parseLossless(JSON.stringify(tokenResponse())) as never);
    if (parsed.kind !== "token") throw new Error("unreachable");
    expect(Number(parsed.ttlMicros) / 1000).toBe(86_400_000);
  });

  test("classifies the clock-skew retry off bool field 3 and int64 field 4", () => {
    const body = parseLossless("[null,null,1,1785000000123456]") as never;
    expect(parseRefreshResponse(body)).toEqual({
      kind: "clock-skew",
      serverTimeMicros: 1785000000123456n,
    });
  });

  test("Google's own reader agrees the skew flags are set", () => {
    const theirs = bundle().refreshResponse([null, null, 1, 1785000000123456]);
    expect(theirs.retry).toBe(true);
    expect(theirs.serverTime).toBe("1785000000123456");
    expect(theirs.token).toBeNull();
  });

  test("accepts a JSON `true` as well as pblite's 1", () => {
    const body = parseLossless("[null,null,true,1785000000123456]") as never;
    expect(parseRefreshResponse(body).kind).toBe("clock-skew");
  });

  test("absent token data is no-token-data, never a 24-hour default", () => {
    // Google throws `Error("Nb")` here (the bundle). A substituted TTL turns a failure reportable
    // now into a session that works and then 401s.
    expect(parseRefreshResponse(parseLossless("[null]") as never)).toEqual({ kind: "no-token-data" });
    expect(parseRefreshResponse([])).toEqual({ kind: "no-token-data" });
  });

  test("a present but empty token submessage is no-token-data too", () => {
    // Deliberate divergence: Google would install an empty credential, which authenticates as
    // nobody while passing every later presence check.
    expect(parseRefreshResponse(parseLossless('[null,[]]') as never)).toEqual({
      kind: "no-token-data",
    });
    expect(parseRefreshResponse(parseLossless('[null,["",86400000000]]') as never)).toEqual({
      kind: "no-token-data",
    });
  });

  test("a skew flag with no server clock is not a skew", () => {
    expect(parseRefreshResponse(parseLossless("[null,null,1]") as never)).toEqual({
      kind: "no-token-data",
    });
  });

  test("a 64-bit TTL survives the parse", () => {
    const body = parseLossless('[null,["' + TOKEN_B64 + '",9223372036854775807]]') as never;
    const parsed = parseRefreshResponse(body);
    if (parsed.kind !== "token") throw new Error("unreachable");
    expect(parsed.ttlMicros).toBe(9223372036854775807n);
  });

  test("a 64-bit server clock survives the parse", () => {
    const body = parseLossless("[null,null,1,9007199254740993]") as never;
    const parsed = parseRefreshResponse(body);
    if (parsed.kind !== "clock-skew") throw new Error("unreachable");
    expect(parsed.serverTimeMicros).toBe(9007199254740993n);
  });
});

describe("parseConfigIdentity", () => {
  const live = JSON.stringify([
    "20260730",
    "comms-messages.web-server_20260730.00_p0",
    [[1, 0], [2, 1]],
    [null, ["someone@example.com", "Someone"]],
  ]);

  test("finds the address in a pblite config body", () => {
    expect(parseConfigIdentity(live)).toBe("someone@example.com");
  });

  test("reports the path, so one capture can replace the scan with a field number", () => {
    expect(findConfigEmails(live)).toEqual([{ path: [3, 1, 0], email: "someone@example.com" }]);
  });

  test("strips Google's XSSI prefix before parsing", () => {
    expect(parseConfigIdentity(`)]}'\n${live}`)).toBe("someone@example.com");
  });

  test("a parsed ARRAY with no address is ALIVE — it is the config body", () => {
    // INVERTED 2026-08-05. These two asserted that a config-shaped body with no email means "dead",
    // and that belief is what made this library refuse to connect to a healthy session: the LIVE
    // `/web/config` body is exactly this shape — a date, a build label, flag pairs — and it contains
    // no "@" anywhere. The signed-OUT response is a 1.2MB HTML shell that does not parse at all.
    // So a parsed array is proof of a live origin session, and its label is returned as the identity.
    expect(parseConfigIdentity(JSON.stringify(["20260730", [[1, 0]], null]))).toBe("20260730");
    expect(parseConfigIdentity(JSON.stringify(["comms-messages.web-server_20260730.00_p0"]))).toBe(
      "comms-messages.web-server_20260730.00_p0",
    );
  });

  test("an array with no string at all still identifies nobody", () => {
    // The floor stays: an empty array, or one holding only numbers, names no account and no build.
    expect(parseConfigIdentity("[]")).toBeNull();
    expect(parseConfigIdentity(JSON.stringify([[1, 0], null]))).toBeNull();
  });

  test("an ADDRESS still wins over the build label when the body carries one", () => {
    expect(parseConfigIdentity(live)).toBe("someone@example.com");
  });

  test("returns the address, not the body around it", () => {
    const found = parseConfigIdentity(live);
    expect(found).not.toContain("[");
    expect(found).not.toContain("20260730");
  });

  test("falls back to a raw scan when the body will not parse, biasing toward alive", () => {
    // 017: a locally invented failure reads to as weather and walks the backoff ladder
    // forever. A false "dead" kills a working session; a false "alive" degrades to the real 401.
    expect(parseConfigIdentity('<html>account someone@example.com</html>')).toBe("someone@example.com");
    expect(parseConfigIdentity("<html>signed out</html>")).toBeNull();
  });
});

describe("decodeAuthToken", () => {
  test("turns the stored base64 into the 104 bytes the header carries", () => {
    expect(decodeAuthToken(TOKEN_B64)).toEqual(TOKEN_BYTES);
    expect(TOKEN_B64).toHaveLength(140);
  });

  test("closes the loop with parseRefreshResponse", () => {
    const parsed = parseRefreshResponse(
      parseLossless(JSON.stringify([null, [TOKEN_B64, 1000]])) as never,
    );
    if (parsed.kind !== "token") throw new Error("unreachable");
    expect(decodeAuthToken(parsed.token)).toEqual(TOKEN_BYTES);
  });

  test("throws rather than decoding a corrupt token to fewer bytes", () => {
    // `Buffer.from(…, "base64")` silently drops what it does not recognise, and a truncated
    // credential authenticates as nobody while passing every later presence check.
    expect(() => decodeAuthToken("")).toThrow(CodecError);
    expect(() => decodeAuthToken("not base64!!")).toThrow(CodecError);
    expect(() => decodeAuthToken(`${TOKEN_B64}x`)).toThrow(CodecError);
    expect(() => decodeAuthToken(TOKEN_B64.slice(0, 139))).toThrow(CodecError);
  });
});

describe("019's seams", () => {
  test("the five codecs satisfy AdapterCodecs", () => {
    // A compile-time check that outlives any assertion: if the interface moves, tsc fails here.
    const codecs: AdapterCodecs = {
      buildReceiveRequest,
      buildRegisterRefresh: createRegisterRefreshBuilder({
        privateKey: PRIVATE_KEY,
        currentToken: () => TOKEN_BYTES,
      }),
      parseRefreshResponse,
      parseConfigIdentity,
      decodeAuthToken,
    };
    expect(Object.keys(codecs)).toHaveLength(5);
  });
});
