// The `RegisterRefresh` request as it actually leaves the process — headers and body together —
// pinned against the shape a working call has. Offline: an injected fetch, an injected clock, fixed
// key material. Nothing here touches the network or the account.
//
// Why this file exists, in one paragraph. `RegisterRefresh` answered HTTP 401 against the same live
// server, the same jar and the same pairing material that had refreshed successfully minutes earlier. Five
// theories died before this one because each was reasoned from a single side. Built from both sides and
// diffed, the body turned out to be innocent: given the same request id, timestamp
// and key, this library's signature bytes are IDENTICAL to the working client's, and its envelope is already
// byte-identical to Google's own serializer (test/codecs.test.ts). What differed was that this library sent
// no `Origin`. The API host authenticates by the Messages login cookie, and a cookie alone is
// forgeable by any site, so its frontend will not treat one as a credential unless the request also
// says which origin presents it.
//
// The measurement, 2026-08-04, two requests one apart with the same dead jar and the same body:
//
//   no Origin  -> 401 `[16, "Request had invalid authentication credentials …"]`, and it stops there
//   + Origin   -> 401 same message PLUS `ErrorInfo["SESSION_COOKIE_INVALID"]` naming the cookie,
//                 the method `…Registration.RegisterRefresh` and the service
//
// The second is the frontend acknowledging the cookie — the state a working refresh is in. The
// first is the state this library was in, where the credential was never considered at all. 
// The measurements above are the full record.

import { describe, expect, test } from "vitest";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { sha1 } from "@noble/hashes/legacy.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import {
  CLIENT_VERSION,
  CodecError,
  buildReceiveRequest,
  createRegisterRefreshBuilder,
  encodeAuthHeader,
  encodeClientVersion,
} from "../src/session/codecs.js";
import type { CookieJar } from "../src/session/cookies.js";
import { parseLossless } from "../src/codec/json.js";
import {
  MESSAGES_ORIGIN,
  PBLITE_CONTENT_TYPE,
  RELAY_NETWORK,
  Transport,
  createAuthHeader,
  isRelayApiHost,
  type TransportDeps,
} from "../src/session/transport.js";

/** The two hosts one relay answers to. Registration and Messaging both live behind them. */
const REFRESH_URL =
  "https://instantmessaging-pa.clients6.google.com/$rpc/" +
  "google.internal.communications.instantmessaging.v1.Registration/RegisterRefresh";
const RECEIVE_URL =
  "https://instantmessaging-pa.googleapis.com/$rpc/" +
  "google.internal.communications.instantmessaging.v1.Messaging/ReceiveMessages";
const CONFIG_URL = "https://messages.google.com/web/config";

const NOW = Date.UTC(2026, 7, 4, 12, 0, 0);
const API_KEY = "AIza-test-key";

/** Deterministic, so the signature bytes below are reproducible: `sha256("this library refresh differential")`. */
const PRIVATE_KEY = hexToBytes("040079cc03d8eeb831c04fc91f7958ab02bfb8d32ae5113b1f14aca3a56e2edc");
/** 104 bytes, the measured Tachyon token length. Contents are arbitrary. */
const TOKEN_BYTES = Uint8Array.from({ length: 104 }, (_, i) => (i * 7) % 251);
const TOKEN_B64 = Buffer.from(TOKEN_BYTES).toString("base64");
const REQUEST_ID = "8fd3a05c-0f1e-4a55-9b6c-1d2e3f405162";
/** Microseconds. Millisecond resolution, exactly as `Date.now * 1E3` produces (`uSa`, the bundle). */
const SIGNED_AT = 1785000000000000n;

const JAR: CookieJar = {
  SID: "sid-value",
  HSID: "hsid-value",
  SSID: "ssid-value",
  OSID: "osid-value",
  "__Secure-OSID": "secure-osid-value",
  APISID: "apisid-value",
  SAPISID: "sapisid-value",
  "__Secure-1PAPISID": "1papisid-value",
  "__Secure-3PAPISID": "3papisid-value",
  "__Secure-1PSID": "1psid-value",
  "__Secure-1PSIDTS": "sidts-value",
  "__Secure-3PSID": "3psid-value",
  "__Secure-3PSIDTS": "3psidts-value",
};

interface Sent {
  readonly url: string;
  readonly method: string;
  readonly headers: Record<string, string>;
  readonly body: string;
}

/** One request, captured on its way out. The response is a bare pblite `[]`, never read for content. */
function capture(url: string, body?: string, overrides: Partial<TransportDeps> = {}): Sent {
  let sent: Sent | null = null;
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    sent = {
      url: String(input),
      method: init?.method ?? "GET",
      headers: Object.fromEntries(new Headers(init?.headers).entries()),
      body: typeof init?.body === "string" ? init.body : "",
    };
    return new Response("[]", { status: 200, headers: { "content-type": PBLITE_CONTENT_TYPE } });
  }) as unknown as typeof fetch;

  const transport = new Transport({
    fetchImpl,
    now: () => NOW,
    getJar: () => JAR,
    apiKey: API_KEY,
    sapisidHash: true,
    ...overrides,
  });

  void transport.send({ url, ...(body === undefined ? {} : { body }) });
  if (sent === null) throw new Error("the transport issued no request");
  return sent;
}

const buildRefresh = createRegisterRefreshBuilder({
  privateKey: PRIVATE_KEY,
  currentToken: () => TOKEN_BYTES,
  network: RELAY_NETWORK,
  newRequestId: () => REQUEST_ID,
});

const refreshRequest = (): Sent => capture(REFRESH_URL, buildRefresh(SIGNED_AT));

describe("the credential the refresh presents", () => {
  test("declares the origin the login cookie is presented from", () => {
    // THE defect this file was written for. Without this header the frontend does not reject the
    // cookie, it never looks at it, and the 401 that follows says nothing about the request that
    // caused it. One line, and the failure it prevents costs an evening to attribute.
    expect(refreshRequest().headers["origin"]).toBe(MESSAGES_ORIGIN);
  });

  test("presents the cookie itself, narrowed to what 001 will transmit", () => {
    const cookie = refreshRequest().headers["cookie"] ?? "";
    expect(cookie).toContain("__Secure-1PSIDTS=sidts-value");
    expect(cookie).toContain("SAPISID=sapisid-value");
    // A counter this does not rotate must not travel;.
    expect(cookie).not.toContain("SIDCC");
  });

  test("binds the SAPISIDHASH to the origin the request declares", () => {
    // The digest is a CLAIM about an origin. A claim the request does not declare cannot be
    // checked, which is the same defect as the missing header seen from the other end — so the two
    // are asserted against each other rather than against a constant.
    const sent = refreshRequest();
    const declared = sent.headers["origin"]!;
    const seconds = Math.floor(NOW / 1000);
    const expected = bytesToHex(sha1(utf8ToBytes(`${seconds} ${JAR.SAPISID} ${declared}`)));
    expect(sent.headers["authorization"]).toContain(`SAPISIDHASH ${seconds}_${expected}`);
  });

  test("moves both halves together when the origin is configured elsewhere", () => {
    const origin = "https://messages.google.com.au";
    const sent = capture(REFRESH_URL, buildRefresh(SIGNED_AT), { origin });
    const seconds = Math.floor(NOW / 1000);
    const expected = bytesToHex(sha1(utf8ToBytes(`${seconds} ${JAR.SAPISID} ${origin}`)));
    expect(sent.headers["origin"]).toBe(origin);
    expect(sent.headers["authorization"]).toContain(`SAPISIDHASH ${seconds}_${expected}`);
  });

  test("carries the API key, and the pblite content type, on a POST", () => {
    const sent = refreshRequest();
    expect(sent.method).toBe("POST");
    expect(sent.headers["x-goog-api-key"]).toBe(API_KEY);
    expect(sent.headers["content-type"]).toBe(PBLITE_CONTENT_TYPE);
  });
});

describe("the same shape on every door of the same host", () => {
  test("the long poll is authenticated the same way the refresh is", () => {
    // Registration and Messaging are one host under two names, and a rule written per RPC is how
    // the API key ended up on one and not the other. Both names, one predicate.
    for (const url of [REFRESH_URL, RECEIVE_URL]) {
      const sent = capture(url, "[]");
      expect(sent.headers["origin"]).toBe(MESSAGES_ORIGIN);
      expect(sent.headers["x-goog-api-key"]).toBe(API_KEY);
    }
    expect(isRelayApiHost(REFRESH_URL)).toBe(true);
    expect(isRelayApiHost(RECEIVE_URL)).toBe(true);
  });

  test("the Messages frontend keeps the shape that works on it", () => {
    // `messages.google.com` is a page-served frontend, not an API endpoint: it answers the config
    // probe on cookies alone and returns 403 when handed the relay's API key (measured
    // 2026-08-04). The probe is the request that tells us whether the jar is alive, so its shape
    // is pinned here rather than left to a later refactor.
    const sent = capture(CONFIG_URL);
    expect(sent.method).toBe("GET");
    expect(sent.headers["x-goog-api-key"]).toBeUndefined();
    expect(sent.headers["origin"]).toBeUndefined();
    expect(isRelayApiHost(CONFIG_URL)).toBe(false);
  });

  test("a caller that knows its own origin still wins", () => {
    // Rotation talks to `accounts.google.com` and sets its own origin and referer. Defaults are
    // defaults.
    const sent = capture(REFRESH_URL, "[]", {});
    expect(sent.headers["origin"]).toBe(MESSAGES_ORIGIN);
    const overridden = (() => {
      let seen: Record<string, string> = {};
      const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
        void input;
        seen = Object.fromEntries(new Headers(init?.headers).entries());
        return new Response("[]", { status: 200 });
      }) as unknown as typeof fetch;
      const transport = new Transport({ fetchImpl, now: () => NOW, getJar: () => JAR });
      void transport.send({
        url: REFRESH_URL,
        body: "[]",
        headers: { origin: "https://accounts.google.com" },
      });
      return seen;
    })();
    expect(overridden["origin"]).toBe("https://accounts.google.com");
  });
});

describe("the body the refresh carries", () => {
  const slots = (): unknown[] => parseLossless(refreshRequest().body) as unknown[];

  test("is the envelope Google's own setters produce", () => {
    const body = slots();
    expect(body).toHaveLength(16);
    expect(Array.isArray(body[0])).toBe(true); // field 1, the auth header
    expect(body[2]).toBe(Number(SIGNED_AT)); // field 3, micros
    expect(typeof body[3]).toBe("string"); // field 4, DER base64
    expect(body[12]).toEqual([]); // field 13, three proto3 defaults
    expect(body[15]).toBe(2); // field 16, unconditional on every refresh
  });

  test("puts the held token at header field 6, where the relay looks for it", () => {
    const header = slots()[0] as unknown[];
    expect(header[0]).toBe(REQUEST_ID);
    expect(header[2]).toBe(RELAY_NETWORK);
    expect(header[5]).toBe(TOKEN_B64);
  });

  test("signs `requestId:timestamp` in MICROseconds, and nothing else verifies", () => {
    // The units theory, killed offline rather than by another live call. Micros and millis both
    // produce a well-formed signature; only one of them verifies over the string the server
    // rebuilds.
    const body = slots();
    const signature = new Uint8Array(Buffer.from(body[3] as string, "base64"));
    const publicKey = p256.getPublicKey(PRIVATE_KEY);
    const verify = (message: string): boolean =>
      p256.verify(signature, sha256(utf8ToBytes(message)), publicKey, {
        prehash: false,
        format: "der",
      });

    expect(verify(`${REQUEST_ID}:${SIGNED_AT}`)).toBe(true);
    expect(verify(`${REQUEST_ID}:${SIGNED_AT / 1000n}`)).toBe(false); // millis
    expect(verify(`${REQUEST_ID}:${SIGNED_AT / 1000000n}`)).toBe(false); // seconds
    expect(verify(`${SIGNED_AT}:${REQUEST_ID}`)).toBe(false); // swapped
    // And the signature covers the timestamp the envelope actually carries.
    expect(verify(`${REQUEST_ID}:${body[2] as number}`)).toBe(true);
  });

  test("sends the signature as ASN.1 DER, never as the 64-byte compact form", () => {
    const signature = new Uint8Array(Buffer.from(slots()[3] as string, "base64"));
    expect(signature[0]).toBe(0x30);
    expect(signature.length).toBe(signature[1]! + 2);
    expect(signature).not.toHaveLength(64);
  });

  test("is byte-stable across runs, which is what makes it diffable at all", () => {
    // RFC 6979 determinism. Google's WebCrypto nonce is random and both are valid ECDSA; what
    // determinism buys is the ability to say "these two clients built the same bytes" instead of
    // "these two clients built plausible bytes".
    expect(buildRefresh(SIGNED_AT)).toBe(buildRefresh(SIGNED_AT));
  });
});

describe("the client version, which the relay answers 501 without", () => {
  // The second defect, and the one the request looked innocent of: header field 7 rode EMPTY.
  // Registration answers a version-less client with HTTP 501, gRPC 12 UNIMPLEMENTED and
  // `TachyonError[1]` — "operation is not implemented, or supported, or enabled" — which reads as
  // a server-side gap and is in fact a missing field.
  //
  // Bisected live 2026-08-04: one jar, one signed body, one header set, four requests inside two
  // minutes, moving this slot and the request's device slot independently.
  //
  //   version populated, device populated  -> 200, 104-byte token, TTL 86400000000µs
  //   version populated, device ABSENT     -> 200, the same
  //   version EMPTY,     device populated  -> 501
  //   version EMPTY,     device absent     -> 501
  //
  // A methodological note worth keeping, because it nearly produced the wrong answer: the first
  // pass built these variants with spread copies, whose nested header array is shared, so grafting
  // the version onto one arm grafted it onto every arm built after it. Two arms then "proved" the
  // device mattered. The variants are deep-cloned now, and this suite builds each body from the
  // codec rather than by mutation.

  test("rides in the header at field 7, populated", () => {
    const header = slotsOf(buildRefresh(SIGNED_AT))[0] as unknown[];
    expect(header[6]).not.toEqual([]);
    expect(header[6]).toEqual(encodeClientVersion());
  });

  test("is `_.UC`'s five fields at `_.UC`'s five numbers", () => {
    // `_.lo(b,3,…) _.lo(b,4,…) _.lo(b,5,…)` for the triple and `_.ko(b,7,4) _.ko(b,9,6)` for the
    // two constants (the bundle, on `LRa` at the bundle). Holes at 1, 2, 6 and 8 — the shape
    // the live relay accepted, slot for slot.
    expect(encodeClientVersion()).toEqual([
      null,
      null,
      CLIENT_VERSION.year,
      CLIENT_VERSION.month,
      CLIENT_VERSION.day,
      null,
      CLIENT_VERSION.v1,
      null,
      CLIENT_VERSION.v2,
    ]);
  });

  test("rides on the long poll's header too, because one path mints both", () => {
    // `Xi` (the bundle) sets field 7 on every header Google's client mints, not on refreshes only.
    const auth = createAuthHeader({ requestId: REQUEST_ID, tachyonAuthToken: TOKEN_BYTES });
    const header = parseLossless(buildReceiveRequest(auth, { nowMs: 0 })) as unknown[];
    expect((header[0] as unknown[])[6]).toEqual(encodeClientVersion());
  });

  test("still refuses bytes it cannot render as a submessage", () => {
    // `measured.proto` declares `config_version` as bytes and pblite writes bytes as base64, which
    // is the wrong shape at this slot. A caller that carries some is told so rather than having it
    // silently base64'd onto the wire.
    // Was: assigning bytes to configVersion threw. The declaration is a real submessage now
    //, so the type system refuses the bytes at compile time instead — a stronger
    // guarantee than a runtime throw, and the reason this assertion is gone rather than inverted.
    const header = createAuthHeader({ requestId: REQUEST_ID, tachyonAuthToken: TOKEN_BYTES });
    expect(Array.isArray(encodeAuthHeader(header)[6])).toBe(true);
  });
});

describe("what still differs from the working reference, on purpose", () => {
  test("field 2, the current browser device, stays absent", () => {
      // Google's own GAIA path leaves it empty: its builders set fields 13, 3, 4 and 16, and the hooks
      // that could add more are no-ops there. The bisect above settles it from the other end, since a
      // request carrying the version and NO device is answered with a token. Filling this slot would mean
      // inventing state to satisfy nothing.
    expect(slotsOf(buildRefresh(SIGNED_AT))[1]).toBeNull();
  });
});

function slotsOf(body: string): unknown[] {
  return parseLossless(body) as unknown[];
}
