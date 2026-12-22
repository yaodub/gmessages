// The `RegisterRefresh` request as it actually leaves the process — headers and body together —
// pinned against the shape a working call has. Offline: an injected fetch, an injected clock, fixed
// key material. Nothing here touches the network or the account.
//
// Why this file exists, in one paragraph. `RegisterRefresh` answered HTTP 401 against the same live
// server, the same jar and the same pairing material that had refreshed successfully minutes earlier.
// The body turned out to be innocent: its envelope is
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

import { readFileSync } from "node:fs";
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
  signRegisterRefresh,
} from "../src/session/codecs.js";
import type { CookieJar } from "../src/session/cookies.js";
import { parseLossless } from "../src/codec/json.js";
import { loadOracle } from "./js-oracle.js";
import { BUILD, S, readCapture } from "./oracle-symbols.js";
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

/** A fixed, synthetic key, so the signature bytes below are reproducible. Never a real one. */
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
    // caused it. One line.
    expect(refreshRequest().headers["origin"]).toBe(MESSAGES_ORIGIN);
  });

  test("presents the cookie itself, narrowed to what the cookie jar presents", () => {
    const cookie = refreshRequest().headers["cookie"] ?? "";
    expect(cookie).toContain("__Secure-1PSIDTS=sidts-value");
    expect(cookie).toContain("SAPISID=sapisid-value");
    // A counter this does not rotate must not travel.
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
    expect(body[12]).toEqual([]); // field 13, three proto3 defaults and no stored device id
    expect(body[15]).toBe(2); // field 16, unconditional on every refresh
  });

  test("puts the held token at header field 6, where the relay looks for it", () => {
    const header = slots()[0] as unknown[];
    expect(header[0]).toBe(REQUEST_ID);
    expect(header[2]).toBe(RELAY_NETWORK);
    expect(header[5]).toBe(TOKEN_B64);
  });

  test("signs `requestId:timestamp` in MICROseconds, and nothing else verifies", () => {
    // The units question, settled offline rather than by another live call. Micros and millis both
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
    // determinism buys is a test that can assert the exact signature bytes.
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
    // pblite writes bytes as base64, which is the wrong shape at this slot. `measured.proto` declares
    // `config_version` as a real submessage, so the type system refuses bytes at compile time — a
    // stronger guarantee than a runtime throw. What is left to assert is the shape on the wire.
    const header = createAuthHeader({ requestId: REQUEST_ID, tachyonAuthToken: TOKEN_BYTES });
    expect(Array.isArray(encodeAuthHeader(header)[6])).toBe(true);
  });
});

describe("the advertised build", () => {
  test("is the build this package is pinned to", () => {
    // The page injects the date (`window.MW_CONFIG` opens with it) and the pin's manifest records it. Read
    // from the tracked pin, not from whichever capture a run selects, so the constant cannot fall a
    // re-pin behind without this failing.
    const manifest = JSON.parse(
      readFileSync(new URL("../capture/MANIFEST.json", import.meta.url), "utf8"),
    ) as { clientVersion: string };
    const pad = (n: number): string => String(n).padStart(2, "0");
    expect(`${CLIENT_VERSION.year}${pad(CLIENT_VERSION.month)}${pad(CLIENT_VERSION.day)}`).toBe(
      manifest.clientVersion,
    );
    expect(CLIENT_VERSION).toEqual({ year: 2026, month: 12, day: 18, v1: 4, v2: 6 });
  });
});

// ── the stored device id ─────────────────────────────────────────────────────────────────────────────
//
// Through the 2026-09-18 build the Gaia provider's pre-send hook was the base class's no-op, and the
// inner message at field 13 left as the three empty values the base builder gives it. From 2026-12-18
// the provider overrides the hook: it clones the inner message, sets the device id it stored at sign-in
// on field 1, asks the attestation service for a token, sets that at field 39 or clears the slot, and
// writes the clone back, all before the request is signed.
//
// The hook is an async method that runs the attestation program in the middle, which cannot run here
// and is not wanted. So, as with the sign-in attestation (pairing-signin.test.ts), its statements are
// transcribed below, proven to be the capture's own text, and run in the bundle's scope against
// Google's own request class: the clone, the device setter, the arm that CLEARS field 39 (what the hook
// does when the attestation service yields nothing) and the write-back. This library sends that shape,
// and never the token.

const DEVICE_UUID = "0f9c1b2a-3d4e-5f60-7182-93a4b5c6d7e8";
const DEVICE_ID = `messages-web-${DEVICE_UUID}`;

interface RefreshDeviceStep {
  /** A literal inside the hook that occurs once in the base: where the hook is. */
  readonly anchor: string;
  /** Reads `a`, the request. Declares `e`, the clone of its field-13 message. */
  readonly cloneStatement: string;
  /** Reads `e` and `f`, the stored device message. */
  readonly deviceStatement: string;
  /** The hook's `token ? set : clear` on field 39, and its write-back of `e`. Reads `c`, the token. */
  readonly attachStatement: string;
}

/**
 * The hook per build, `null` where the provider has none. Minified names, so they move on a rebuild; a
 * build with no row fails the suite rather than skipping it.
 */
const REFRESH_DEVICE_STEPS: Readonly<Record<string, RefreshDeviceStep | null>> = {
  "20260730": null,
  "20260918": null,
  "20261218": {
    anchor: 'new Map([["deviceId", f.getId()]])', // mw_b:62340-62342
    cloneStatement:
      "var c, d, e = (d = (c = _.V(a, _.LA, 13)) == null ? void 0 : c.clone()) != null ? d : new _.LA;", // mw_b:62335-62336
    deviceStatement: "_.KA(e, f);", // mw_b:62339
    attachStatement: "? _.fq(e, 39, _.MA, c): _.As(e, 39, _.MA); _.W(a, 13, e)", // mw_b:62350-62351
  },
};

const squash = (text: string): string => text.replace(/\s+/g, "");

function refreshDeviceStep(): RefreshDeviceStep | null {
  const step = REFRESH_DEVICE_STEPS[BUILD.clientVersion];
  if (step === undefined) {
    throw new Error(
      `refresh differential: no row for build '${BUILD.clientVersion}'. Read the Gaia provider's pre-send ` +
        "hook in the new capture and add one; `null` only if the provider does not override the hook.",
    );
  }
  return step;
}

interface GoogleMessage {
  toJSON(): unknown;
}

/** Google's own refresh request, built by its own setters, before the provider's hook has run. */
function googleRefreshRequest(signature: Uint8Array): GoogleMessage {
  const oracle = loadOracle();
  /* eslint-disable @typescript-eslint/no-explicit-any */
  const get = (name: string): any => oracle.get(name);
  const header = new (get(S.authHeader))();
  get(S.setString)(header, 1, REQUEST_ID);
  get(S.setString)(header, 3, RELAY_NETWORK);
  get(S.setBytes)(header, 6, TOKEN_BYTES);
  const clientInfo = new (oracle.local<any>(S.clientInfo))();
  get(S.setInt32)(clientInfo, 3, CLIENT_VERSION.year);
  get(S.setInt32)(clientInfo, 4, CLIENT_VERSION.month);
  get(S.setInt32)(clientInfo, 5, CLIENT_VERSION.day);
  get(S.setEnum)(clientInfo, 7, CLIENT_VERSION.v1);
  get(S.setEnum)(clientInfo, 9, CLIENT_VERSION.v2);
  get(S.setMessage)(header, 7, clientInfo);

  const request = new (get(S.refreshRequest))();
  request[S.setHeaderMethod](header);
  get(S.setInt64)(request, 3, Number(SIGNED_AT));
  get(S.setBytes)(request, 4, signature);
  // The base builder's inner message: three empty values, every one a proto3 default.
  const inner = new (get(S.registerInner))();
  get(S.setString)(inner, 3, "");
  get(S.setBytes)(inner, 4, "");
  get(S.setString)(inner, 5, "");
  get(S.setMessage)(request, 13, inner);
  get(S.setEnum)(request, 16, 2);
  /* eslint-enable @typescript-eslint/no-explicit-any */
  return request as GoogleMessage;
}

const jsonOf = (message: GoogleMessage): string =>
  (message as unknown as Record<string, () => string>)[S.jsonSerializeMethod]!.call(message);

/** A bundle symbol that is an export, a module local, or (where Google inlined it) an expression. */
function symbol<T>(name: string): T {
  const oracle = loadOracle();
  if (!/^[A-Za-z_$][\w$]*$/.test(name)) return oracle.compose<T>(name);
  return ((oracle.exports as Record<string, unknown>)[name] ?? oracle.local<T>(name)) as T;
}

/** The device message Google's client stores at sign-in and reads back in the hook. */
const googleStoredDevice = (): GoogleMessage =>
  symbol<(m: GoogleMessage, id: string) => GoogleMessage>(S.deviceIdWithId)(
    symbol<() => GoogleMessage>(S.deviceIdBlank)(),
    DEVICE_ID,
  );

const buildRefreshWithDevice = createRegisterRefreshBuilder({
  privateKey: PRIVATE_KEY,
  currentToken: () => TOKEN_BYTES,
  network: RELAY_NETWORK,
  newRequestId: () => REQUEST_ID,
  deviceId: () => DEVICE_ID,
});

describe("the stored device id the refresh carries", () => {
  const step = refreshDeviceStep();

  test("rides at field 13.1 as the device message sign-in sends: type 3 and the whole id", () => {
    const body = slotsOf(buildRefreshWithDevice(SIGNED_AT));
    expect(body).toHaveLength(16);
    expect(body[12]).toEqual([[3, DEVICE_ID]]);
    // Field 39, the attestation, is not sent: the inner message ends at its first slot.
    expect(body[12] as unknown[]).toHaveLength(1);
    // Nothing else moved.
    const without = slotsOf(buildRefresh(SIGNED_AT));
    expect(body.filter((_slot, i) => i !== 12)).toEqual(without.filter((_slot, i) => i !== 12));
  });

  test("a session with no stored id sends the inner message empty, exactly as before", () => {
    for (const deviceId of [() => undefined, () => ""]) {
      const build = createRegisterRefreshBuilder({
        privateKey: PRIVATE_KEY,
        currentToken: () => TOKEN_BYTES,
        network: RELAY_NETWORK,
        newRequestId: () => REQUEST_ID,
        deviceId,
      });
      expect(build(SIGNED_AT)).toBe(buildRefresh(SIGNED_AT));
      expect(slotsOf(build(SIGNED_AT))[12]).toEqual([]);
    }
  });

  test("is read per call, so a session that gains one mid-run starts sending it", () => {
    let held: string | undefined;
    const build = createRegisterRefreshBuilder({
      privateKey: PRIVATE_KEY,
      currentToken: () => TOKEN_BYTES,
      newRequestId: () => REQUEST_ID,
      deviceId: () => held,
    });
    expect(slotsOf(build(SIGNED_AT))[12]).toEqual([]);
    held = DEVICE_ID;
    expect(slotsOf(build(SIGNED_AT))[12]).toEqual([[3, DEVICE_ID]]);
  });

  test("is outside what the signature covers", () => {
    // Google signs `${requestId}:${timestamp}` and nothing else, so the device id neither needs nor gets
    // a new signature: the bytes are identical with and without it, and verify over the same string.
    const withDevice = slotsOf(buildRefreshWithDevice(SIGNED_AT));
    const without = slotsOf(buildRefresh(SIGNED_AT));
    expect(withDevice[3]).toBe(without[3]);
    const signature = new Uint8Array(Buffer.from(withDevice[3] as string, "base64"));
    expect(
      p256.verify(signature, sha256(utf8ToBytes(`${REQUEST_ID}:${SIGNED_AT}`)), p256.getPublicKey(PRIVATE_KEY), {
        prehash: false,
        format: "der",
      }),
    ).toBe(true);
  });

  test.skipIf(step !== null)("before the hook existed, Google's own request carried no device either", () => {
    const signature = signRegisterRefresh(PRIVATE_KEY, REQUEST_ID, SIGNED_AT);
    expect(buildRefresh(SIGNED_AT)).toBe(jsonOf(googleRefreshRequest(signature)));
  });

  describe.skipIf(step === null)("against the Gaia provider's own pre-send hook", () => {
    const hook = step!;
    /**
     * Google's hook with the attestation call cut out. The hook reuses `c` (a temporary in the clone,
     * then `(c = await <the attestation call>) ? set : clear`), so the stand-in for that call's result
     * is assigned in the same place, after the clone has finished with the name.
     */
    const runHook = (request: GoogleMessage, token: GoogleMessage | undefined): void => {
      loadOracle().compose<(a: GoogleMessage, f: GoogleMessage, token: GoogleMessage | undefined) => void>(
        `(a, f, token) => { ${hook.cloneStatement} ${hook.deviceStatement} (c = token) ${hook.attachStatement} }`,
      )(request, googleStoredDevice(), token);
    };

    test("the transcribed statements are the capture's own, together, in the hook", () => {
      const base = squash(readCapture(BUILD.base));
      const anchor = squash(hook.anchor);
      const at = base.indexOf(anchor);
      expect(at, "the hook's anchor").toBeGreaterThan(0);
      expect(base.indexOf(anchor, at + 1), "the anchor is unique").toBe(-1);
      // One method, a few hundred characters either side of the anchor once whitespace is gone.
      const around = base.slice(at - 300, at + 400);
      const clone = around.indexOf(squash(hook.cloneStatement));
      const device = around.indexOf(squash(hook.deviceStatement));
      const attach = around.indexOf(squash(hook.attachStatement));
      expect(clone, "the clone").toBeGreaterThanOrEqual(0);
      expect(device, "the device setter").toBeGreaterThan(clone);
      expect(around.indexOf(anchor), "the anchor").toBeGreaterThan(device);
      expect(attach, "the attach and write-back").toBeGreaterThan(around.indexOf(anchor));
    });

    test("the whole request is byte-identical once the hook has set the device and cleared the token", () => {
      const signature = signRegisterRefresh(PRIVATE_KEY, REQUEST_ID, SIGNED_AT);
      const request = googleRefreshRequest(signature);
      const before = jsonOf(request);
      // Before the hook, Google's request is the device-less body this library sent until now.
      expect(before).toBe(buildRefresh(SIGNED_AT));

      runHook(request, undefined);
      expect(buildRefreshWithDevice(SIGNED_AT)).toBe(jsonOf(request));
      // Non-vacuousness: the hook changed the request.
      expect(jsonOf(request)).not.toBe(before);
    });

    test("with a token the hook adds field 39, which this library deliberately does not send", () => {
      // The divergence, asserted rather than hidden. A stand-in token (a second device message; any
      // message will do) lands at inner field 39 on Google's side; everything before it still matches.
      const signature = signRegisterRefresh(PRIVATE_KEY, REQUEST_ID, SIGNED_AT);
      const request = googleRefreshRequest(signature);
      runHook(request, googleStoredDevice());
      const theirs = JSON.parse(jsonOf(request)) as unknown[];
      const mine = slotsOf(buildRefreshWithDevice(SIGNED_AT));
      const theirInner = theirs[12] as unknown[];
      const myInner = mine[12] as unknown[];
      expect(theirInner).toHaveLength(39);
      expect(theirInner[38]).toEqual([3, DEVICE_ID]);
      expect(myInner).toHaveLength(1);
      expect(theirInner[0]).toEqual(myInner[0]);
      expect(theirInner.slice(1, 38).every((slot) => slot === null)).toBe(true);
      expect(mine.filter((_slot, i) => i !== 12)).toEqual(theirs.filter((_slot, i) => i !== 12));
    });
  });
});

describe("what still differs from Google's own request, on purpose", () => {
  test("field 2, the current browser device, stays absent", () => {
    // Google's own Gaia path leaves it empty: its builders set fields 13, 3, 4 and 16, and the provider's
    // pre-send hook rewrites field 13 alone. The bisect above settles it from the other end, since a
    // request carrying the version and NO device at field 2 is answered with a token. Filling this slot
    // would mean inventing state to satisfy nothing.
    expect(slotsOf(buildRefresh(SIGNED_AT))[1]).toBeNull();
    expect(slotsOf(buildRefreshWithDevice(SIGNED_AT))[1]).toBeNull();
  });

  test("inner field 39, the browser attestation, is never sent", () => {
    // Google's provider sets one on every refresh when its attestation service yields a token. This
    // library does not mint one; a relay that insists answers with the attestation challenge, which the
    // session reports instead of retrying.
    for (const body of [buildRefresh(SIGNED_AT), buildRefreshWithDevice(SIGNED_AT)]) {
      expect((slotsOf(body)[12] as unknown[]).length).toBeLessThan(39);
    }
  });
});

function slotsOf(body: string): unknown[] {
  return parseLossless(body) as unknown[];
}
