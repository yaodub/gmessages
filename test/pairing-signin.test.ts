// The sign-in request, differentialled against Google's own builder.
//
// This body cannot be checked by the descriptor oracle: its message has no binary descriptor, because
// the RPC serializes it with `toJSON()`. So there is no compiler to ask what field 36 is, and a
// hand-built pblite array could be confidently wrong in a way nothing else here would catch.
//
// What IS available is `signInBuilder`, the function Google's client builds this request with. It reads
// its arguments as plain property bags, so it can be called directly with the same inputs and its
// output compared slot for slot. That is a stronger check than any schema would give: it compares
// against the encoder that actually talks to the relay.
//
// Coordinates: `signInBuilder`, `signInNonceBuilder`, `deviceIdBlank`, `deviceIdWithId` (and the
// builder's call shape) are minified names into one build and move on a rebuild; oracle-symbols.ts
// names them per build. Where Google inlined one of them, the table carries the inlined statement.

import { describe, expect, test } from "vitest";
import { extractFunction, loadOracle } from "./js-oracle.js";
import { BUILD, S, readCapture } from "./oracle-symbols.js";
import { encodeAttestation } from "../src/pairing/attestation.js";
import {
  buildSignInGaiaRequest,
  createDeviceId,
  encodeSignInNonce,
  parseSignInGaiaResponse,
  SignInError,
  SIGN_IN_MODE_DEVICE_LIST,
  SIGN_IN_MODE_TOKEN,
  SIGN_IN_NONCE_BYTES,
} from "../src/pairing/sign-in.js";
import { RELAY_NETWORK } from "../src/session/transport.js";

/** A fixed nonce, so both encoders see identical input. */
const NONCE = new Uint8Array(
  Array.from({ length: SIGN_IN_NONCE_BYTES }, (_unused, i) => (i * 7 + 3) & 0xff),
);
const UUID = "0f9c1b2a-3d4e-5f60-7182-93a4b5c6d7e8";

interface GoogleMessage {
  toJSON(): unknown;
}

/** The message's own pblite-JSON serializer (`serialize()` until 20261218), by its per-build name. */
const jsonOf = (message: GoogleMessage): string =>
  (message as unknown as Record<string, () => string>)[S.jsonSerializeMethod]!.call(message);

/** The message's own binary serializer (`ha()` in 20260730), by its per-build name. */
const binary = (message: GoogleMessage): Uint8Array =>
  (message as unknown as Record<string, () => Uint8Array>)[S.serializeMethod]!.call(message);

/**
 * Resolve a bundle symbol whether it is exported or module-local — or, where Google inlined the
 * function into its caller, evaluate the table's transcription of that statement in the base scope.
 *
 * `deviceIdBlank` is an export and `signInBuilder` a local, and which is which is a fact about
 * Closure's output rather than about the protocol. Asking one way only reports half the symbols as
 * missing.
 */
function symbol<T>(name: string): T {
  const oracle = loadOracle();
  if (!/^[A-Za-z_$][\w$]*$/.test(name)) return oracle.compose<T>(name);
  const exported = (oracle.exports as Record<string, unknown>)[name];
  return (exported ?? oracle.local<T>(name)) as T;
}

describe("the sign-in request against Google's own builder", () => {
  test("the nonce blob matches, nested encoding included", () => {
    // `signInNonceBuilder` wraps the random bytes in a message; its binary serializer serializes it.
    // The request carries THAT, not the bytes — which is the mistake this test exists to catch.
    const build = symbol<(b: Uint8Array) => GoogleMessage>(S.signInNonceBuilder);
    const theirs = Buffer.from(binary(build(NONCE))).toString("base64");
    expect(encodeSignInNonce(NONCE)).toBe(theirs);

    // Non-vacuousness: the raw bytes are NOT what goes on the wire.
    expect(encodeSignInNonce(NONCE)).not.toBe(Buffer.from(NONCE).toString("base64"));
  });

  test("the device id matches", () => {
    const blank = symbol<() => GoogleMessage>(S.deviceIdBlank);
    const withId = symbol<(m: GoogleMessage, id: string) => GoogleMessage>(S.deviceIdWithId);
    const theirs = withId(blank(), `messages-web-${UUID}`).toJSON();
    expect(createDeviceId(UUID)).toEqual(theirs);
  });

  test("the whole request body matches Google's builder EXCEPT the config version the wire demands", () => {
    const googleBuild = symbol<(...args: Record<string, unknown>[]) => Promise<GoogleMessage>>(
      S.signInBuilder,
    );
    const blank = symbol<() => GoogleMessage>(S.deviceIdBlank);
    const withId = symbol<(m: GoogleMessage, id: string) => GoogleMessage>(S.deviceIdWithId);
    const nonceBuild = symbol<(b: Uint8Array) => GoogleMessage>(S.signInNonceBuilder);

    const init = {
      // The token mode, matching this client's default. Zero, which Google's serializer drops, so
      // both bodies end up with no mode field at all.
      mode: SIGN_IN_MODE_TOKEN,
      deviceId: withId(blank(), `messages-web-${UUID}`),
      [S.signInNonceKey]: binary(nonceBuild(NONCE)),
    };
    // The builder's call shape is per build: 20260730 read the network from a leading service
    // argument; 20260918 takes the init bag alone and writes the network as a literal.
    const args =
      S.signInServiceNetworkKey === null ? [init] : [{ [S.signInServiceNetworkKey]: RELAY_NETWORK }, init];

    return googleBuild(...args).then((message) => {
      const theirs = JSON.parse(jsonOf(message)) as unknown[];
      const mine = JSON.parse(buildSignInGaiaRequest({ deviceUuid: UUID, nonce: NONCE })) as unknown[];

      // Everything past the header is identical.
      expect(mine.slice(1)).toEqual(theirs.slice(1));

      // The header is identical too, apart from ONE deliberate addition. Google's builder sets no config
      // version; the live relay answers HTTP 400 TachyonError 1 without one, and 200 with it. So this
      // asserts the divergence rather than hiding it — if Google ever starts setting it, the extra slot
      // stops being ours and this test says so.
      const theirHeader = theirs[0] as unknown[];
      const myHeader = mine[0] as unknown[];
      expect(theirHeader[6] ?? null).toBeNull();
      expect(Array.isArray(myHeader[6])).toBe(true);
      // Compare the slots Google actually emits. Mine is longer only because pblite pads to the highest
      // populated field, and every slot between the network and the config version is a hole.
      expect(myHeader.slice(0, theirHeader.length)).toEqual(theirHeader);
      expect(myHeader.slice(theirHeader.length, 6).every((slot) => slot === null)).toBe(true);
    });
  });
});

// ── the attestation ──────────────────────────────────────────────────────────────────────────────────
//
// From 20261201 Google's client attaches a browser attestation to this request, in a step SEPARATE from
// the builder above: the builder's output is unchanged, and a second function sets a token message on
// the inner message's field 39 before the call goes out. The token class has no binary descriptor, so
// as with the request itself the only oracle is Google's own construction of it.
//
// That construction is the tail of an async function that first runs the attestation program, which
// cannot run here and is not wanted. So the table carries the tail's statements, this suite proves they
// are the capture's own text, and then runs them in the bundle's scope: Google's class, Google's
// setters, Google's serializer, and only the program's OUTPUT supplied by the test.
//
// Skipped on a build that has no such step (`attestation: null` in its row).

const A = S.attestation;
const squash = (text: string): string => text.replace(/\s+/g, "");

describe.skipIf(A === null)("the sign-in attestation against Google's own construction", () => {
  const att = A!;
  const ATTESTATION = { snapshot: "!snapshot-from-a-browser_-AbC123", nonce: "0123456789abcdefghijklmnopqrstuv" };
  const base = (): string => readCapture(BUILD.base);

  /** Google's token message for a program result, built by the transcribed tail of `tokenHost`. */
  const googleToken = (retry: boolean): GoogleMessage =>
    loadOracle().compose<(x: object, t: object) => GoogleMessage>(`(x, t) => { ${att.tokenStatements} }`)(
      { [att.snapshotKey]: ATTESTATION.snapshot, [att.nonceKey]: ATTESTATION.nonce },
      { [att.retryKey]: retry },
    );

  test("the transcribed statements are the capture's own, in the functions the table names", () => {
    // What is run below is typed into the table, so it is checked against the bytes first. Whitespace
    // is the beautifier's; everything else must match exactly.
    expect(squash(extractFunction(base(), att.tokenHost))).toContain(squash(att.tokenStatements));
    expect(squash(extractFunction(base(), att.attachHost))).toContain(squash(att.attachStatements));
  });

  test("the token message matches, first attempt and challenge answer", () => {
    for (const retry of [false, true]) {
      // Serialized, not compared as arrays: an unset slot is a hole on one side and absent on the other.
      expect(JSON.stringify(encodeAttestation(ATTESTATION, retry)), `retry=${retry}`).toBe(
        JSON.stringify(googleToken(retry).toJSON()),
      );
    }
    // Non-vacuousness: the two attempts differ, and the nonce does not ride as the text it is.
    expect(JSON.stringify(googleToken(true).toJSON())).not.toBe(JSON.stringify(googleToken(false).toJSON()));
    expect(JSON.stringify(googleToken(false).toJSON())).not.toContain(ATTESTATION.nonce);
  });

  test("the whole request matches once Google's own step has attached the token", async () => {
    const googleBuild = symbol<(...args: Record<string, unknown>[]) => Promise<GoogleMessage>>(S.signInBuilder);
    const blank = symbol<() => GoogleMessage>(S.deviceIdBlank);
    const withId = symbol<(m: GoogleMessage, id: string) => GoogleMessage>(S.deviceIdWithId);
    const nonceBuild = symbol<(b: Uint8Array) => GoogleMessage>(S.signInNonceBuilder);
    const attach = loadOracle().compose<(b: GoogleMessage, c: GoogleMessage) => void>(
      `(b, c) => { ${att.attachStatements} }`,
    );
    const init = {
      mode: SIGN_IN_MODE_TOKEN,
      deviceId: withId(blank(), `messages-web-${UUID}`),
      [S.signInNonceKey]: binary(nonceBuild(NONCE)),
    };
    const args =
      S.signInServiceNetworkKey === null ? [init] : [{ [S.signInServiceNetworkKey]: RELAY_NETWORK }, init];

    for (const retry of [false, true]) {
      const message = await googleBuild(...args);
      const before = jsonOf(message);
      attach(message, googleToken(retry));
      const theirs = JSON.parse(jsonOf(message)) as unknown[];
      const mine = JSON.parse(
        buildSignInGaiaRequest({ deviceUuid: UUID, nonce: NONCE, attestation: { value: ATTESTATION, retry } }),
      ) as unknown[];

      // Everything past the header is identical, the token at inner field 39 included. (The header
      // differs by the config version alone, which the builder differential above pins.)
      expect(mine.slice(1), `retry=${retry}`).toEqual(theirs.slice(1));
      const inner = theirs[1] as unknown[];
      expect(inner).toHaveLength(39);
      expect(JSON.stringify(inner[38])).toBe(JSON.stringify(googleToken(retry).toJSON()));
      // Non-vacuousness: the step changed the request, so the comparison is not of two unattested bodies.
      expect(jsonOf(message)).not.toBe(before);
    }
  });
});

describe("the sign-in request's own shape", () => {
  const body = () => JSON.parse(buildSignInGaiaRequest({ deviceUuid: UUID, nonce: NONCE }));

  test("the nonce sits at field 36, past thirty-four holes", () => {
    const inner = body()[1];
    expect(inner).toHaveLength(36);
    expect(typeof inner[35]).toBe("string");
    // Every slot between the device id and the nonce is a hole, not an empty value.
    expect(inner.slice(1, 35).every((slot: unknown) => slot === null)).toBe(true);
  });

  test("the header carries the network and a config version, and no token", () => {
    const header = body()[0];
    expect(header[2]).toBe(RELAY_NETWORK); // field 3
    expect(header[5] ?? null).toBe(null); // field 6, the token — there is none yet
    // Field 7. Measured requirement: without it the relay answers 400, with it 200.
    expect(Array.isArray(header[6])).toBe(true);
  });

  test("a wrong-length nonce is refused rather than padded", () => {
    expect(() => encodeSignInNonce(new Uint8Array(16))).toThrow(SignInError);
    expect(() => createDeviceId("")).toThrow(SignInError);
  });
});

describe("the sign-in response", () => {
  test("a token and its ttl are read out", () => {
    const result = parseSignInGaiaResponse([null, null, ["device-data"], ["tok", 3600000000]]);
    expect(result.tachyonToken).toBe("tok");
    expect(result.ttlMicros).toBe(3600000000n);
    expect(result.deviceData).toEqual(["device-data"]);
  });

  test("an int64 ttl above 2^53 survives as a string", () => {
    const huge = "9007199254740993";
    expect(parseSignInGaiaResponse([null, null, null, ["tok", huge]]).ttlMicros).toBe(BigInt(huge));
  });

  test("a missing or empty token throws instead of yielding a credential that authenticates as nobody", () => {
    expect(() => parseSignInGaiaResponse([null, null, null, null])).toThrow(SignInError);
    expect(() => parseSignInGaiaResponse([null, null, null, ["", 1]])).toThrow(SignInError);
    expect(() => parseSignInGaiaResponse([])).toThrow(SignInError);
  });
});

// ── choosing the phone ───────────────────────────────────────────────────────────────────────────────
//
// Google's rule (`Seb`, the bundle, L63353-63371): among device types 1 and 4, the ENABLED registration
// with the greatest status time. Measured 2026-12-21 on a live account with more than one phone registered:
// pairing addressed to one that was not the primary completed and was withdrawn by the phone at once.

/** A status message: field 1 enabled (varint), field 2 time (varint). */
function status(enabled: boolean, timeMs: number): string {
  const out: number[] = [0x08, enabled ? 1 : 0, 0x10];
  let v = BigInt(timeMs);
  do {
    const byte = Number(v & 0x7fn);
    v >>= 7n;
    out.push(v > 0n ? byte | 0x80 : byte);
  } while (v > 0n);
  return Buffer.from(out).toString("base64");
}
const b64 = (text: string): string => Buffer.from(text, "utf8").toString("base64");
const candidate = (id: string, type: number, enabled: boolean, timeMs: number): unknown[] => [
  b64(id), null, type, null, null, null, "1700000000000000", status(enabled, timeMs),
];
const TOKEN_SLOT = ["dG9rZW4=", "86400000000"];
const withDeviceData = (roleList: unknown[], candidates: unknown[] | null): never =>
  [null, null, [[[16, "123", "GDitto"]], roleList, candidates, null], TOKEN_SLOT] as never;

describe("the phone registration sign-in selects", () => {
  // Arbitrary instants: only their order matters.
  const JAN = Date.UTC(2025, 2, 1);
  const DEC = Date.UTC(2025, 8, 1);
  const roles = [[b64("old-phone"), null, null, 1], [b64("new-phone"), null, null, 1], [b64("a-browser"), null, null, 6]];

  test("is the enabled phone with the newest status time, whatever the list order", () => {
    const forward = [candidate("old-phone", 1, true, JAN), candidate("new-phone", 1, true, DEC)];
    expect(parseSignInGaiaResponse(withDeviceData(roles, forward)).phoneRegistrationId).toBe("new-phone");
    expect(parseSignInGaiaResponse(withDeviceData(roles, [...forward].reverse())).phoneRegistrationId).toBe("new-phone");
  });

  test("skips a disabled registration, a zero time, and a device type that is not a phone", () => {
    const list = [
      candidate("disabled-newest", 1, false, DEC + 5),
      candidate("no-time", 1, true, 0),
      candidate("a-browser", 6, true, DEC + 9),
      candidate("type-four", 4, true, JAN),
    ];
    expect(parseSignInGaiaResponse(withDeviceData(roles, list)).phoneRegistrationId).toBe("type-four");
  });

  test("falls back to the role marker when the response carries no candidate list", () => {
    expect(parseSignInGaiaResponse(withDeviceData(roles, null)).phoneRegistrationId).toBe("old-phone");
  });

  test("is null when nothing qualifies in either list", () => {
    const none = [[b64("a-browser"), null, null, 6]];
    expect(parseSignInGaiaResponse(withDeviceData(none, [candidate("x", 6, true, DEC)])).phoneRegistrationId).toBeNull();
  });
});
