// The sign-in request, differentialled against Google's own builder.
//
// This body cannot be checked by the descriptor oracle: its message has no binary descriptor, because
// the RPC serializes it with `toJSON()`. So there is no compiler to ask what field 36 is, and a
// hand-built pblite array could be confidently wrong in a way nothing else here would catch.
//
// What IS available is `u7a`, the function Google's client builds this request with. It reads its
// service argument as a plain property bag, so it can be called directly with the same inputs and its
// output compared slot for slot. That is a stronger check than any schema would give: it compares
// against the encoder that actually talks to the relay.
//
// Coordinates: `u7a`, `$Ea`, `XRa`, `YRa` are minified names into one build and move on a rebuild.

import { describe, expect, test } from "vitest";
import { loadOracle } from "./js-oracle.js";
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
  serialize(): string;
  ha(): Uint8Array;
}

/**
 * Resolve a bundle symbol whether it is exported or module-local.
 *
 * `_.XRa` is an export and `u7a` is a local, and which is which is a fact about Closure's output
 * rather than about the protocol. Asking one way only reports half the symbols as missing.
 */
function symbol<T>(name: string): T {
  const oracle = loadOracle();
  const exported = (oracle.exports as Record<string, unknown>)[name];
  return (exported ?? oracle.local<T>(name)) as T;
}

describe("the sign-in request against Google's own builder", () => {
  test("the nonce blob matches, nested encoding included", () => {
    // `$Ea` wraps the random bytes in a message; `ha()` serializes it. The request carries THAT, not the
    // bytes — which is the mistake this test exists to catch.
    const build = symbol<(b: Uint8Array) => GoogleMessage>("$Ea");
    const theirs = Buffer.from(build(NONCE).ha()).toString("base64");
    expect(encodeSignInNonce(NONCE)).toBe(theirs);

    // Non-vacuousness: the raw bytes are NOT what goes on the wire.
    expect(encodeSignInNonce(NONCE)).not.toBe(Buffer.from(NONCE).toString("base64"));
  });

  test("the device id matches", () => {
    const blank = symbol<() => GoogleMessage>("XRa");
    const withId = symbol<(m: GoogleMessage, id: string) => GoogleMessage>("YRa");
    const theirs = withId(blank(), `messages-web-${UUID}`).toJSON();
    expect(createDeviceId(UUID)).toEqual(theirs);
  });

  test("the whole request body matches Google's builder EXCEPT the config version the wire demands", () => {
    const googleBuild = symbol<
      (service: { oa: string }, init: { mode: number; deviceId: unknown; vga: Uint8Array }) => Promise<GoogleMessage>
    >("u7a");
    const blank = symbol<() => GoogleMessage>("XRa");
    const withId = symbol<(m: GoogleMessage, id: string) => GoogleMessage>("YRa");
    const nonceBuild = symbol<(b: Uint8Array) => GoogleMessage>("$Ea");

    return googleBuild(
      { oa: RELAY_NETWORK },
      {
        // The token mode, matching this client's default. Zero, which Google's serializer drops, so
        // both bodies end up with no mode field at all.
        mode: SIGN_IN_MODE_TOKEN,
        deviceId: withId(blank(), `messages-web-${UUID}`),
        vga: nonceBuild(NONCE).ha(),
      },
    ).then((message) => {
      const theirs = JSON.parse(message.serialize()) as unknown[];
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
