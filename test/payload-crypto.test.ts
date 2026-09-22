// the payload cipher, keyed from a stored pairing Offline, no account.
//
// The decisive check is a differential against Google's own cipher: `payloadCipher(encKey, hmacKey)` built
// from the same raw bytes decrypts what this module produces, and the SWAPPED pairing does not.
// That is what makes the enc/hmac assignment falsifiable instead of self-consistent — a module that
// read `aesKey` into the HMAC slot round-trips against itself perfectly, passes every test that only
// encrypts and decrypts here, and is silently undecryptable by the phone. A mutation matrix found exactly
// that shape of defect in `rev1KeyDigest`.
//
// The rest is the decoder discipline `keys.ts` established applied to a field with
// no scalar check to fall back on: every 32 bytes is a usable symmetric key, so the strict encodings
// and the exact-length gate are the whole defence.
//
// Coordinates that move on a Google rebuild: `payloadCipher` (the cipher factory; `w3a` in 20260730),
// named per build in oracle-symbols.ts. A failed lookup means re-point the name, not that the
// protocol changed.

import { describe, expect, test } from "vitest";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import {
  createPayloadCrypto,
  payloadKeyFingerprint,
  readPayloadKey,
  readPayloadKeys,
  resolvePayloadKeyReadings,
  PayloadKeyError,
  PAYLOAD_KEY_BYTES,
  type PayloadKeyEncoding,
} from "../src/crypto/payload-keys.js";
import { MIN_FRAME_BYTES } from "../src/crypto/payload.js";
import { loadOracle } from "./js-oracle.js";
import { S } from "./oracle-symbols.js";

interface GoogleCipher {
  encrypt(plaintext: Uint8Array): Promise<Uint8Array>;
  decrypt(frame: Uint8Array): Promise<Uint8Array>;
}

/** `payloadCipher(encKey, hmacKey)`, the bundle — the cipher the client builds from the two stored keys. */
const googleCipher = loadOracle().local<
  (enc: Uint8Array, hmac: Uint8Array) => Promise<GoogleCipher>
>(S.payloadCipher);

/** xorshift32, so a failing vector is reproducible rather than a one-off (same as crypto.test.ts). */
function seeded(seed: number, length: number): Uint8Array {
  let state = seed >>> 0 || 1;
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    state ^= state << 13;
    state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    out[i] = state & 0xff;
  }
  return out;
}

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");
const b64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const jwk = (bytes: Uint8Array): string => JSON.stringify({ kty: "oct", k: b64url(bytes) });

const ENC = seeded(11, PAYLOAD_KEY_BYTES);
const HMAC = seeded(29, PAYLOAD_KEY_BYTES);

/** A key whose base64 forms differ between the alphabets, so each one is read by exactly one. */
function firstKeyWhere(predicate: (key: Uint8Array) => boolean): Uint8Array {
  for (let seed = 1; seed < 4000; seed++) {
    const key = seeded(seed, PAYLOAD_KEY_BYTES);
    if (predicate(key)) return key;
  }
  throw new Error("no seed in range produced the shape this test needs");
}

const STANDARD_ONLY = firstKeyWhere((k) => /[+/]/.test(b64(k)));
const URL_ONLY = firstKeyWhere((k) => /[-_]/.test(b64url(k)));
/** Neither alphabet's distinguishing characters: both readings decode it, to the same bytes. */
const ALPHABET_NEUTRAL = firstKeyWhere((k) => !/[+/]/.test(b64(k)));

describe("the accepted forms", () => {
  const cases: ReadonlyArray<{ label: string; stored: string; encoding: PayloadKeyEncoding; key: Uint8Array }> = [
    { label: "hex", stored: hex(ENC), encoding: "hex", key: ENC },
    { label: "hex, upper case", stored: hex(ENC).toUpperCase(), encoding: "hex", key: ENC },
    { label: "base64, padded", stored: b64(STANDARD_ONLY), encoding: "base64", key: STANDARD_ONLY },
    {
      label: "base64, unpadded",
      stored: b64(STANDARD_ONLY).replace(/=+$/, ""),
      encoding: "base64",
      key: STANDARD_ONLY,
    },
    { label: "base64url", stored: b64url(URL_ONLY), encoding: "base64url", key: URL_ONLY },
    { label: "jwk-oct", stored: jwk(ENC), encoding: "jwk-oct", key: ENC },
  ];

  for (const c of cases) {
    test(`${c.label} round-trips to the same 32 bytes, and reports itself`, () => {
      const reading = readPayloadKey("aesKey", c.stored);
      expect(hex(reading.key)).toBe(hex(c.key));
      expect(reading.encoding).toBe(c.encoding);
    });
  }

  test("surrounding whitespace is trimmed, not read as key material", () => {
    expect(hex(readPayloadKey("aesKey", `\n  ${hex(ENC)}  \n`).key)).toBe(hex(ENC));
  });

  test("a string both alphabets read is agreement, not ambiguity", () => {
    // The two alphabets differ only on `+/` versus `-_`. A string carrying neither decodes
    // identically under both, which is the same key twice rather than two candidate keys.
    expect(b64(ALPHABET_NEUTRAL)).toBe(b64url(ALPHABET_NEUTRAL).padEnd(b64(ALPHABET_NEUTRAL).length, "="));
    const reading = readPayloadKey("hmacKey", b64(ALPHABET_NEUTRAL));
    expect(hex(reading.key)).toBe(hex(ALPHABET_NEUTRAL));
  });
});

describe("what is refused, and refused by name", () => {
  const refuse = (stored: string): PayloadKeyError => {
    try {
      readPayloadKey("aesKey", stored);
    } catch (error) {
      return error as PayloadKeyError;
    }
    throw new Error(`expected a refusal for a ${stored.length}-char input`);
  };

  test("an empty string", () => {
    const error = refuse("   ");
    expect(error).toBeInstanceOf(PayloadKeyError);
    expect(error.kind).toBe("empty");
    expect(error.field).toBe("aesKey");
  });

  test("a placeholder that decodes to nothing usable", () => {
    const error = refuse("payload-key");
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain("11 chars");
    expect(error.message).toContain("aesKey");
  });

  test("16 bytes, which 007's cipher would accept and this module will not", () => {
    // Deliberately narrower than the cipher's `[16, 32]` gate (`u3a` in 20260730): no confirmed
    // provisioning path yields a 16-byte key, so a 16-byte reading is a truncated decode wearing a
    // valid AES length.
    const error = refuse(b64(seeded(7, 16)));
    expect(error.kind).toBe("unrecognised");
    expect(error.message).toContain("decoded 16 bytes, need 32");
  });

  test("64 bytes, the other side of the same gate", () => {
    expect(refuse(b64(seeded(7, 64))).message).toContain("decoded 64 bytes, need 32");
  });

  test("hex of the wrong length is refused rather than padded", () => {
    expect(refuse(hex(ENC).slice(0, 62)).message).toContain("needs 64 chars, saw 62");
  });

  test("non-canonical base64 is refused rather than silently rounded", () => {
    // 43 chars of base64 carry 2 trailing bits that must be zero. Flipping the last character to
    // one whose low bits are set makes the string a non-canonical encoding of the same 32 bytes;
    // `Buffer.from` rounds it and hands back a plausible key.
    const canonical = b64(ENC).replace(/=+$/, "");
    const last = canonical[canonical.length - 1]!;
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const bumped = alphabet[(alphabet.indexOf(last) + 1) % 64]!;
    const mutated = canonical.slice(0, -1) + bumped;
    if (Buffer.from(mutated, "base64").toString("base64").replace(/=+$/, "") === mutated) {
      // The bump landed on another canonical character; the round-trip test below still applies.
      expect(hex(readPayloadKey("aesKey", mutated).key)).not.toBe(hex(ENC));
    } else {
      expect(refuse(mutated).kind).toBe("unrecognised");
    }
  });

  test("a character outside the alphabet is refused, not skipped", () => {
    // `Buffer.from(…, "base64")` drops what it does not recognise, which is how a garbled key
    // decodes to 32 plausible bytes.
    expect(refuse(`${b64(ENC).slice(0, 20)}*${b64(ENC).slice(20)}`).kind).toBe("unrecognised");
  });

  test("a JWK for an asymmetric key is decisive, not merely unrecognised", () => {
    const error = refuse(JSON.stringify({ kty: "EC", crv: "P-256", d: b64url(ENC) }));
    expect(error.kind).toBe("unsupported-key-type");
    expect(error.message).toContain('"EC"');
  });

  test("a JWK with no k, and a JWK whose k is the wrong length", () => {
    expect(refuse(JSON.stringify({ kty: "oct" })).kind).toBe("unrecognised");
    const short = refuse(JSON.stringify({ kty: "oct", k: b64url(seeded(3, 31)) }));
    expect(short.message).toContain("decoded 31 bytes, need 32");
  });

  test("a JWK whose k is standard base64 rather than base64url is refused", () => {
    // RFC 7518 says base64url. Reading `k` with the standard alphabet would decode `-` and `_`
    // to nothing and quietly shorten the key.
    const urlOnly = jwk(URL_ONLY);
    expect(hex(readPayloadKey("aesKey", urlOnly).key)).toBe(hex(URL_ONLY));
    expect(refuse(JSON.stringify({ kty: "oct", k: b64(STANDARD_ONLY) })).kind).toBe("unrecognised");
  });

  test("a JSON-shaped string that is not JSON does not carry its own text into the error", () => {
    const error = refuse('{"kty":"oct","k":not-json');
    expect(error.message).toContain("does not parse");
    expect(error.message).not.toContain("not-json");
  });

  test("no error names the key, in any encoding it could have been stored in", () => {
    // Every refusal path, checked against every form of the key it was handed.
    const inputs = [
      `${b64(ENC)}extra`,
      `${hex(ENC)}ff`,
      JSON.stringify({ kty: "oct", k: `${b64url(ENC)}extra` }),
      JSON.stringify({ kty: "EC", crv: "P-256", d: b64url(ENC) }),
      b64(seeded(11, 64)),
    ];
    for (const input of inputs) {
      let message: string;
      try {
        readPayloadKey("hmacKey", input);
        continue;
      } catch (error) {
        message = (error as Error).message;
      }
      for (const secret of [hex(ENC), b64(ENC), b64url(ENC), b64(ENC).replace(/=+$/, ""), input]) {
        expect(message, `a refusal quoted its input`).not.toContain(secret);
      }
    }
  });
});

describe("the agreement rule", () => {
  test("two readings of the same bytes resolve to one", () => {
    const resolved = resolvePayloadKeyReadings("aesKey", [
      { encoding: "base64", key: ENC },
      { encoding: "base64url", key: ENC },
    ]);
    expect(hex(resolved.key)).toBe(hex(ENC));
  });

  test("two readings that disagree throw, naming both by fingerprint and neither by value", () => {
    // Unreachable with the four shipped forms; driven directly, because a guard nothing exercises
    // is a guard nobody knows works.
    let error: PayloadKeyError;
    try {
      resolvePayloadKeyReadings("hmacKey", [
        { encoding: "hex", key: ENC },
        { encoding: "base64", key: HMAC },
      ]);
      throw new Error("the ambiguous arm did not fire");
    } catch (thrown) {
      error = thrown as PayloadKeyError;
    }
    expect(error.kind).toBe("ambiguous");
    expect(error.message).toContain(payloadKeyFingerprint(ENC));
    expect(error.message).toContain(payloadKeyFingerprint(HMAC));
    expect(error.message).not.toContain(hex(ENC));
    expect(error.message).not.toContain(b64(HMAC));
  });

  test("no reading at all is unrecognised, not an empty success", () => {
    expect(() => resolvePayloadKeyReadings("aesKey", [])).toThrow(PayloadKeyError);
  });

  test("the four shipped forms never disagree, over 64 generated keys", () => {
    // The disjointness claim as a check rather than as prose: hex needs 64 characters and base64
    // producing 32 bytes needs 43 or 44, and a JWK needs punctuation neither alphabet contains.
    for (let seed = 1; seed <= 64; seed++) {
      const key = seeded(seed, PAYLOAD_KEY_BYTES);
      for (const stored of [hex(key), b64(key), b64url(key), jwk(key)]) {
        expect(hex(readPayloadKey("aesKey", stored).key)).toBe(hex(key));
      }
    }
  });
});

describe("both keys, in their own slots", () => {
  test("aesKey lands in the AES slot and hmacKey in the HMAC slot", () => {
    const readings = readPayloadKeys({ aesKey: b64(ENC), hmacKey: hex(HMAC) });
    expect(hex(readings.enc.key)).toBe(hex(ENC));
    expect(hex(readings.hmac.key)).toBe(hex(HMAC));
    expect(readings.enc.encoding).toBe("base64");
    expect(readings.hmac.encoding).toBe("hex");
  });

  test("the failing field is named, so an operator knows which of the two to fix", () => {
    const error = (() => {
      try {
        readPayloadKeys({ aesKey: b64(ENC), hmacKey: "nope" });
      } catch (e) {
        return e as PayloadKeyError;
      }
      throw new Error("expected a refusal");
    })();
    expect(error.field).toBe("hmacKey");
    expect(error.message).toContain("hmacKey");
  });
});

describe("keyed from a pairing, against Google's own cipher", () => {
  const PLAINTEXT = utf8("the subscribe payload, gCa{2: correctedNowMs}");

  /** Resolve to a word rather than a value, so a decrypt that succeeds cannot read as a refusal. */
  const attempt = async (run: Promise<Uint8Array>): Promise<string> =>
    run.then((v) => `decrypted ${v.length} bytes`, () => "refused");

  test("Google decrypts what a pairing-keyed cipher produces, and the reverse", async () => {
    const mine = await createPayloadCrypto({ aesKey: b64(ENC), hmacKey: b64(HMAC) });
    const theirs = await googleCipher(ENC, HMAC);
    expect(await theirs.decrypt(await mine.encrypt(PLAINTEXT))).toEqual(PLAINTEXT);
    expect(await mine.decrypt(await theirs.encrypt(PLAINTEXT))).toEqual(PLAINTEXT);
  });

  test("the enc/hmac assignment is falsifiable: the swapped pairing does not decrypt", async () => {
    // The whole reason this differential is against Google rather than against ourselves. Swapping
    // the two slots is invisible to any round trip that uses the same cipher on both ends.
    const mine = await createPayloadCrypto({ aesKey: b64(ENC), hmacKey: b64(HMAC) });
    const swapped = await googleCipher(HMAC, ENC);
    expect(await attempt(swapped.decrypt(await mine.encrypt(PLAINTEXT)))).toBe("refused");
  });

  test("the probe is sensitive: the same test passes for the unswapped pair", async () => {
    // Non-vacuity. If `payloadCipher` refused everything, the swap test would pass for free.
    const mine = await createPayloadCrypto({ aesKey: b64(ENC), hmacKey: b64(HMAC) });
    const straight = await googleCipher(ENC, HMAC);
    expect(await attempt(straight.decrypt(await mine.encrypt(PLAINTEXT)))).toBe(
      `decrypted ${PLAINTEXT.length} bytes`,
    );
  });

  test("the stored encoding does not change the key Google sees", async () => {
    const theirs = await googleCipher(ENC, HMAC);
    for (const stored of [
      { aesKey: hex(ENC), hmacKey: hex(HMAC) },
      { aesKey: b64(ENC), hmacKey: b64url(HMAC) },
      { aesKey: jwk(ENC), hmacKey: jwk(HMAC) },
    ]) {
      const mine = await createPayloadCrypto(stored);
      expect(await theirs.decrypt(await mine.encrypt(PLAINTEXT))).toEqual(PLAINTEXT);
    }
  });

  test("the stored keys are the cipher's keys, with no second derivation over them", async () => {
    // `persistPairing` (`tgb` in 20260730) persists the chain's outputs and `_.z3a.init` loads them
    // straight into `payloadCipher`. Deriving again here would produce keys the phone has never seen, and
    // Google's cipher — keyed from the raw stored bytes — is what says which of the two happened.
    const mine = await createPayloadCrypto({ aesKey: b64(ENC), hmacKey: b64(HMAC) });
    const rawKeyed = await googleCipher(ENC, HMAC);
    expect(await attempt(rawKeyed.decrypt(await mine.encrypt(PLAINTEXT)))).not.toBe("refused");
  });
});

describe("the cipher surface", () => {
  const pairing = { aesKey: b64(ENC), hmacKey: b64(HMAC) };

  test("a frame is ciphertext || iv(16) || hmac(32)", async () => {
    const crypto = await createPayloadCrypto(pairing);
    for (const length of [0, 1, 15, 16, 17, 4096]) {
      const frame = await crypto.encrypt(new Uint8Array(length));
      expect(frame.length).toBe(length + MIN_FRAME_BYTES);
    }
  });

  test("a round trip returns the plaintext, and a tampered frame does not", async () => {
    const crypto = await createPayloadCrypto(pairing);
    const plaintext = utf8("inbound RPCMessageData field 8");
    const frame = await crypto.encrypt(plaintext);
    expect(await crypto.decrypt(frame)).toEqual(plaintext);

    for (const index of [0, frame.length - 40, frame.length - 1]) {
      const tampered = frame.slice();
      tampered[index] = tampered[index]! ^ 0x01;
      await expect(crypto.decrypt(tampered)).rejects.toThrow();
    }
  });

  test("a frame too short to carry an iv and a tag is refused", async () => {
    const crypto = await createPayloadCrypto(pairing);
    await expect(crypto.decrypt(new Uint8Array(MIN_FRAME_BYTES - 1))).rejects.toThrow();
  });

  test("a wrong pairing fails locally on the first frame, rather than two layers away", async () => {
    // The improvement over `keys.ts`, where a well-formed wrong signing key is undetectable
    // offline: here the HMAC catches it here, immediately, on inbound.
    const right = await createPayloadCrypto(pairing);
    const wrong = await createPayloadCrypto({ aesKey: b64(HMAC), hmacKey: b64(ENC) });
    await expect(wrong.decrypt(await right.encrypt(utf8("x")))).rejects.toThrow();
  });

  test("the encodings and fingerprints it was keyed from are reported", async () => {
    const crypto = await createPayloadCrypto({ aesKey: hex(ENC), hmacKey: b64(HMAC) });
    expect(crypto.encodings).toEqual({ enc: "hex", hmac: "base64" });
    expect(crypto.fingerprints.enc).toBe(payloadKeyFingerprint(ENC));
    expect(crypto.fingerprints.hmac).toBe(payloadKeyFingerprint(HMAC));
  });

  test("an unreadable key fails at construction, before a cipher exists", async () => {
    await expect(createPayloadCrypto({ aesKey: b64(ENC), hmacKey: "" })).rejects.toBeInstanceOf(
      PayloadKeyError,
    );
  });
});

describe("the fingerprint", () => {
  test("is 8 hex, stable, and different for different keys", () => {
    expect(payloadKeyFingerprint(ENC)).toMatch(/^[0-9a-f]{8}$/);
    expect(payloadKeyFingerprint(ENC)).toBe(payloadKeyFingerprint(ENC));
    expect(payloadKeyFingerprint(ENC)).not.toBe(payloadKeyFingerprint(HMAC));
  });

  test("is domain-separated, so it is not a digest anyone else can recompute from the key", () => {
    // A symmetric key has no public counterpart, so unlike `keys.ts`'s fingerprint this digest is
    // taken over secret material. The label is what stops it being a bare SHA-256 that some other
    // tool could compare against, and the truncation is what keeps it a handle.
    expect(payloadKeyFingerprint(ENC)).not.toBe(bytesToHex(sha256(ENC)).slice(0, 8));
  });

  test("never contains the key", () => {
    for (const form of [hex(ENC), b64(ENC), b64url(ENC)]) {
      expect(form).not.toContain(payloadKeyFingerprint(ENC));
    }
  });
});
