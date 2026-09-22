// the verification. Wherever the shape allows, the check is a DIFFERENTIAL against
// Google's own cipher and key derivation, running in a `node:vm` (see js-oracle.ts) — not a
// round-trip against ourselves. A self-consistent implementation of the wrong algorithm passes
// every round-trip test ever written, which is the failure this file exists to catch.
//
// Inputs are seeded rather than random: a differential that fails must fail again on re-run.

import { createCipheriv } from "node:crypto";
import { describe, expect, test } from "vitest";
import { extractFunction, loadOracle } from "./js-oracle.js";
import { BUILD, S, readCapture } from "./oracle-symbols.js";
import {
  CryptoError,
  D2D_SALT,
  DERIVED_KEY_BYTES,
  IV_BYTES,
  MIN_FRAME_BYTES,
  PayloadCipher,
  TAG_BYTES,
  byteHash,
  deriveGaiaPairingRev1Keys,
  derivePayloadKeys,
  hkdfSha256,
  rev1KeyDigest,
  type PayloadKeys,
} from "../src/crypto/payload.js";

// ---------------------------------------------------------------------------------------------
// The oracle: Google's crypto, by role (names per build in oracle-symbols.ts). `payloadCipher`
// builds the payload cipher, `hkdf` is HKDF, `byteHash` is byteHash, `rev1Digest` the rev-1
// ordering rule, `d2dSalt` the D2D salt, `rev1KeysToken` the rev-1 deriver.
// ---------------------------------------------------------------------------------------------

interface GoogleCipher {
  encrypt(plaintext: Uint8Array): Promise<Uint8Array>;
  decrypt(frame: Uint8Array): Promise<Uint8Array>;
}

/**
 * Google carries the pair as `{<enc>, <hmac>}` from the ECDH forward, the AES key first. The two
 * property names are minified too (`{zv, Gz}` in 20260730), so the pair is built and read by role.
 */
type GoogleKeys = Record<string, Uint8Array>;
const googleKeys = (enc: Uint8Array, hmac: Uint8Array): GoogleKeys => ({
  [S.keyPairEnc]: enc,
  [S.keyPairHmac]: hmac,
});
const encOf = (keys: GoogleKeys): Uint8Array => keys[S.keyPairEnc]!;
const hmacOf = (keys: GoogleKeys): Uint8Array => keys[S.keyPairHmac]!;

const oracle = loadOracle();
const googleCipher = oracle.local<(a: Uint8Array, b: Uint8Array) => Promise<GoogleCipher>>(
  S.payloadCipher,
);
const googleHkdf =
  oracle.local<(a: { key: Uint8Array; salt: Uint8Array; info: Uint8Array }) => Promise<Uint8Array>>(
    S.hkdf,
  );
const googleByteHash = oracle.local<(a: Uint8Array) => number>(S.byteHash);
const googleRev1Digest = oracle.local<(a: GoogleKeys) => Promise<Uint8Array>>(S.rev1Digest);
const googleD2dSalt = oracle.constant<Uint8Array>(S.d2dSalt);
/** An InjectionToken; its provider's factory returns the deriver. */
const rev1Token = oracle.local<Record<string, Record<string, () => (a: GoogleKeys) => Promise<GoogleKeys>>>>(
  S.rev1KeysToken,
);
const googleRev1Keys = rev1Token[S.tokenProvider]![S.providerFactory]!();
const googleStorageKey = (name: string): string => oracle.local<{ name: string }>(name).name;

const BUNDLE = readCapture(BUILD.base);
/** The regex-escaped form of a minified name, since `$` is a legal identifier character. */
const re = (name: string): string => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// ---------------------------------------------------------------------------------------------

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
/** Same narrowing the module does: WebCrypto's typings want a view over a plain ArrayBuffer. */
const bufferSource = (view: Uint8Array): Uint8Array<ArrayBuffer> => view as Uint8Array<ArrayBuffer>;

/** xorshift32, so a failing vector is reproducible rather than a one-off. */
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

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

function flipBit(frame: Uint8Array, byteIndex: number, bit: number): Uint8Array {
  const copy = frame.slice();
  copy[byteIndex] = copy[byteIndex]! ^ (1 << bit);
  return copy;
}

/** HMAC and AES straight from WebCrypto, so the layout test never asks the module about itself. */
async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const handle = await crypto.subtle.importKey(
    "raw",
    bufferSource(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", handle, bufferSource(data)));
}

async function aesCtr128(key: Uint8Array, iv: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const handle = await crypto.subtle.importKey("raw", bufferSource(key), { name: "AES-CTR" }, false, [
    "encrypt",
  ]);
  const out = await crypto.subtle.encrypt(
    { name: "AES-CTR", counter: bufferSource(iv), length: 128 },
    handle,
    bufferSource(data),
  );
  return new Uint8Array(out);
}

/** One raw AES block, for computing what a counter of a given width would produce. */
function aesEcbBlock(key: Uint8Array, block: Uint8Array): Uint8Array {
  const cipher = createCipheriv("aes-256-ecb", key, null);
  cipher.setAutoPadding(false);
  return new Uint8Array(Buffer.concat([cipher.update(block), cipher.final()]));
}

const xor = (a: Uint8Array, b: Uint8Array): Uint8Array => a.map((v, i) => v ^ b[i]!);

const KEYS: PayloadKeys = { encKey: seeded(0xc0ffee, 32), hmacKey: seeded(0xbadf00d, 32) };
const ours = await PayloadCipher.create(KEYS);
const theirs = await googleCipher(KEYS.encKey, KEYS.hmacKey);

const PLAINTEXT_SIZES = [0, 1, 15, 16, 17, 64, 1000];

describe("frame layout", () => {
  test("encrypt then decrypt returns the plaintext, empty through multi-block", async () => {
    for (const size of PLAINTEXT_SIZES) {
      const plaintext = seeded(size + 1, size);
      expect(await ours.decrypt(await ours.encrypt(plaintext))).toEqual(plaintext);
    }
  });

  test("the frame is ciphertext || iv(16) || hmac(32), at exactly those offsets", async () => {
    for (const size of PLAINTEXT_SIZES) {
      const plaintext = seeded(size + 7, size);
      const frame = await ours.encrypt(plaintext);
      expect(frame.length).toBe(size + IV_BYTES + TAG_BYTES);

      const ciphertext = frame.subarray(0, size);
      const iv = frame.subarray(size, size + IV_BYTES);
      const tag = frame.subarray(size + IV_BYTES);

      // The tag covers ciphertext || iv, in that order, and nothing else.
      expect(tag).toEqual(await hmacSha256(KEYS.hmacKey, frame.subarray(0, size + IV_BYTES)));
      // The IV in that slot is the counter block the ciphertext was produced under.
      expect(ciphertext).toEqual(await aesCtr128(KEYS.encKey, iv, plaintext));
    }
  });

  test("every message carries a fresh IV", async () => {
    const plaintext = utf8("same plaintext twice");
    const a = await ours.encrypt(plaintext);
    const b = await ours.encrypt(plaintext);
    const ivOf = (frame: Uint8Array): string =>
      hex(frame.subarray(frame.length - TAG_BYTES - IV_BYTES, frame.length - TAG_BYTES));
    expect(ivOf(a)).not.toBe(ivOf(b));
    expect(hex(a.subarray(0, plaintext.length))).not.toBe(hex(b.subarray(0, plaintext.length)));
  });
});

describe("tamper detection", () => {
  const plaintext = utf8("forty-eight bytes of plaintext, give or take a few");

  test("flipping a bit anywhere in the ciphertext fails", async () => {
    const frame = await ours.encrypt(plaintext);
    for (let i = 0; i < plaintext.length; i++) {
      await expect(ours.decrypt(flipBit(frame, i, i % 8))).rejects.toThrow(CryptoError);
    }
  });

  test("flipping a bit anywhere in the IV fails", async () => {
    const frame = await ours.encrypt(plaintext);
    for (let i = plaintext.length; i < plaintext.length + IV_BYTES; i++) {
      await expect(ours.decrypt(flipBit(frame, i, i % 8))).rejects.toThrow(CryptoError);
    }
  });

  test("flipping a bit anywhere in the tag fails", async () => {
    const frame = await ours.encrypt(plaintext);
    for (let i = frame.length - TAG_BYTES; i < frame.length; i++) {
      await expect(ours.decrypt(flipBit(frame, i, i % 8))).rejects.toThrow(CryptoError);
    }
  });

  test("verify runs before decrypt: a bad tag never reaches AES", async () => {
    const frame = await ours.encrypt(plaintext);
    const tampered = flipBit(frame, frame.length - 1, 3);
    const proto = Object.getPrototypeOf(crypto.subtle) as { decrypt: SubtleCrypto["decrypt"] };
    const original = proto.decrypt;
    let calls = 0;
    proto.decrypt = function (this: SubtleCrypto, algorithm, key, data) {
      calls++;
      return original.call(this, algorithm, key, data);
    };
    try {
      await expect(ours.decrypt(tampered)).rejects.toThrow(CryptoError);
      expect(calls).toBe(0); // no ciphertext was ever run through the cipher
      // And the spy is not vacuous: a good frame does reach AES.
      expect(await ours.decrypt(frame)).toEqual(plaintext);
      expect(calls).toBe(1);
    } finally {
      proto.decrypt = original;
    }
  });

  test("a tag truncated to 16 bytes is rejected by both implementations", async () => {
    const frame = await ours.encrypt(plaintext);
    const shortTag = frame.subarray(0, frame.length - 16);
    await expect(ours.decrypt(shortTag)).rejects.toThrow(CryptoError);
    await expect(theirs.decrypt(shortTag)).rejects.toThrow();
  });
});

describe("the 48-byte floor", () => {
  test("47 bytes is refused and 48 is the empty-ciphertext frame", async () => {
    expect(MIN_FRAME_BYTES).toBe(48);
    await expect(ours.decrypt(seeded(3, 47))).rejects.toThrow(CryptoError);
    const empty = await ours.encrypt(new Uint8Array(0));
    expect(empty.length).toBe(MIN_FRAME_BYTES);
    expect(await ours.decrypt(empty)).toEqual(new Uint8Array(0));
  });

  test("Google draws the floor in the same place", async () => {
    await expect(theirs.decrypt(seeded(3, 47))).rejects.toThrow();
    expect((await theirs.encrypt(new Uint8Array(0))).length).toBe(MIN_FRAME_BYTES);
  });
});

describe("differential: the payload cipher", () => {
  test("Google's cipher decrypts our frames", async () => {
    for (const size of PLAINTEXT_SIZES) {
      const plaintext = seeded(size + 11, size);
      expect(await theirs.decrypt(await ours.encrypt(plaintext))).toEqual(plaintext);
    }
  });

  test("we decrypt Google's frames", async () => {
    for (const size of PLAINTEXT_SIZES) {
      const plaintext = seeded(size + 13, size);
      expect(await ours.decrypt(await theirs.encrypt(plaintext))).toEqual(plaintext);
    }
  });

  test("the ciphertext-first order is load-bearing: an iv-first frame is refused by both", async () => {
    const plaintext = seeded(17, 24);
    const iv = seeded(19, IV_BYTES);
    const ciphertext = await aesCtr128(KEYS.encKey, iv, plaintext);
    const swapped = concat(iv, ciphertext);
    const frame = concat(swapped, await hmacSha256(KEYS.hmacKey, swapped));
    // The MAC is valid over the swapped body, so this fails on layout alone, not authentication.
    expect(await theirs.decrypt(frame)).not.toEqual(plaintext);
    expect(await ours.decrypt(frame)).toEqual(await theirs.decrypt(frame));
  });

  test("the counter is the full 128-bit block, not a 64-bit one", async () => {
    // Low 64 bits all ones: the second block's counter carries into the high half under a 128-bit
    // counter and wraps to zero under a 64-bit one. Every shorter message hides the difference,
    // which is why this vector is hand-built rather than encrypted.
    const iv = new Uint8Array(IV_BYTES);
    iv.fill(0xff, 8);
    const ciphertext = seeded(23, 32);
    const body = concat(ciphertext, iv);
    const frame = concat(body, await hmacSha256(KEYS.hmacKey, body));

    const mine = await ours.decrypt(frame);
    expect(mine).toEqual(await theirs.decrypt(frame));

    const wide = new Uint8Array(IV_BYTES);
    wide[7] = 1; // 0…01 || 0…0 — the carry taken
    const narrow = new Uint8Array(IV_BYTES); // 0…0 || 0…0 — the low half wrapped, high half kept
    const secondBlock = ciphertext.subarray(16);
    expect(mine.subarray(16)).toEqual(xor(secondBlock, aesEcbBlock(KEYS.encKey, wide)));
    expect(mine.subarray(16)).not.toEqual(xor(secondBlock, aesEcbBlock(KEYS.encKey, narrow)));
  });

  test("the AES key must be 16 or 32 bytes, and both sides read a 16-byte key alike", async () => {
    await expect(PayloadCipher.create({ ...KEYS, encKey: seeded(5, 24) })).rejects.toThrow(
      CryptoError,
    );
    await expect(googleCipher(seeded(5, 24), KEYS.hmacKey)).rejects.toThrow();

    const short: PayloadKeys = { encKey: seeded(5, 16), hmacKey: KEYS.hmacKey };
    const mine = await PayloadCipher.create(short);
    const google = await googleCipher(short.encKey, short.hmacKey);
    const plaintext = utf8("AES-128 is permitted, if never derived");
    expect(await google.decrypt(await mine.encrypt(plaintext))).toEqual(plaintext);
  });
});

describe("HKDF-SHA256", () => {
  const TRIPLES: Array<[Uint8Array, Uint8Array, Uint8Array]> = [
    [seeded(31, 32), D2D_SALT, utf8("client")],
    [seeded(37, 32), D2D_SALT, utf8("server")],
    [seeded(41, 1), new Uint8Array(0), new Uint8Array(0)],
    [seeded(43, 16), seeded(47, 8), seeded(53, 64)],
    [seeded(59, 64), seeded(61, 32), utf8("Ditto info 1")],
    [seeded(67, 32), utf8("Ditto salt 2"), utf8("Ditto info 2")],
  ];

  test("the output is 32 bytes whatever the inputs are", async () => {
    for (const [ikm, salt, info] of TRIPLES) {
      expect((await hkdfSha256(ikm, salt, info)).length).toBe(DERIVED_KEY_BYTES);
    }
    expect(DERIVED_KEY_BYTES).toBe(32);
  });

  test("every triple matches Google's HKDF byte for byte", async () => {
    for (const [ikm, salt, info] of TRIPLES) {
      expect(hex(await hkdfSha256(ikm, salt, info))).toBe(
        hex(await googleHkdf({ key: ikm, salt, info })),
      );
    }
  });

  test("RFC 5869 A.1 reproduces, so this is HKDF and not merely whatever the bundle does", async () => {
    const ikm = new Uint8Array(22).fill(0x0b);
    const salt = new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    const info = new Uint8Array([0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9]);
    // The RFC's OKM is 42 bytes; HKDF is a prefix code, so the first 32 are this client’s verbatim.
    expect(hex(await hkdfSha256(ikm, salt, info))).toBe(
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
    );
  });

  test("salt and info are distinct roles, so swapping them changes the key", async () => {
    const ikm = seeded(71, 32);
    const salt = utf8("Ditto salt 1");
    const info = utf8("Ditto info 1");
    expect(hex(await hkdfSha256(ikm, salt, info))).not.toBe(hex(await hkdfSha256(ikm, info, salt)));
  });
});

describe("byteHash", () => {
  const CORPUS: Uint8Array[] = [
    new Uint8Array(0),
    new Uint8Array([0]),
    new Uint8Array([0x7f]),
    new Uint8Array([0x80]),
    new Uint8Array([0xff]),
    utf8("client"),
    seeded(73, 32),
    seeded(79, 32),
    seeded(83, 4096), // long enough to wrap int32 many times over
  ];

  test("matches Google's byteHash over the whole corpus", () => {
    for (const input of CORPUS) expect(byteHash(input)).toBe(googleByteHash(input));
  });

  test("bytes above 0x7f count as negative and the empty input hashes to 1", () => {
    expect(byteHash(new Uint8Array(0))).toBe(1);
    expect(byteHash(new Uint8Array([0x80]))).toBe(31 - 128); // 31 * 1 + (-128)
    expect(byteHash(new Uint8Array([0x7f]))).toBe(31 + 127);
  });

  test("the accumulator stays a signed int32 on long inputs", () => {
    const hash = byteHash(seeded(83, 4096));
    expect(hash | 0).toBe(hash);
    expect(hash).toBeGreaterThanOrEqual(-2147483648);
    expect(hash).toBeLessThanOrEqual(2147483647);
  });
});

describe("the D2D salt", () => {
  test('equals SHA-256("D2D"), computed here rather than assumed', async () => {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bufferSource(utf8("D2D"))));
    expect(hex(D2D_SALT)).toBe(hex(digest));
  });

  test("equals the constant hardcoded in the bundle", () => {
    expect(D2D_SALT.length).toBe(32);
    expect(hex(D2D_SALT)).toBe(hex(googleD2dSalt));
  });
});

describe("key derivation", () => {
  const NEXT_KEY = seeded(0x5eed, 32);

  test("the four rev-1 string constants are the bundle's, byte for byte", () => {
    expect(hex(utf8("Ditto salt 1"))).toBe(hex(oracle.constant<Uint8Array>(S.dittoSalt1)));
    expect(hex(utf8("Ditto info 1"))).toBe(hex(oracle.constant<Uint8Array>(S.dittoInfo1)));
    expect(hex(utf8("Ditto salt 2"))).toBe(hex(oracle.constant<Uint8Array>(S.dittoSalt2)));
    expect(hex(utf8("Ditto info 2"))).toBe(hex(oracle.constant<Uint8Array>(S.dittoInfo2)));
  });

  test('the base derivation is "client" and "server" over the D2D salt', () => {
    // These two literals are inline in the bundle's handshake function, so the transcription is
    // checked against its source rather than against a value.
    const source = extractFunction(BUNDLE, S.acceptServerInit);
    expect(source).toContain('encode("client")');
    expect(source).toContain('encode("server")');
    expect(source.match(new RegExp(`salt:\\s*${re(S.d2dSalt)}`, "g"))).toHaveLength(2);
  });

  test("version 0 keys are Google's own HKDF over those inputs", async () => {
    const keys = await derivePayloadKeys(NEXT_KEY, 0);
    expect(hex(keys.encKey)).toBe(
      hex(await googleHkdf({ key: NEXT_KEY, salt: googleD2dSalt, info: utf8("client") })),
    );
    expect(hex(keys.hmacKey)).toBe(
      hex(await googleHkdf({ key: NEXT_KEY, salt: googleD2dSalt, info: utf8("server") })),
    );
  });

  test("the rev-1 digest matches Google's in both orderings", async () => {
    for (const seed of [101, 103, 107, 109, 113]) {
      const keys: PayloadKeys = { encKey: seeded(seed, 32), hmacKey: seeded(seed + 1, 32) };
      expect(hex(await rev1KeyDigest(keys))).toBe(
        hex(await googleRev1Digest(googleKeys(keys.encKey, keys.hmacKey))),
      );
    }
    // Both branches of the min/max rule are exercised above only if both actually occur.
    const orderings = new Set(
      [101, 103, 107, 109, 113].map((seed) =>
        byteHash(seeded(seed, 32)) < byteHash(seeded(seed + 1, 32)),
      ),
    );
    expect(orderings).toEqual(new Set([true, false]));
  });

  test("on a byteHash tie the HMAC key leads, as the strict < in Google's digest does", async () => {
    // Two distinct keys with the same hash: the last byte contributes its own value and the one
    // before it contributes 31 times as much, so 31 in the last slot and 1 in the previous one
    // land on the same accumulator.
    const encKey = seeded(127, 32);
    encKey[30] = 0;
    encKey[31] = 31;
    const hmacKey = encKey.slice();
    hmacKey[30] = 1;
    hmacKey[31] = 0;
    expect(byteHash(encKey)).toBe(byteHash(hmacKey));
    expect(hex(encKey)).not.toBe(hex(hmacKey));

    const keys: PayloadKeys = { encKey, hmacKey };
    expect(hex(await rev1KeyDigest(keys))).toBe(hex(await googleRev1Digest(googleKeys(encKey, hmacKey))));
    // Explicitly: the tie puts the HMAC key first, not the AES key.
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", bufferSource(concat(D2D_SALT, hmacKey, encKey))),
    );
    expect(hex(await rev1KeyDigest(keys))).toBe(hex(digest));
  });

  test("the rev-1 tail matches DERIVE_GAIA_PAIRING_REV1_KEYS", async () => {
    for (const seed of [131, 137, 139]) {
      const keys: PayloadKeys = { encKey: seeded(seed, 32), hmacKey: seeded(seed + 1, 32) };
      const mine = await deriveGaiaPairingRev1Keys(keys);
      const google = await googleRev1Keys(googleKeys(keys.encKey, keys.hmacKey));
      expect(hex(mine.encKey)).toBe(hex(encOf(google)));
      expect(hex(mine.hmacKey)).toBe(hex(hmacOf(google)));
    }
  });

  test("the pair's enc key drives AES and its hmac key drives HMAC, end to end", async () => {
    const base = googleKeys(
      await googleHkdf({ key: NEXT_KEY, salt: googleD2dSalt, info: utf8("client") }),
      await googleHkdf({ key: NEXT_KEY, salt: googleD2dSalt, info: utf8("server") }),
    );
    const google = await googleRev1Keys(base);
    // Built exactly as the client builds it: `payloadCipher(enc, hmac)`.
    const googlesCipher = await googleCipher(encOf(google), hmacOf(google));
    const mine = await PayloadCipher.create(await derivePayloadKeys(NEXT_KEY, 1));
    const plaintext = utf8("derived on both sides, exchanged once");
    expect(await googlesCipher.decrypt(await mine.encrypt(plaintext))).toEqual(plaintext);
    expect(await mine.decrypt(await googlesCipher.encrypt(plaintext))).toEqual(plaintext);

    // And the assignment itself: enc is persisted under the enc-key slot, hmac under the HMAC slot.
    const persist = extractFunction(BUNDLE, S.persistPairing);
    const pair = S.persistResultParam;
    expect(persist).toContain(`set(${S.storageEncKey}, ${pair}.${S.keyPairEnc})`);
    expect(persist).toContain(`set(${S.storageHmacKey}, ${pair}.${S.keyPairHmac})`);
    expect(googleStorageKey(S.storageEncKey)).toBe("g_crypto_msg_enc_key");
    expect(googleStorageKey(S.storageHmacKey)).toBe("g_crypto_msg_hmac");
  });

  test("version 1 is the rev-1 tail applied to version 0's keys", async () => {
    const v0 = await derivePayloadKeys(NEXT_KEY, 0);
    const v1 = await derivePayloadKeys(NEXT_KEY, 1);
    expect(hex(v1.encKey)).not.toBe(hex(v0.encKey));
    expect(hex(v1.hmacKey)).not.toBe(hex(v0.hmacKey));
    const tail = await deriveGaiaPairingRev1Keys(v0);
    expect(hex(v1.encKey)).toBe(hex(tail.encKey));
    expect(hex(v1.hmacKey)).toBe(hex(tail.hmacKey));
  });

  test("a key-derivation version above 1 is refused", async () => {
    await expect(derivePayloadKeys(NEXT_KEY, 2)).rejects.toThrow(CryptoError);
  });
});
