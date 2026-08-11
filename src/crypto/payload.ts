// The payload cipher: `ciphertext || iv(16) || tag(32)`, AES-256-CTR with HMAC-SHA-256 over
// `ciphertext || iv`. The tag is verified BEFORE decrypting, so a corrupted frame is rejected rather than
// turned into plausible garbage. (Layout stated to match the code below — `encrypt` builds
// `concat(ciphertext, iv)` then appends the tag; a reader who trusts a reversed header ships a frame the
// phone silently rejects.)
//
// Also here: the HKDF chain from an ECDH shared secret to those keys. Which derived half is the AES key
// and which the HMAC key depends on a version rule, and swapping them produces a client that encrypts
// successfully and is never understood by the server.

import { GmessagesError } from "../errors.js";

export class CryptoError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "CryptoError";
  }
}

const subtle = globalThis.crypto.subtle;
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

// WebCrypto's typings narrow `BufferSource` to views over a plain `ArrayBuffer`, which a subarray
// or a Buffer is not. The runtime takes either; only the compiler objects, so the narrowing is
// spelled once here rather than at every call.
const bufferSource = (view: Uint8Array): Uint8Array<ArrayBuffer> => view as Uint8Array<ArrayBuffer>;

function concat(...parts: Uint8Array[]): Uint8Array {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** The IV a frame carries, and the counter block it seeds. */
export const IV_BYTES = 16;

/** HMAC-SHA256, whole. */
export const TAG_BYTES = 32;

/** IV plus tag with an empty ciphertext. Nothing shorter can carry both. */
export const MIN_FRAME_BYTES = IV_BYTES + TAG_BYTES;

/** Both AES key sizes the cipher accepts; the derivation chain only ever produces 32. */
const AES_KEY_BYTES = [16, 32];

/** Every derived key is 32 bytes. The protocol fixes the length; it is not a parameter. */
export const DERIVED_KEY_BYTES = 32;

/** The salt every session key hangs off. Google hardcodes it; it is SHA-256("D2D"). */
export const D2D_SALT = new Uint8Array([
  130, 170, 85, 160, 211, 151, 248, 131, 70, 202, 28, 238, 141, 57, 9, 185, 95, 19, 250, 125, 235,
  29, 74, 179, 131, 118, 184, 37, 109, 168, 85, 16,
]);

const CLIENT_INFO = utf8("client");
const SERVER_INFO = utf8("server");
const REV1_ENC_SALT = utf8("Ditto salt 1");
const REV1_ENC_INFO = utf8("Ditto info 1");
const REV1_HMAC_SALT = utf8("Ditto salt 2");
const REV1_HMAC_INFO = utf8("Ditto info 2");

/** The two keys the cipher runs on, stored as `g_crypto_msg_enc_key` / `g_crypto_msg_hmac`. */
export interface PayloadKeys {
  readonly encKey: Uint8Array;
  readonly hmacKey: Uint8Array;
}

/** Java's `String.hashCode` over bytes, and the ordering key for the rev-1 derivation. */
export function byteHash(bytes: Uint8Array): number {
  let hash = 1;
  for (const byte of bytes) {
    // Two hazards, both load-bearing: `<< 24 >> 24` reads the byte as a SIGNED int8, so anything
    // above 0x7f subtracts, and `| 0` wraps the accumulator at 32 bits. Dropping either one
    // reorders keys and derives a different session.
    hash = (Math.imul(31, hash) + ((byte << 24) >> 24)) | 0;
  }
  return hash;
}

/** HKDF-SHA256. The output length is fixed at 32 bytes by the protocol, never negotiated. */
export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
): Promise<Uint8Array> {
  const key = await subtle.importKey("raw", bufferSource(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: bufferSource(salt), info: bufferSource(info) },
    key,
    DERIVED_KEY_BYTES * 8,
  );
  return new Uint8Array(bits);
}

const counterParams = (iv: Uint8Array) =>
  ({
    name: "AES-CTR",
    counter: bufferSource(iv),
    // The whole 128-bit block is the counter. A narrower counter agrees with this one on every
    // message short enough to matter and diverges at the wrap, which is not a failure anyone sees.
    length: 128,
  }) as const;

/**
 * The relay payload cipher: AES-256-CTR under an HMAC-SHA256 tag.
 *
 * Frame layout, in this order:
 *
 *     ciphertext || iv(16) || hmac_sha256(ciphertext || iv)(32)
 */
export class PayloadCipher {
  private constructor(
    private readonly encKey: CryptoKey,
    private readonly hmacKey: CryptoKey,
  ) {}

  static async create(keys: PayloadKeys): Promise<PayloadCipher> {
    if (!AES_KEY_BYTES.includes(keys.encKey.length)) {
      throw new CryptoError(`AES key is ${keys.encKey.length} bytes, must be 16 or 32`);
    }
    // WebCrypto imports an HMAC key of ANY length without complaint — a 1-byte or empty MAC key works
    // mechanically and silently gutters the integrity the tag exists for. Every in-tree derivation
    // produces DERIVED_KEY_BYTES, so anything else reaching this exported class is a caller's bug.
    if (keys.hmacKey.length !== DERIVED_KEY_BYTES) {
      throw new CryptoError(`HMAC key is ${keys.hmacKey.length} bytes, must be ${DERIVED_KEY_BYTES}`);
    }
    const encKey = await subtle.importKey(
      "raw",
      bufferSource(keys.encKey),
      { name: "AES-CTR" },
      false,
      ["encrypt", "decrypt"],
    );
    const hmacKey = await subtle.importKey(
      "raw",
      bufferSource(keys.hmacKey),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"],
    );
    return new PayloadCipher(encKey, hmacKey);
  }

  async encrypt(plaintext: Uint8Array): Promise<Uint8Array> {
    const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const ciphertext = new Uint8Array(
      await subtle.encrypt(counterParams(iv), this.encKey, bufferSource(plaintext)),
    );
    const body = concat(ciphertext, iv);
    return concat(body, await this.sign(body));
  }

  async decrypt(frame: Uint8Array): Promise<Uint8Array> {
    if (frame.length < MIN_FRAME_BYTES) {
      throw new CryptoError(`frame is ${frame.length} bytes, below the ${MIN_FRAME_BYTES} minimum`);
    }
    const body = frame.subarray(0, frame.length - TAG_BYTES);
    const tag = frame.subarray(frame.length - TAG_BYTES);
    // Verify, THEN decrypt. Swapping these two statements still round-trips against ourselves and
    // still passes every happy-path test, while handing an attacker a decryption oracle.
    if (!(await this.verify(body, tag))) throw new CryptoError("payload authentication failed");
    const iv = body.subarray(body.length - IV_BYTES);
    const ciphertext = body.subarray(0, body.length - IV_BYTES);
    return new Uint8Array(
      await subtle.decrypt(counterParams(iv), this.encKey, bufferSource(ciphertext)),
    );
  }

  private async sign(body: Uint8Array): Promise<Uint8Array> {
    const tag = new Uint8Array(await subtle.sign("HMAC", this.hmacKey, bufferSource(body)));
    // The tag ships whole. A truncated tag round-trips against itself perfectly and only shows up
    // as the phone refusing to decrypt, so the length is asserted rather than assumed.
    if (tag.length !== TAG_BYTES) throw new CryptoError(`HMAC tag is ${tag.length} bytes`);
    return tag;
  }

  private async verify(body: Uint8Array, tag: Uint8Array): Promise<boolean> {
    const expected = await this.sign(body);
    if (expected.length !== tag.length) return false;
    let diff = 0;
    for (let i = 0; i < tag.length; i++) diff |= expected[i]! ^ tag[i]!;
    return diff === 0;
  }
}

/** `SHA-256(D2D_SALT || lower || higher)`, ordered by `byteHash`. A tie puts the HMAC key first. */
export async function rev1KeyDigest(keys: PayloadKeys): Promise<Uint8Array> {
  const encFirst = byteHash(keys.encKey) < byteHash(keys.hmacKey);
  const first = encFirst ? keys.encKey : keys.hmacKey;
  const second = encFirst ? keys.hmacKey : keys.encKey;
  const digest = await subtle.digest("SHA-256", bufferSource(concat(D2D_SALT, first, second)));
  return new Uint8Array(digest);
}

/** The rev-1 tail, Google's `DERIVE_GAIA_PAIRING_REV1_KEYS`: order, hash, then two more HKDFs. */
export async function deriveGaiaPairingRev1Keys(keys: PayloadKeys): Promise<PayloadKeys> {
  const digest = await rev1KeyDigest(keys);
  return {
    encKey: await hkdfSha256(digest, REV1_ENC_SALT, REV1_ENC_INFO),
    hmacKey: await hkdfSha256(digest, REV1_HMAC_SALT, REV1_HMAC_INFO),
  };
}

/**
 * The session's AES and HMAC keys, from the handshake's `nextKey`.
 *
 * Version 0 uses the `client` / `server` pair raw; version 1 applies the rev-1 tail on top of it.
 * Nothing above 1 is negotiable.
 */
export async function derivePayloadKeys(
  nextKey: Uint8Array,
  keyDerivationVersion: number,
): Promise<PayloadKeys> {
  const base: PayloadKeys = {
    encKey: await hkdfSha256(nextKey, D2D_SALT, CLIENT_INFO),
    hmacKey: await hkdfSha256(nextKey, D2D_SALT, SERVER_INFO),
  };
  if (keyDerivationVersion === 0) return base;
  if (keyDerivationVersion === 1) return deriveGaiaPairingRev1Keys(base);
  throw new CryptoError(`unsupported key derivation version ${keyDerivationVersion}`);
}
