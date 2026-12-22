// Reading the two 32-byte payload keys out of a stored session, and building a cipher from them.
//
// Both keys must be exactly 32 bytes. The protocol permits 16 for AES, but no pairing path produces one,
// so a 16-byte reading is a truncated decode wearing a valid length and this length check is the only
// defence against it.

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { GmessagesError } from "../errors.js";
import { PayloadCipher, type PayloadKeys } from "./payload.js";

/**
 * Both stored keys are 32 bytes, and this module accepts nothing else.
 *
 * The cipher permits a 16-byte AES key (`rcb = [16, 32]`, the bundle) and this narrows that on
 * purpose. Every key-provisioning path in the bundle yields 32: the GAIA chain's HKDF output is fixed
 * at 32, and the cipher's own mint writes two 32-byte random values (`G_`, `the bundle, L61232-61245`).
 * That mint was the QR-pairing path. QR pairing is gone since the 2026-12-18 build and the mint has no
 * live caller: both remaining call sites pass a flag that is never true (`the bundle, L63378`,
 * `L63497-63499`). Nothing
 * produces a 16-byte key, so a 16-byte reading here is a truncated decode wearing a valid length,
 * and the length gate is the ONLY defence this module has — see `readPayloadKey`.
 */
export const PAYLOAD_KEY_BYTES = 32;

/** Every at-rest form this module reads. Adding one means re-deriving the disjointness argument. */
export type PayloadKeyEncoding = "hex" | "base64" | "base64url" | "jwk-oct";

/** Which of the two opaque strings failed. A field name is structural, never key material. */
export type PayloadKeyField = "aesKey" | "hmacKey";

export type PayloadKeyErrorKind =
  /** Nothing to read. */
  | "empty"
  /** No candidate reading produced 32 bytes. */
  | "unrecognised"
  /** Two candidates produced DIFFERENT keys. Picking one would be a guess. */
  | "ambiguous"
  /** A self-describing form (JWK) named a key type that is not a symmetric octet sequence. */
  | "unsupported-key-type";

export interface PayloadKeyReading {
  readonly encoding: PayloadKeyEncoding;
  readonly key: Uint8Array;
}

export interface PayloadKeyErrorDetail {
  /** Length and alphabet class of what was read. Never the value itself. */
  readonly shape?: string;
  /** One line per candidate: which reading was tried and how it failed. */
  readonly candidates?: readonly string[];
}

/**
 * Why a stored payload key could not be turned into cipher key material.
 *
 * Carries the field name, the shape and the per-candidate outcomes, never key material and never a
 * parser's own error — `JSON.parse` and `Buffer` both quote or embed their input, which is how a key
 * reaches a log line nobody meant to write (`keys.ts` and `persist.ts` drop a cause
 * for the same reason).
 */
export class PayloadKeyError extends GmessagesError {
  readonly kind: PayloadKeyErrorKind;
  readonly field: PayloadKeyField;
  readonly shape: string;
  readonly candidates: readonly string[];

  constructor(
    kind: PayloadKeyErrorKind,
    field: PayloadKeyField,
    summary: string,
    detail: PayloadKeyErrorDetail = {},
  ) {
    const shape = detail.shape ?? "an unexamined string";
    const candidates = detail.candidates ?? [];
    const tail = candidates.length > 0 ? ` — tried: ${candidates.join("; ")}` : "";
    super(`payload-crypto: ${field} ${summary} (saw ${shape})${tail}`);
    this.name = "PayloadKeyError";
    this.kind = kind;
    this.field = field;
    this.shape = shape;
    this.candidates = candidates;
  }
}

/**
 * Domain separator for the fingerprint. A symmetric key has no public counterpart, so unlike
 * `keys.ts`'s fingerprint this digest is taken over secret material; prefixing it means the handle
 * can never be compared against a bare `SHA-256(key)` some other tool computed, and truncating it
 * to 32 bits leaves a label rather than a compression of the key.
 */
const FINGERPRINT_LABEL = utf8ToBytes("gmessages/payload-key-fingerprint/v1");

/** A short, safe handle for a payload key: preimage-resistant, domain-separated, 32 bits wide. */
export function payloadKeyFingerprint(key: Uint8Array): string {
  const input = new Uint8Array(FINGERPRINT_LABEL.length + key.length);
  input.set(FINGERPRINT_LABEL, 0);
  input.set(key, FINGERPRINT_LABEL.length);
  return bytesToHex(sha256(input)).slice(0, 8);
}

/**
 * Decode one of the opaque key strings, reporting which encoding it was in.
 *
 * Same discipline as `keys.ts`, and it matters MORE here. A P-256 scalar has a
 * validity check that catches a decode landing out of range; every 32 bytes is a usable AES or HMAC
 * key, so nothing downstream can tell a mis-decode from the real key. The strict encodings and the
 * exact-length gate are the whole defence, and a permissive decode would hand the cipher plausible
 * garbage that round-trips perfectly against itself and never decrypts on the phone.
 */
export function readPayloadKey(field: PayloadKeyField, stored: string): PayloadKeyReading {
  const text = stored.trim();
  if (text === "") {
    throw new PayloadKeyError("empty", field, "is empty", { shape: "0 chars" });
  }

  const shape = describeShape(text);
  const readings: PayloadKeyReading[] = [];
  const notes: string[] = [];

  const collect = (attempt: Attempt): void => {
    readings.push(...attempt.readings);
    notes.push(...attempt.notes);
  };

  collect(tryJwkOct(text, field, shape));
  collect(tryHex(text));
  collect(tryBase64Family(text));

  return resolvePayloadKeyReadings(field, readings, { shape, candidates: notes });
}

/**
 * The agreement rule, exported so the ambiguous arm can be driven directly.
 *
 * With the four shipped forms no string can reach it: hex needs exactly 64 characters while base64
 * producing 32 bytes needs 43 or 44, so the length classes are disjoint; the standard and URL
 * alphabets differ only on `+/` versus `-_`, so a string carrying one is refused by the other and a
 * string carrying neither decodes identically under both (agreement, not disagreement); and a JWK
 * needs JSON punctuation that appears in no base64 or hex alphabet. That is an argument about
 * today's four forms, not about tomorrow's, so the guard ships and a synthetic pair exercises it.
 */
export function resolvePayloadKeyReadings(
  field: PayloadKeyField,
  readings: readonly PayloadKeyReading[],
  detail: PayloadKeyErrorDetail = {},
): PayloadKeyReading {
  const distinct = new Map<string, PayloadKeyReading>();
  for (const reading of readings) {
    // Keyed by the BYTES: two encodings of the same key agree and are not an ambiguity. Only a
    // disagreement about the key itself is.
    const key = bytesToHex(reading.key);
    if (!distinct.has(key)) distinct.set(key, reading);
  }

  if (distinct.size === 0) {
    throw new PayloadKeyError(
      "unrecognised",
      field,
      `is not ${PAYLOAD_KEY_BYTES} bytes of key material in any recognised encoding`,
      detail,
    );
  }

  if (distinct.size > 1) {
    const named = [...distinct.values()]
      .map((r) => `${r.encoding} → ${payloadKeyFingerprint(r.key)}`)
      .join(", ");
    throw new PayloadKeyError(
      "ambiguous",
      field,
      `reads as more than one key (${named}); refusing to pick`,
      detail,
    );
  }

  return [...distinct.values()][0]!;
}

interface Attempt {
  readonly readings: readonly PayloadKeyReading[];
  readonly notes: readonly string[];
}

const NOTHING: Attempt = { readings: [], notes: [] };

function note(text: string): Attempt {
  return { readings: [], notes: [text] };
}

/**
 * Exactly 32 bytes, or a note saying what was decoded instead. There is no second check to fall
 * back on the way `keys.ts` has `isValidSecretKey`: any 32 bytes is a usable symmetric key, so the
 * length is the whole gate.
 */
function accept(encoding: PayloadKeyEncoding, bytes: Uint8Array): Attempt {
  if (bytes.length !== PAYLOAD_KEY_BYTES) {
    return note(`${encoding}: decoded ${bytes.length} bytes, need ${PAYLOAD_KEY_BYTES}`);
  }
  return { readings: [{ encoding, key: bytes }], notes: [] };
}

interface JwkFields {
  readonly kty?: unknown;
  readonly k?: unknown;
  readonly alg?: unknown;
}

/** RFC 7518's octet-sequence JWK, the form `subtle.exportKey("jwk", …)` emits for a raw key. */
function tryJwkOct(text: string, field: PayloadKeyField, shape: string): Attempt {
  if (!text.startsWith("{")) return NOTHING;

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    // The cause is dropped on purpose: V8's JSON errors quote the input, and the input is a key.
    return note("jwk-oct: the string starts as JSON but does not parse");
  }
  if (typeof parsed !== "object" || parsed === null) return note("jwk-oct: not a JSON object");

  const jwk = parsed as JwkFields;
  if (jwk.kty !== "oct") {
    // Self-describing and decisive: an asymmetric JWK in this field is the wrong key entirely, not
    // an unrecognised string, and reporting it as "unrecognised" would send the reader hunting an
    // encoding problem that is not there.
    throw new PayloadKeyError(
      "unsupported-key-type",
      field,
      `is a JWK whose kty is ${describeValue(jwk.kty)}, not "oct"`,
      { shape },
    );
  }
  if (typeof jwk.k !== "string") return note("jwk-oct: no key octets k");

  const decoded = decodeStrictBase64(jwk.k, "url");
  if (decoded === null) return note("jwk-oct: k is not canonical base64url");
  return accept("jwk-oct", decoded);
}

function tryHex(text: string): Attempt {
  if (!/^[0-9a-fA-F]+$/.test(text)) return note("hex: not every character is a hex digit");
  if (text.length !== PAYLOAD_KEY_BYTES * 2) {
    return note(`hex: needs ${PAYLOAD_KEY_BYTES * 2} chars, saw ${text.length}`);
  }
  return accept("hex", hexToBytes(text.toLowerCase()));
}

function tryBase64Family(text: string): Attempt {
  const readings: PayloadKeyReading[] = [];
  const notes: string[] = [];
  const seenBytes = new Set<string>();

  for (const alphabet of ["standard", "url"] as const) {
    const label: PayloadKeyEncoding = alphabet === "standard" ? "base64" : "base64url";
    const bytes = decodeStrictBase64(text, alphabet);
    if (bytes === null) {
      notes.push(`${label}: not canonical ${label}`);
      continue;
    }

    // The two alphabets agree on every string containing neither `+/` nor `-_`. Same bytes is
    // agreement, not ambiguity, so the second reading is dropped rather than compared.
    const seen = bytesToHex(bytes);
    if (seenBytes.has(seen)) continue;
    seenBytes.add(seen);

    const attempt = accept(label, bytes);
    readings.push(...attempt.readings);
    notes.push(...attempt.notes);
  }

  return { readings, notes };
}

const ALPHABETS = {
  standard: /^[A-Za-z0-9+/]*={0,2}$/,
  url: /^[A-Za-z0-9\-_]*={0,2}$/,
} as const;

/**
 * Base64, refusing anything that is not the canonical encoding of what it decodes to.
 *
 * `Buffer.from(…, "base64")` silently skips characters outside the alphabet and silently rounds
 * non-canonical trailing bits, so a truncated or garbled key decodes to a plausible-looking one.
 * Round-tripping the decode back to text is what makes that impossible. Same rule, and same reason,
 * as `decodeAuthToken` and `keys.ts`.
 */
function decodeStrictBase64(text: string, alphabet: "standard" | "url"): Uint8Array | null {
  if (text === "" || !ALPHABETS[alphabet].test(text)) return null;
  const unpadded = text.replace(/=+$/, "");
  if (unpadded.length % 4 === 1) return null;

  const standard = alphabet === "url" ? unpadded.replace(/-/g, "+").replace(/_/g, "/") : unpadded;
  const bytes = new Uint8Array(Buffer.from(standard, "base64"));
  if (Buffer.from(bytes).toString("base64").replace(/=+$/, "") !== standard) return null;
  return bytes;
}

/**
 * A value's shape for an error message. A short identifier-shaped string is quoted, because
 * `kty is "EC"` is the whole point of that message and a JWK key type is not key material.
 */
function describeValue(value: unknown): string {
  if (typeof value === "string") {
    return /^[A-Za-z0-9-]{1,16}$/.test(value) ? `"${value}"` : `a ${value.length}-char string`;
  }
  return value === null ? "null" : typeof value;
}

/** Length and alphabet class, which is everything an error may say about a key. */
function describeShape(text: string): string {
  const length = `${text.length} chars`;
  if (text.startsWith("{")) return `${length}, JSON-shaped`;
  if (/^[0-9a-fA-F]+$/.test(text)) return `${length}, hex alphabet`;
  if (ALPHABETS.standard.test(text)) return `${length}, standard base64 alphabet`;
  if (ALPHABETS.url.test(text)) return `${length}, base64url alphabet`;
  return `${length}, no recognised alphabet`;
}

/** The two fields of the `PairingState` this module reads, and nothing else from it. */
export interface StoredPayloadKeys {
  readonly aesKey: string;
  readonly hmacKey: string;
}

export interface PayloadKeyReadings {
  readonly enc: PayloadKeyReading;
  readonly hmac: PayloadKeyReading;
}

/**
 * Both stored keys, decoded independently and kept in their own slots.
 *
 * The assignment is the load-bearing part and it is deliberately not symmetric: `aesKey` is the
 * AES-256-CTR key and `hmacKey` is the HMAC-SHA256 key, which is `tcb(encKey, hmacKey)`'s argument
 * order where `_.wcb.init` feeds it `g_crypto_msg_enc_key` then `g_crypto_msg_hmac`
 * (`the bundle, L50591`, `50594`). Swapping the two produces a cipher that
 * round-trips perfectly against itself, passes every test that only encrypts and decrypts here, and
 * is silently undecryptable by the phone. `test/payload-crypto.test.ts` decrypts across an independently built
 * cipher rather than trusting a round trip.
 */
export function readPayloadKeys(stored: StoredPayloadKeys): PayloadKeyReadings {
  return {
    enc: readPayloadKey("aesKey", stored.aesKey),
    hmac: readPayloadKey("hmacKey", stored.hmacKey),
  };
}

/** The cipher, keyed from a stored pairing, with the encodings and handles it was keyed from. */
export interface PayloadCrypto {
  readonly encodings: { readonly enc: PayloadKeyEncoding; readonly hmac: PayloadKeyEncoding };
  /** Safe handles, for a log line that has to say WHICH keys these were. Never the keys. */
  readonly fingerprints: { readonly enc: string; readonly hmac: string };
  /** Plaintext to `ciphertext || iv(16) || hmac(32)`. The outbound SUBSCRIBE payload. */
  encrypt(plaintext: Uint8Array): Promise<Uint8Array>;
  /** A frame back to plaintext, verify-then-decrypt. Carried at `RPCMessageData` field 8. */
  decrypt(frame: Uint8Array): Promise<Uint8Array>;
}

/**
 * Key the `PayloadCipher` from a stored pairing.
 *
 * The stored keys are the cipher's keys directly, with no derivation in between: `Peb`
 * (the bundle) persists the chain's `{uv, Lz}` outputs and `_.wcb.init` (the bundle) loads
 * them straight into `tcb`. Running `derivePayloadKeys` over them here would derive a second time
 * and produce keys the phone has never seen.
 *
 * A wrong-but-well-formed key is NOT undetectable the way `keys.ts`'s is: the first inbound
 * encrypted push fails its HMAC locally, and `decrypt` throws where the dispatcher counts it.
 */
export async function createPayloadCrypto(stored: StoredPayloadKeys): Promise<PayloadCrypto> {
  const readings = readPayloadKeys(stored);
  const keys: PayloadKeys = { encKey: readings.enc.key, hmacKey: readings.hmac.key };
  const cipher = await PayloadCipher.create(keys);
  return {
    encodings: { enc: readings.enc.encoding, hmac: readings.hmac.encoding },
    fingerprints: {
      enc: payloadKeyFingerprint(readings.enc.key),
      hmac: payloadKeyFingerprint(readings.hmac.key),
    },
    encrypt: (plaintext) => cipher.encrypt(plaintext),
    decrypt: (frame) => cipher.decrypt(frame),
  };
}
