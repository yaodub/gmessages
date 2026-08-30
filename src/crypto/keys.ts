// Reading the P-256 signing key that authenticates token refresh.
//
// The encoding varies: raw hex, base64, PKCS#8, JWK. Guessing wrong yields 32 bytes that are not the key
// and surfaces much later as a refresh the server rejects, so every plausible reading is tried and two
// that disagree are refused rather than one being picked.

import { GmessagesError } from "../errors.js";
import { createPrivateKey } from "node:crypto";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

/** The P-256 scalar the `signRegisterRefresh` requires, and refuses at any other length. */
export const P256_SECRET_KEY_BYTES = 32;

/** Every at-rest form this module is willing to read. Adding one means re-reading  */
export type RefreshKeyEncoding =
  | "hex"
  | "base64"
  | "base64url"
  | "jwk"
  | "pkcs8-pem"
  | "sec1-pem"
  | "pkcs8-der-base64"
  | "sec1-der-base64";

export type RefreshKeyErrorKind =
  /** Nothing to read. */
  | "empty"
  /** No candidate reading produced a 32-byte P-256 scalar. */
  | "unrecognised"
  /** Two candidates produced DIFFERENT keys. Picking one would be a guess. */
  | "ambiguous"
  /** A candidate produced 32 bytes that are not a usable P-256 scalar. */
  | "invalid-scalar"
  /** A self-describing form (JWK, PKCS#8, SEC1) named a curve that is not P-256. */
  | "unsupported-curve";

export interface RefreshKeyReading {
  readonly encoding: RefreshKeyEncoding;
  readonly privateKey: Uint8Array;
}

export interface RefreshKeyErrorDetail {
  /** Length and alphabet class of what was read. Never the value itself. */
  readonly shape?: string;
  /** One line per candidate: which reading was tried and how it failed. */
  readonly candidates?: readonly string[];
}

/**
 * Why a stored refresh key could not be turned into a signing key.
 *
 * Carries shape and per-candidate outcomes, never key material and never a parser's own error —
 * `JSON.parse`, `node:crypto` and `Buffer` all quote or embed their input, which is how a key
 * reaches a log line nobody meant to write.
 */
export class RefreshKeyError extends GmessagesError {
  readonly kind: RefreshKeyErrorKind;
  readonly shape: string;
  readonly candidates: readonly string[];

  constructor(kind: RefreshKeyErrorKind, summary: string, detail: RefreshKeyErrorDetail = {}) {
    const shape = detail.shape ?? "an unexamined string";
    const candidates = detail.candidates ?? [];
    const tail = candidates.length > 0 ? ` — tried: ${candidates.join("; ")}` : "";
    super(`keys: ${summary} (saw ${shape})${tail}`);
    this.name = "RefreshKeyError";
    this.kind = kind;
    this.shape = shape;
    this.candidates = candidates;
  }
}

/**
 * A short, safe handle for a signing key: the first 8 hex of SHA-256 over the COMPRESSED PUBLIC
 * key the scalar derives to. Public by construction and preimage-resistant, so two keys can be told
 * apart in a log without either appearing in one.
 */
export function refreshKeyFingerprint(privateKey: Uint8Array): string {
  return bytesToHex(sha256(p256.getPublicKey(privateKey))).slice(0, 8);
}

/**
 * A fresh P-256 signing key, in the stored form `pairing.ecdsaRefreshKey` holds.
 *
 * Pairing needs one and there is nowhere to get it from: Google's client generates its own on first run
 * and NEVER transmits the public half — the refresh request carries a signature and no key, and the only
 * place the client sends a public key is the QR path's relay registration, a different flow. So this is a
 * local secret by design rather than a credential the server issued.
 *
 * Emitted as a JWK JSON string, which is the same shape a converted browser export produces, so both
 * bootstraps store one form and `readRefreshKey` has one thing to read.
 */
export function generateRefreshKey(): string {
  const privateKey = p256.utils.randomSecretKey();
  const point = p256.getPublicKey(privateKey, false);
  const b64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");
  return JSON.stringify({
    kty: "EC",
    crv: "P-256",
    d: b64url(privateKey),
    // The uncompressed point is `0x04 || x || y`, so the coordinates start at byte 1.
    x: b64url(point.subarray(1, 1 + P256_SECRET_KEY_BYTES)),
    y: b64url(point.subarray(1 + P256_SECRET_KEY_BYTES)),
  });
}

/** The 32 raw bytes `createRegisterRefreshBuilder` takes, or a typed error naming what was seen. */
export function decodeRefreshKey(stored: string): Uint8Array {
  return readRefreshKey(stored).privateKey;
}

/**
 * Decode the `pairing.ecdsaRefreshKey` into a P-256 scalar, reporting which encoding it was in.
 *
 * Every plausible reading is attempted and the survivors compared. One result is accepted, none
 * throws with the candidate list, and two DIFFERENT results throw rather than resolve: a
 * mis-decoded signing key produces a `RegisterRefresh` that fails authentication two layers away
 * with nothing pointing back here.
 */
export function readRefreshKey(stored: string): RefreshKeyReading {
  const text = stored.trim();
  if (text === "") {
    throw new RefreshKeyError("empty", "the stored ECDSA refresh key is empty", {
      shape: "0 chars",
    });
  }

  const shape = describeShape(text);
  const readings: RefreshKeyReading[] = [];
  const notes: string[] = [];
  const rejectedScalars: string[] = [];

  const collect = (attempt: Attempt): void => {
    readings.push(...attempt.readings);
    notes.push(...attempt.notes);
    rejectedScalars.push(...attempt.rejectedScalars);
  };

  collect(tryPem(text, shape));
  collect(tryJwk(text, shape));
  collect(tryHex(text));
  collect(tryBase64Family(text));

  if (readings.length === 0 && rejectedScalars.length > 0) {
    throw new RefreshKeyError(
      "invalid-scalar",
      `decoded to 32 bytes that are not a usable P-256 scalar (${rejectedScalars.join(", ")})`,
      { shape, candidates: notes },
    );
  }

  return resolveRefreshKeyReadings(readings, { shape, candidates: notes });
}

/**
 * The agreement rule, exported so the ambiguous arm can be driven directly.
 *
 * With the eight shipped forms no string can reach the ambiguous arm, so a synthetic pair of readings is the only way to
 * exercise it — and a guard nothing exercises is a guard nobody knows works.
 */
export function resolveRefreshKeyReadings(
  readings: readonly RefreshKeyReading[],
  detail: RefreshKeyErrorDetail = {},
): RefreshKeyReading {
  const distinct = new Map<string, RefreshKeyReading>();
  for (const reading of readings) {
    // Keyed by the BYTES: two encodings of the same key agree and are not an ambiguity. Only a
    // disagreement about the key itself is.
    const key = bytesToHex(reading.privateKey);
    if (!distinct.has(key)) distinct.set(key, reading);
  }

  if (distinct.size === 0) {
    throw new RefreshKeyError(
      "unrecognised",
      "the stored ECDSA refresh key is not a P-256 signing key in any recognised encoding",
      detail,
    );
  }

  if (distinct.size > 1) {
    const named = [...distinct.values()]
      .map((r) => `${r.encoding} → ${refreshKeyFingerprint(r.privateKey)}`)
      .join(", ");
    throw new RefreshKeyError(
      "ambiguous",
      `the stored ECDSA refresh key reads as more than one P-256 key (${named}); refusing to pick`,
      detail,
    );
  }

  return [...distinct.values()][0]!;
}

interface Attempt {
  readonly readings: readonly RefreshKeyReading[];
  readonly notes: readonly string[];
  /** Encodings that produced 32 bytes which are not a valid scalar. Reported separately. */
  readonly rejectedScalars: readonly string[];
}

const NOTHING: Attempt = { readings: [], notes: [], rejectedScalars: [] };

function note(text: string): Attempt {
  return { readings: [], notes: [text], rejectedScalars: [] };
}

/** 32 bytes that are also a usable scalar, or a note saying which half failed. */
function accept(encoding: RefreshKeyEncoding, bytes: Uint8Array): Attempt {
  if (bytes.length !== P256_SECRET_KEY_BYTES) {
    return note(`${encoding}: decoded ${bytes.length} bytes, need ${P256_SECRET_KEY_BYTES}`);
  }
  if (!p256.utils.isValidSecretKey(bytes)) {
    // Catches zero and out-of-range only. A random 32 bytes passes this ~always, so it is not a
    // defence against a wrong decode — the strict encodings above are.
    return { readings: [], notes: [], rejectedScalars: [encoding] };
  }
  return { readings: [{ encoding, privateKey: bytes }], notes: [], rejectedScalars: [] };
}

const PEM_LABEL = /-----BEGIN ([A-Z0-9 ]+)-----/;
/** Separate and global, because `matchAll` needs the flag and a shared /g regex carries `lastIndex`. */
const PEM_LABELS = /-----BEGIN ([A-Z0-9 ]+)-----/g;

/** The encoding a PEM label names, or null when the block is not a private key. */
function pemEncoding(label: string): "pkcs8-pem" | "sec1-pem" | null {
  return label === "PRIVATE KEY" ? "pkcs8-pem" : label === "EC PRIVATE KEY" ? "sec1-pem" : null;
}

function tryPem(text: string, shape: string): Attempt {
  // EVERY block, not the first. `openssl ecparam -name prime256v1 -genkey` — the canonical way to produce
  // one of these — writes an EC PARAMETERS block ahead of the key, and dispatching on the leading label
  // refused a file `node:crypto` parses happily while blaming a block that was never the key.
  const labels = [...text.matchAll(PEM_LABELS)].map((m) => m[1] ?? "");
  if (labels.length === 0) return NOTHING;

  const keyLabel = labels.find((l) => pemEncoding(l) !== null);
  if (keyLabel === undefined) {
    if (labels.includes("ENCRYPTED PRIVATE KEY")) {
      return note("pem: the key is encrypted and there is no passphrase channel");
    }
    return note(`pem: no private-key block among ${labels.map((l) => `"${l}"`).join(", ")}`);
  }
  const encoding = pemEncoding(keyLabel);
  if (encoding === null) return note(`pem: label "${keyLabel}" is not a private key this reads`);

  const scalar = scalarFromNode(() => createPrivateKey(text), shape);
  return scalar === null ? note(`${encoding}: refused by the key parser`) : accept(encoding, scalar);
}

interface JwkFields {
  readonly kty?: unknown;
  readonly crv?: unknown;
  readonly d?: unknown;
  readonly x?: unknown;
  readonly y?: unknown;
}

function tryJwk(text: string, shape: string): Attempt {
  if (!text.startsWith("{")) return NOTHING;

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    // The cause is dropped on purpose: V8's JSON errors quote the input, and the input is a key.
    return note("jwk: the string starts as JSON but does not parse");
  }
  if (typeof parsed !== "object" || parsed === null) return note("jwk: not a JSON object");

  const jwk = parsed as JwkFields;
  if (jwk.kty !== "EC") return note(`jwk: kty is ${describeValue(jwk.kty)}, not "EC"`);
  if (jwk.crv !== "P-256") {
    // Self-describing and decisive: this is a key for another curve, not an unrecognised string.
    throw new RefreshKeyError("unsupported-curve", `the JWK names curve ${describeValue(jwk.crv)}`, {
      shape,
    });
  }
  if (typeof jwk.d !== "string") return note("jwk: no private component d");

  const decoded = decodeStrictBase64(jwk.d, "url");
  if (decoded === null) return note("jwk: d is not canonical base64url");
  if (decoded.length !== P256_SECRET_KEY_BYTES || !p256.utils.isValidSecretKey(decoded)) {
    return accept("jwk", decoded);
  }

  // x and y are optional in whatever wrote the file, and when they are present they are the one
  // cross-check this module gets: the point must be the one d derives to. `createPrivateKey` does
    // NOT check it, which was measured rather than assumed, so the check has to happen here.
  if (typeof jwk.x === "string" && typeof jwk.y === "string") {
    const point = p256.getPublicKey(decoded, false);
    const x = decodeStrictBase64(jwk.x, "url");
    const y = decodeStrictBase64(jwk.y, "url");
    if (x === null || y === null) return note("jwk: x or y is not canonical base64url");
    if (bytesToHex(point) !== `04${bytesToHex(x)}${bytesToHex(y)}`) {
      return note("jwk: d does not derive the public point in x/y");
    }
  }

  return accept("jwk", decoded);
}

function tryHex(text: string): Attempt {
  if (!/^[0-9a-fA-F]+$/.test(text)) return note("hex: not every character is a hex digit");
  if (text.length !== P256_SECRET_KEY_BYTES * 2) {
    return note(`hex: needs ${P256_SECRET_KEY_BYTES * 2} chars, saw ${text.length}`);
  }
  return accept("hex", hexToBytes(text.toLowerCase()));
}

/**
 * The base64 readings, plus the DER forms reachable through one.
 *
 * A blob that decodes to something other than 32 bytes is not discarded: PKCS#8 and SEC1 keys are
 * stored exactly that way, and the DER parse is what tells one from a truncated scalar.
 */
function tryBase64Family(text: string): Attempt {
  const readings: RefreshKeyReading[] = [];
  const notes: string[] = [];
  const rejectedScalars: string[] = [];
  const seenBytes = new Set<string>();

  for (const alphabet of ["standard", "url"] as const) {
    const label = alphabet === "standard" ? "base64" : "base64url";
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

    if (bytes.length === P256_SECRET_KEY_BYTES) {
      const attempt = accept(label, bytes);
      readings.push(...attempt.readings);
      notes.push(...attempt.notes);
      rejectedScalars.push(...attempt.rejectedScalars);
      continue;
    }

    notes.push(`${label}: decoded ${bytes.length} bytes, need ${P256_SECRET_KEY_BYTES}`);
    const der = tryDer(bytes, alphabet === "standard" ? "" : "url-");
    readings.push(...der.readings);
    notes.push(...der.notes);
    rejectedScalars.push(...der.rejectedScalars);
  }

  return { readings, notes, rejectedScalars };
}

function tryDer(bytes: Uint8Array, alphabetPrefix: string): Attempt {
  const readings: RefreshKeyReading[] = [];
  const notes: string[] = [];
  const rejectedScalars: string[] = [];
  for (const type of ["pkcs8", "sec1"] as const) {
    const encoding: RefreshKeyEncoding = type === "pkcs8" ? "pkcs8-der-base64" : "sec1-der-base64";
    const scalar = scalarFromNode(
      () => createPrivateKey({ key: Buffer.from(bytes), format: "der", type }),
      undefined,
    );
    if (scalar === null) {
      notes.push(`${alphabetPrefix}${encoding}: those bytes are not a ${type.toUpperCase()} key`);
      continue;
    }
    const attempt = accept(encoding, scalar);
    readings.push(...attempt.readings);
    notes.push(...attempt.notes);
    rejectedScalars.push(...attempt.rejectedScalars);
  }
  return { readings, notes, rejectedScalars };
}

/**
 * Run a `node:crypto` import and pull the scalar out of it, or null if it refused.
 *
 * The parsing is deliberately not this client’s: a hand-written ASN.1 walk to reach the scalar inside a DER
 * blob is the "write a parser for something the platform already does" move this library avoids on
 * principle, and it would skip the curve and point validation node performs for free.
 *
 * A named curve that is not P-256 throws rather than returning null: the form said what it is.
 */
function scalarFromNode(
  build: () => ReturnType<typeof createPrivateKey>,
  shape: string | undefined,
): Uint8Array | null {
  let exported: { kty?: string; crv?: string; d?: string };
  try {
    exported = build().export({ format: "jwk" }) as { kty?: string; crv?: string; d?: string };
  } catch {
    // Node's OpenSSL errors are not chained: they can carry fragments of the input.
    return null;
  }
  if (exported.kty !== "EC") return null;
  if (exported.crv !== "P-256") {
    throw new RefreshKeyError(
      "unsupported-curve",
      `the stored key is on curve ${describeValue(exported.crv)}`,
      shape === undefined ? {} : { shape },
    );
  }
  if (typeof exported.d !== "string") return null;
  return decodeStrictBase64(exported.d, "url");
}

const ALPHABETS = {
  standard: /^[A-Za-z0-9+/]*={0,2}$/,
  url: /^[A-Za-z0-9\-_]*={0,2}$/,
} as const;

/**
 * Base64, refusing anything that is not the canonical encoding of what it decodes to.
 *
 * `Buffer.from(…, "base64")` silently skips characters outside the alphabet and silently rounds
 * non-canonical trailing bits, so a truncated or garbled key would decode to a plausible-looking
 * scalar. Round-tripping the decode back to text is what makes that impossible. Same rule, and same
 * reason, as `decodeAuthToken`.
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
 * A value's shape for an error message.
 *
 * A short identifier-shaped string is quoted, because "the JWK names curve P-384" is the whole
 * point of the message and a curve label is not key material. Anything longer or carrying other
 * characters is reported by length only: a file that put the key where the label goes must not be
 * able to talk its way into a log line.
 */
function describeValue(value: unknown): string {
  if (typeof value === "string") {
    return /^[A-Za-z0-9-]{1,16}$/.test(value) ? `"${value}"` : `a ${value.length}-char string`;
  }
  return value === null ? "null" : typeof value;
}

/**
 * Length and alphabet class, which is everything an error may say about a key.
 * A PEM label is structural and named; nothing else about the content is.
 */
function describeShape(text: string): string {
  const length = `${text.length} chars`;
  const label = PEM_LABEL.exec(text)?.[1];
  if (label !== undefined) return `${length}, PEM "${label}"`;
  if (text.startsWith("{")) return `${length}, JSON-shaped`;
  if (/^[0-9a-fA-F]+$/.test(text)) return `${length}, hex alphabet`;
  if (ALPHABETS.standard.test(text)) return `${length}, standard base64 alphabet`;
  if (ALPHABETS.url.test(text)) return `${length}, base64url alphabet`;
  return `${length}, no recognised alphabet`;
}
