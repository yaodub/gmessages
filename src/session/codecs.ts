import { GmessagesError } from "../errors.js";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import type { AuthHeader } from "../measured/gen/measured_pb.js";
import { AuthHeaderSchema } from "../measured/gen/measured_pb.js";
import { parseLossless, type JsonValue } from "../codec/json.js";
import { pbliteEncode } from "../codec/pblite.js";
import type { RefreshResponse } from "./session.js";
import { createAuthHeader } from "./transport.js";

export class CodecError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "CodecError";
  }
}

// Field numbers, each from the setter Google's own client calls. Constants rather than descriptor
// lookups on purpose: the recovered `relay`/`registration` stubs declare only `header`, so half of
// these have no descriptor to look up, and the oracle differential in test/codecs.test.ts fails
// loudly if Google's own output ever moves.

/** `m.setHeader(t)` on `HSa`, the bundle -> `_.U(this, 1, a)`. */
const RECEIVE_HEADER_FIELD = 1;

/** `c.setHeader(g)` in `PSa`, the bundle; `_.hSa.setHeader` is `_.U(this, 1, a)`, the bundle. */
const REFRESH_HEADER_FIELD = 1;
/** `_.Uq(b, 3, d)` in `uSa`, the bundle. Microseconds. */
const REFRESH_TIMESTAMP_FIELD = 3;
/** `_.Xq(a, 4, c)` in `ob`, the bundle. DER ECDSA. */
const REFRESH_SIGNATURE_FIELD = 4;
/** `_.U(b, 13, a)` in `Qp`, the bundle. Three empty fields, so it serializes to `[]`. */
const REFRESH_INNER_FIELD = 13;
/** `_.ko(a, 16, 2)` in `ob`, the bundle. Unconditional on every refresh. */
const REFRESH_MESSAGE_TYPE_FIELD = 16;
const REFRESH_MESSAGE_TYPE = 2;

/** `_.T(d, _.rz, 2)` in `uSa`, the bundle. */
const REFRESH_RESPONSE_TOKEN_FIELD = 2;
/** The server asking the client to re-sign against the server's clock. */
const REFRESH_RESPONSE_RETRY_FIELD = 3;
/** `_.Xo(d, 4)`, the bundle. Google's own clock, microseconds. */
const REFRESH_RESPONSE_SERVER_TIME_FIELD = 4;
/** `_.yn(e, 1)`, the bundle. The token bytes. */
const TOKEN_PAYLOAD_FIELD = 1;
/** `_.Xo(e, 2)`, the bundle. TTL, microseconds. */
const TOKEN_TTL_FIELD = 2;

/** `SRa = function(a, b) { return _.U(a, 7, b) }`, the bundle — the SUBMESSAGE setter. */
const AUTH_CONFIG_VERSION_FIELD = 7;

/**
 * The client version the header declares, and the relay's answer when it declares none.
 *
 * `Xi` mints every header as `QRa(SRa(new _.$y, this.Za), …)` (the bundle), so field 7 is set on
 * every request Google's client makes, and `this.Za` is the `TACHYON_CLIENT_INFO` provider
 * (`_.sz`'s constructor takes it first, the bundle; `A7a` passes `_.w(_.UC)`). `_.UC`
 * (the bundle) builds it on `LRa` (the bundle):
 *
 *     _.lo(b, 3, a.Kj[0]) _.lo(b, 4, a.Kj[1]) _.lo(b, 5, a.Kj[2])   // the version triple
 *     _.ko(b, 7, 4)       _.ko(b, 9, 6)                             // two constants
 *
 * sent `[]` here instead, on the reasoning that an empty submessage is what Google's own
 * serializer emits and that the populated shape had never been measured. Both halves were wrong:
 * the shape is in the bundle at the lines above, and the relay does not accept the empty one.
 *
 * MEASURED 2026-08-04, four requests inside two minutes against one live jar, one signed body and
 * one header set, moving this slot and the device slot independently:
 *
 *   version populated, device populated  -> HTTP 200, 104-byte token, TTL 86400000000µs
 *   version populated, device ABSENT     -> HTTP 200, the same
 *   version EMPTY,     device populated  -> HTTP 501, gRPC 12, `TachyonError[1]`
 *   version EMPTY,     device absent     -> HTTP 501, the same
 *
 * So Registration dispatches on the declared client version and answers "operation is not
 * implemented, or supported, or enabled" to a client that declares none — a status that reads as a
 * server-side gap and is in fact a missing field. The device at request field 2, which the working
 * reference sends and this codec does not, is not read at all.
 *
 * Version-sensitive by construction: `messages.google.com/web/config` reports the live client's
 * `clientVersion`, and the value below was a day behind it when the relay accepted it, so the check
 * is evidently not equality. It will rot eventually.
 */
export const CLIENT_VERSION = { year: 2026, month: 7, day: 30, v1: 4, v2: 6 } as const;

/** `_.UC`'s five field numbers, in its own order. */
const VERSION_YEAR_FIELD = 3;
const VERSION_MONTH_FIELD = 4;
const VERSION_DAY_FIELD = 5;
const VERSION_V1_FIELD = 7;
const VERSION_V2_FIELD = 9;

/** The client version as the nested array field 7 carries. Holes at 1, 2, 6 and 8, as Google has it. */
export function encodeClientVersion(version: typeof CLIENT_VERSION = CLIENT_VERSION): unknown[] {
  return envelope([
    [VERSION_YEAR_FIELD, version.year],
    [VERSION_MONTH_FIELD, version.month],
    [VERSION_DAY_FIELD, version.day],
    [VERSION_V1_FIELD, version.v1],
    [VERSION_V2_FIELD, version.v2],
  ]);
}

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * Lay values out by field number the way the encoder does: interior holes become null, and the
 * array ends at the highest set field rather than being padded to the descriptor.
 */
function envelope(entries: ReadonlyArray<readonly [number, unknown]>): unknown[] {
  const out: unknown[] = [];
  for (const [field, value] of entries) out[field - 1] = value;
  for (let i = 0; i < out.length; i++) if (out[i] === undefined) out[i] = null;
  return out;
}

/** the 64-bit rule: a number while one is exact, a decimal string past 2^53. */
function encodeInt64(value: bigint): number | string {
  return value <= MAX_SAFE && value >= -MAX_SAFE ? Number(value) : value.toString();
}

function readInt64(raw: JsonValue | undefined): bigint | null {
  if (typeof raw === "bigint") return raw;
  if (typeof raw === "number") return Number.isInteger(raw) ? BigInt(raw) : null;
  if (typeof raw === "string" && /^-?\d+$/.test(raw)) return BigInt(raw);
  return null;
}

/** pblite writes bool as the number 1. `_.fp` also reads a JSON `true`, so both are accepted. */
function readBool(raw: JsonValue | undefined): boolean {
  return raw === 1 || raw === true;
}

/**
 * The auth header as a pblite array, with field 7 rendered as the populated submessage it is.
 *
 * `gmeasured.AuthHeader` declares `config_version` as bytes, which is byte-identical to a
 * submessage in BINARY protobuf and is not in pblite: bytes serialize to a base64 string, a
 * submessage to a nested array. `SRa` is `_.U(a, 7, b)`, the submessage setter, five lines from the
 * `_.Xq` used on field 6. So this slot is a nested array rather than a base64 string, and the bytes
 * a caller might carry in the message's own `configVersion` still cannot be rendered into one.
 *
 * The CONTENT comes from `CLIENT_VERSION` rather than from the message, because the relay refuses
 * an empty one and `measured.proto` cannot express a populated one. See that constant for the
 * measurement and for what it costs to fix properly.
 */
export function encodeAuthHeader(auth: AuthHeader): unknown[] {
  // No guard or hand-patch here. Field 7 is declared as a real ConfigVersion submessage rather than as
  // `bytes`, so `pbliteEncode` renders it correctly on its own and grafting the array in afterwards would
  // overwrite a correct value with a duplicate.
  const array = pbliteEncode(auth, AuthHeaderSchema);
  if (array[AUTH_CONFIG_VERSION_FIELD - 1] == null) {
    // Absent means the caller built a header without one. The relay answers 501 UNIMPLEMENTED to an
    // empty client version, so supply the measured default rather than send nothing.
    array[AUTH_CONFIG_VERSION_FIELD - 1] = encodeClientVersion();
  }
  for (let i = 0; i < array.length; i++) if (array[i] === undefined) array[i] = null;
  return array;
}

/**
 * The `ReceiveMessages` long-poll body: the minted auth header at the envelope's field 1.
 *
 * Field 4, a resume hint carrying a start timestamp, is deliberately not set — the request the live
 * relay accepted carried the header alone.
 */
export function buildReceiveRequest(auth: AuthHeader): string {
  return JSON.stringify(envelope([[RECEIVE_HEADER_FIELD, encodeAuthHeader(auth)]]));
}

/** UTF-8 `` `${requestId}:${timestamp}` `` — `ARa`, the bundle. */
export function refreshSigningMessage(requestId: string, signedAtMicros: bigint): Uint8Array {
  return new TextEncoder().encode(`${requestId}:${signedAtMicros}`);
}

/**
 * ECDSA P-256 over SHA-256, ASN.1 DER. Google hands WebCrypto the message and lets it hash; pre-hashing
 * and signing the digest is the identical operation.
 *
 * The nonce is RFC 6979 deterministic where Google's WebCrypto is random. Both are valid ECDSA and
 * verify identically; determinism is what lets a test assert the exact signature bytes.
 */
export function signRegisterRefresh(
  privateKey: Uint8Array,
  requestId: string,
  signedAtMicros: bigint,
): Uint8Array {
  if (privateKey.length !== 32) {
    throw new CodecError(`codecs: the P-256 signing key is ${privateKey.length} bytes, must be 32`);
  }
  const digest = sha256(refreshSigningMessage(requestId, signedAtMicros));
  return p256.sign(digest, privateKey, { prehash: false, format: "der" });
}

export interface RegisterRefreshOptions {
  /**
   * The raw 32-byte P-256 scalar. How stores it is the business; this codec takes bytes so it
   * asserts nothing about an at-rest encoding nothing has confirmed.
   */
  readonly privateKey: Uint8Array;
  /**
   * The token the session currently holds. Auth mode 3 puts it in the refresh header, and Google
   * refuses to build the request without one (`Error("Lb")`, the bundle).
   */
  readonly currentToken: () => Uint8Array;
  readonly network?: string;
  /** Defaults to `crypto.randomUUID`. Google's own ids carry a per-session tail. */
  readonly newRequestId?: () => string;
}

/**
 * The `RegisterRefresh` body builder, closed over the signing key and the held token.
 *
 * A factory rather than a bare function because hands the seam only a timestamp, and the
 * signature needs a key while the header needs the current token.
 */
export function createRegisterRefreshBuilder(
  options: RegisterRefreshOptions,
): (signedAtMicros: bigint) => string {
  const newRequestId = options.newRequestId ?? ((): string => crypto.randomUUID());
  return (signedAtMicros: bigint): string => {
    const requestId = newRequestId();
    const header = createAuthHeader({
      requestId,
      tachyonAuthToken: options.currentToken(),
      ...(options.network !== undefined ? { network: options.network } : {}),
    });
    const signature = signRegisterRefresh(options.privateKey, requestId, signedAtMicros);
    return JSON.stringify(
      envelope([
        [REFRESH_HEADER_FIELD, encodeAuthHeader(header)],
        [REFRESH_TIMESTAMP_FIELD, encodeInt64(signedAtMicros)],
        [REFRESH_SIGNATURE_FIELD, Buffer.from(signature).toString("base64")],
        // Google builds this inner message with three empty values, all proto3 defaults, so its own
        // serializer drops every one and emits `[]`. Reconstructing the empty slots would differ.
        [REFRESH_INNER_FIELD, []],
        [REFRESH_MESSAGE_TYPE_FIELD, REFRESH_MESSAGE_TYPE],
      ]),
    );
  };
}

/**
 * Classify a `RegisterRefresh` response into the three obligations.
 *
 * The order is Google's: token submessage first, then the clock-skew bool, then the hard error
 * (`uSa`, the bundle). There is no TTL fallback — absent token data throws upstream.
 *
 * One deliberate divergence: a token submessage that is PRESENT but carries no payload reads as
 * `no-token-data` here, where Google would install an empty credential. An empty credential
 * authenticates as nobody while passing every later presence check, so it fails here
 * instead of at the next poll.
 */
export function parseRefreshResponse(body: readonly JsonValue[]): RefreshResponse {
  const tokenSlot = body[REFRESH_RESPONSE_TOKEN_FIELD - 1];
  if (Array.isArray(tokenSlot)) {
    const payload = tokenSlot[TOKEN_PAYLOAD_FIELD - 1];
    const ttlMicros = readInt64(tokenSlot[TOKEN_TTL_FIELD - 1]);
    if (typeof payload === "string" && payload !== "" && ttlMicros !== null) {
      return { kind: "token", token: payload, ttlMicros };
    }
  }

  if (readBool(body[REFRESH_RESPONSE_RETRY_FIELD - 1])) {
    const serverTimeMicros = readInt64(body[REFRESH_RESPONSE_SERVER_TIME_FIELD - 1]);
    // Field 3 without field 4 would send us re-signing against nothing; that is not a skew.
    if (serverTimeMicros !== null) return { kind: "clock-skew", serverTimeMicros };
  }

  return { kind: "no-token-data" };
}

/** Google prefixes its own JSON with this on the rotation endpoint. */
const XSSI_PREFIX = ")]}'";

/** A whole JSON string that is an address, not a sentence that contains one. */
const EMAIL_EXACT = /^[^\s@]+@[^\s@.]+(?:\.[^\s@.]+)+$/;

/** The scan used only when the body will not parse. Deliberately narrower than `EMAIL_EXACT`. */
const EMAIL_SCAN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/;

/** Where an address was found, as pblite slot indices, so one live capture can replace the scan. */
export interface ConfigEmailHit {
  readonly path: readonly (number | string)[];
  readonly email: string;
}

function stripXssiPrefix(text: string): string {
  const trimmed = text.trimStart();
  return trimmed.startsWith(XSSI_PREFIX) ? trimmed.slice(XSSI_PREFIX.length) : trimmed;
}

/**
 * Every address-shaped string in the config body, with its path.
 *
 * A search rather than a field read. `messages.google.com/web/config` appears in none of the captured
 * bundles and no recovered message describes it, so nothing here can name the field that holds the email.
 * A capture of that response would replace this with a real field path.
 */
export function findConfigEmails(text: string): ConfigEmailHit[] {
  const root = parseConfigBody(text);
  return root === undefined ? [] : collectEmails(root);
}

/** Undefined means the body is not JSON at all, which is a different answer from "no address". */
function parseConfigBody(text: string): JsonValue | undefined {
  try {
    return parseLossless(stripXssiPrefix(text));
  } catch {
    return undefined;
  }
}

function collectEmails(root: JsonValue): ConfigEmailHit[] {
  const hits: ConfigEmailHit[] = [];
  const walk = (node: JsonValue, path: (number | string)[]): void => {
    if (typeof node === "string") {
      if (EMAIL_EXACT.test(node)) hits.push({ path: [...path], email: node });
      return;
    }
    if (Array.isArray(node)) {
      node.forEach((child, index) => {
        walk(child, [...path, index]);
      });
      return;
    }
    if (node !== null && typeof node === "object") {
      for (const [key, child] of Object.entries(node)) walk(child, [...path, key]);
    }
  };
  walk(root, []);
  return hits;
}

/**
 * Something that identifies the account, or null when the response identifies nobody — which 018
 * reads as a dead jar.
 *
 * CORRECTED 2026-08-05, and the previous version was inverted in practice.
 * It looked only for an email, on the belief that `/web/config` carries one. It does not: the live
 * body is a pblite array whose first elements are a date and a server build label, and it contains
 * no "@" anywhere. Meanwhile the SIGNED-OUT response is a 1.2MB HTML app shell which does contain
 * "@" and "gmail" incidentally. So an email-only check read the signed-out shell as alive and the
 * real config as DEAD — a false "dead" that refuses to connect a perfectly healthy session, exactly
 * the failure the old comment said it was avoiding.
 *
 * The signal that actually distinguishes them is the SHAPE: the config parses as an array, the app
 * shell is HTML and does not parse at all. So:
 *   - an address in a parsed body wins, when one is there (some responses may carry one);
 *   - otherwise a parsed ARRAY is itself the proof of a live origin session, and its build label is
 *     returned as the identifying string;
 *   - a body that does not parse falls back to a raw address scan, then to null.
 *
 * Still biased toward "alive": a false "alive" degrades to the real 401, which settled as the
 * better failure.
 */
export function parseConfigIdentity(text: string): string | null {
  const root = parseConfigBody(text);
  if (root !== undefined) {
    const hits = collectEmails(root);
    if (hits.length > 0) return hits[0]!.email;
    // A parsed ARRAY is the config body, which only a live origin session is served. Its
    // first string element is the date/build label — enough to identify the response as the config.
    if (Array.isArray(root)) {
      const label = root.find((value): value is string => typeof value === "string" && value !== "");
      if (label !== undefined) return label;
    }
    return null;
  }
  return EMAIL_SCAN.exec(text)?.[0] ?? null;
}

const BASE64_CANONICAL = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * The stored Tachyon token to the bytes the auth header carries.
 *
 * The token's string form is the base64 a pblite `bytes` slot arrives as, so this is a base64
 * decode and the round trip through `parseRefreshResponse` closes. Strict rather than permissive:
 * `Buffer.from(…, "base64")` silently drops characters it does not recognise, and a truncated
 * credential authenticates as nobody while passing every later presence check.
 */
export function decodeAuthToken(token: string): Uint8Array {
  if (token === "") throw new CodecError("codecs: the Tachyon token is empty");
  if (token.length % 4 !== 0 || !BASE64_CANONICAL.test(token)) {
    throw new CodecError("codecs: the Tachyon token is not canonical base64");
  }
  const bytes = new Uint8Array(Buffer.from(token, "base64"));
  if (Buffer.from(bytes).toString("base64") !== token) {
    throw new CodecError("codecs: the Tachyon token did not survive a base64 round trip");
  }
  return bytes;
}
