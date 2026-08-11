// `Registration/SignInGaia`: the entry point to pairing, and the only call here that authenticates on
// COOKIES ALONE. Everything after it needs the Tachyon token this mints.
//
// Two shapes worth stating. The request travels as pblite rather than binary protobuf, because its message
// has no binary descriptor at all. And its auth header carries the network and a client version and no
// token, because there is none yet: Google's own builder sets neither, yet the live relay rejects a header
// without the version.

import { GmessagesError } from "../errors.js";
import { encodeClientVersion } from "../session/codecs.js";
import { RELAY_NETWORK } from "../session/transport.js";
import type { JsonValue } from "../codec/json.js";

/** A `SignInGaia` response that refuses the cookies or arrives in a shape this client cannot read. */
export class SignInError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "SignInError";
  }
}

// Field numbers, each from the setter Google's own client calls in `u7a`. Constants rather than
// descriptor lookups because the recovered stub declares only `header` — there is nothing to look up.

/** `(new u6a).setHeader(c)` -> `_.U(this, 1, a)`. */
const REQUEST_HEADER_FIELD = 1;
/** `_.U(a, 2, c)` — the inner message carrying the device id. */
const REQUEST_INNER_FIELD = 2;
/**
 * `_.ko(a, 3, b.mode)` — which of two sign-ins this is.
 *
 * Two callers exist and they pass different modes. `v7a` passes 1 and gets a DEVICE LIST back with no
 * token; the registration service's own method passes 0 and gets the token. Measured 2026-08-06:
 *
 *   mode 1        -> response fields [1, 3]        header + device data, NO token
 *   mode 0 or 2   -> response fields [1, 2, 3, 4] — and the token at field 4
 *
 * 0 is a proto3 default, so setting it means OMITTING the field — which is why the token call looks
 * like a request with no mode at all.
 */
const REQUEST_MODE_FIELD = 3;
/** `_.p(a, 4, a.oa)` — the same network string the header carries. */
const REQUEST_NETWORK_FIELD = 4;

/** `_.Zy = _.p(a, 3, b)` on the auth header — the network discriminator. */
const AUTH_HEADER_NETWORK_FIELD = 3;
/** `SRa = _.U(a, 7, b)` — the client version submessage the live relay requires. */
const AUTH_HEADER_CONFIG_VERSION_FIELD = 7;

/** `_.bSa = _.U(a, 1, b)` — the device id submessage. */
const INNER_DEVICE_ID_FIELD = 1;
/** `_.Fn(c, 36, b.vga)` — bytes, so pblite renders it base64. */
const INNER_NONCE_FIELD = 36;

/** `_.XRa` builds `WRa` with `_.ko(a, 1, 3)`; the 3 is unconditional. */
const DEVICE_ID_TYPE_FIELD = 1;
const DEVICE_ID_TYPE = 3;
/** `_.YRa = _.p(a, 2, b)` — the `messages-web-<uuid>` string. */
const DEVICE_ID_VALUE_FIELD = 2;

/** `$Ea` sets `_.Xq(b, 3, a)` on `ZEa`; the other three fields stay unset. */
const NONCE_BYTES_FIELD = 3;

/** The mode that mints a token. Zero, so it is left off the wire entirely. */
export const SIGN_IN_MODE_TOKEN = 0;

/** The mode that returns the account's device list and no token. */
export const SIGN_IN_MODE_DEVICE_LIST = 1;

/** Bytes of freshness the nonce carries. */
export const SIGN_IN_NONCE_BYTES = 32;

/**
 * A bytes field carrying text, called `Td` in the client.
 *
 * NOT the pairing destination, though it looks like one and the client does thread it through the
 * pairing call. Sending it as the destination was measured returning HTTP 404 "Requested entity was
 * not found"; the destination is the primary device's registration id from the device list below.
 */
const RESPONSE_BROWSER_UUID_FIELD = 2;

/** `_.T(this, _.zz, 3)` via the response's `iS()` accessor. */
const RESPONSE_DEVICE_DATA_FIELD = 3;

/** Inside the device data: a wrapper whose field 1 is THIS client's own device record. */
const DEVICE_DATA_SELF_FIELD = 1;
/** Inside the device data: the registration list. One entry is the phone. */
const DEVICE_DATA_REGISTRATIONS_FIELD = 2;

/** Inside a device record: `{1: type, 2: sourceId, 3: network}`. */
const DEVICE_TYPE_FIELD = 1;
const DEVICE_SOURCE_ID_FIELD = 2;
const DEVICE_NETWORK_FIELD = 3;

/** Inside a registration entry: a `pblite_binary` id, and the role marker. */
const REGISTRATION_ID_FIELD = 1;
const REGISTRATION_ROLE_FIELD = 4;

/**
 * The role marker that identifies the PHONE among the account's registrations.
 *
 * Measured 2026-08-06 on a live account: of 32 registrations, exactly one carried 1 and the other 31
 * carried 6. Pairing addressed to that one succeeded; nothing else did.
 */
const REGISTRATION_ROLE_PHONE = 1;
/** The response's token submessage, same shape `RegisterRefresh` returns. */
const RESPONSE_TOKEN_FIELD = 4;
const TOKEN_PAYLOAD_FIELD = 1;
const TOKEN_TTL_FIELD = 2;

/**
 * A pblite array from field-number entries.
 *
 * Interior gaps are `null` and trailing ones are dropped, which is what Google's own serializer emits.
 * It matters here more than usual: the nonce sits at field 36, so a correct body is one populated slot,
 * thirty-four nulls, and another populated slot.
 */
function envelope(entries: ReadonlyArray<readonly [number, unknown]>): unknown[] {
  let highest = 0;
  for (const [field] of entries) if (field > highest) highest = field;
  const array: unknown[] = new Array(highest).fill(null);
  for (const [field, value] of entries) array[field - 1] = value;
  return array;
}

/** A device id of the form Google's client generates: a type marker and a `messages-web-` label. */
export function createDeviceId(uuid: string): unknown[] {
  if (uuid === "") throw new SignInError("sign-in: the device id needs a non-empty uuid");
  return envelope([
    [DEVICE_ID_TYPE_FIELD, DEVICE_ID_TYPE],
    [DEVICE_ID_VALUE_FIELD, `messages-web-${uuid}`],
  ]);
}

/**
 * The nonce blob, as binary protobuf inside a base64 string.
 *
 * Google builds a small message around the random bytes and serializes it before putting it in the
 * request, so the field carries a nested encoding rather than the bytes directly. Sending the raw 32
 * bytes here would be a different value of the right length, which is the kind of wrong that looks
 * right in a hex dump.
 */
export function encodeSignInNonce(random: Uint8Array): string {
  if (random.length !== SIGN_IN_NONCE_BYTES) {
    throw new SignInError(
      `sign-in: the nonce is ${random.length} bytes, not ${SIGN_IN_NONCE_BYTES}`,
    );
  }
  // One bytes field, hand-encoded: tag = field << 3 | wire 2, then the length, then the bytes. A
  // generated schema would be heavier than the four lines it replaces.
  const tag = (NONCE_BYTES_FIELD << 3) | 2;
  const out = new Uint8Array(2 + random.length);
  out[0] = tag;
  out[1] = random.length;
  out.set(random, 2);
  return Buffer.from(out).toString("base64");
}

/** Inputs to the `SignInGaia` request — the cookie-authenticated call that precedes the handshake. */
export interface SignInRequestInit {
  /** `messages-web-<uuid>`'s uuid half. A caller reusing a device id keeps the same one. */
  readonly deviceUuid: string;
  /** 32 bytes of freshness. Injected so a test can pin it. */
  readonly nonce: Uint8Array;
  readonly network?: string;
  /** Defaults to the token mode. See `REQUEST_MODE_FIELD`. */
  readonly mode?: number;
}

/** The `SignInGaia` request body, ready to POST. */
export function buildSignInGaiaRequest(init: SignInRequestInit): string {
  const network = init.network ?? RELAY_NETWORK;
  const mode = init.mode ?? SIGN_IN_MODE_TOKEN;
  // Network AND CONFIG VERSION. No request id and no token — there is no token yet.
  //
  // The config version is here because the LIVE relay demands it, measured 2026-08-06 by sending both
  // shapes at it within seconds of each other:
  //
  //   header [network]                     -> HTTP 400, TachyonError 1, "invalid argument"
  //   header [network, configVersion]      -> HTTP 200
  //   header [requestId, network, version] -> HTTP 200
  //
  // Google's own builder (`u7a`) sets NEITHER, and a differential against it therefore argued for
  // omitting this — which is exactly what produced the 400. Something downstream of that builder
  // supplies the version before the bytes leave the browser. The lesson is narrow and worth keeping:
  // matching a builder is not the same as matching the wire, and only the wire answers.
  const header = envelope([
    [AUTH_HEADER_NETWORK_FIELD, network],
    [AUTH_HEADER_CONFIG_VERSION_FIELD, encodeClientVersion()],
  ]);
  return JSON.stringify(
    envelope([
      [REQUEST_HEADER_FIELD, header],
      [
        REQUEST_INNER_FIELD,
        envelope([
          [INNER_DEVICE_ID_FIELD, createDeviceId(init.deviceUuid)],
          [INNER_NONCE_FIELD, encodeSignInNonce(init.nonce)],
        ]),
      ],
      // A zero mode is a proto3 default that Google's own serializer drops, so it is left out rather
      // than written as 0. Sending an explicit 0 would put a field on the wire Google never does.
      ...(mode === 0 ? [] : [[REQUEST_MODE_FIELD, mode] as const]),
      [REQUEST_NETWORK_FIELD, network],
    ]),
  );
}

/** What `SignInGaia` establishes: the first token, this device's identity, and where the phone is. */
export interface SignInResult {
  /** The Tachyon token, base64 as it arrives. Everything afterwards authenticates with it. */
  readonly tachyonToken: string;
  readonly ttlMicros: bigint | null;
  /**
   * The device-data slot, undecoded.
   *
   * Left raw deliberately. Its inner shape has no reachable descriptor, so naming its fields would be
   * guesswork; a caller that needs the phone's address reads it from here and says where that reading
   * came from. Returning a confidently-wrong typed object would be worse than returning the slot.
   */
  readonly deviceData: JsonValue;

  /**
   * This client's own device, as the relay now knows it.
   *
   * Both of the identities a pairing request carries come from here. Leaving the mobile one unset was
   * measured producing HTTP 403 "The caller does not have permission" — see `mobileIdentity`.
   */
  readonly ownDevice: DeviceIdentity | null;

  /**
   * The phone's registration id, which is where actions 44 and 45 are addressed.
   *
   * Null when the account has no phone registered, in which case there is nothing to pair with and no
   * request should be sent.
   */
  readonly phoneRegistrationId: string | null;
}

/** A relay device identity: `{type, sourceId, network}`. */
export interface DeviceIdentity {
  readonly type: number;
  readonly sourceId: string;
  readonly network: string;
}

/**
 * The mobile identity a pairing request must carry, derived from this client's own device.
 *
 * It is the same device with the source id LOWERCASED. That looks like a transcription slip and is not:
 * a request sent with an empty mobile identity is refused HTTP 403 "The caller does not have
 * permission", and one sent with the lowercased form is accepted. Measured 2026-08-06, and it was the
 * last thing standing between a well-formed request and a phone that rings.
 */
export function mobileIdentity(own: DeviceIdentity): DeviceIdentity {
  return { ...own, sourceId: own.sourceId.toLowerCase() };
}

/**
 * Read the sign-in response.
 *
 * A missing token throws rather than resolving with an empty one. An empty credential authenticates as
 * nobody while passing every later presence check, so it fails here instead of at the next request —
 * the same rule `parseRefreshResponse` applies.
 */
/** A pblite bytes field arrives base64; a `pblite_binary` one carries text inside those bytes. */
function decodeBinaryText(slot: JsonValue | undefined): string | null {
  if (typeof slot !== "string" || slot === "") return null;
  const decoded = Buffer.from(slot, "base64").toString("utf8");
  // A round trip proves it really was base64 rather than a value that merely survived decoding. These
  // are opaque identifiers, so a silently mangled one would be sent and simply never arrive.
  return Buffer.from(decoded, "utf8").toString("base64") === slot ? decoded : slot;
}

/** This client's own device record, from the wrapper at the head of the device data. */
function readOwnDevice(deviceData: JsonValue | undefined): DeviceIdentity | null {
  if (!Array.isArray(deviceData)) return null;
  const wrapper = deviceData[DEVICE_DATA_SELF_FIELD - 1];
  if (!Array.isArray(wrapper)) return null;
  const record = wrapper[0];
  if (!Array.isArray(record)) return null;
  const type = record[DEVICE_TYPE_FIELD - 1];
  const sourceId = record[DEVICE_SOURCE_ID_FIELD - 1];
  const network = record[DEVICE_NETWORK_FIELD - 1];
  if (typeof sourceId !== "string" || sourceId === "") return null;
  return {
    type: typeof type === "number" ? type : Number(type ?? 0),
    sourceId,
    network: typeof network === "string" ? network : "",
  };
}

/**
 * The phone's registration id, or null when the account has none registered.
 *
 * Null is a real answer and not a failure: an account whose pairing was revoked reports no phone, and
 * the right response is to stop rather than to address a request at whatever else is in the list.
 */
function readPhoneRegistrationId(deviceData: JsonValue | undefined): string | null {
  if (!Array.isArray(deviceData)) return null;
  const registrations = deviceData[DEVICE_DATA_REGISTRATIONS_FIELD - 1];
  if (!Array.isArray(registrations)) return null;
  for (const entry of registrations) {
    if (!Array.isArray(entry)) continue;
    if (Number(entry[REGISTRATION_ROLE_FIELD - 1]) !== REGISTRATION_ROLE_PHONE) continue;
    const id = decodeBinaryText(entry[REGISTRATION_ID_FIELD - 1]);
    if (id) return id;
  }
  return null;
}

/** Read a `SignInGaia` pblite body into a {@link SignInResult}, throwing {@link SignInError} on refusal. */
export function parseSignInGaiaResponse(body: readonly JsonValue[]): SignInResult {
  const tokenSlot = body[RESPONSE_TOKEN_FIELD - 1];
  if (!Array.isArray(tokenSlot)) {
    throw new SignInError(
      `sign-in: the response carries no token submessage at field ${RESPONSE_TOKEN_FIELD}. ` +
        `The device-list mode (${SIGN_IN_MODE_DEVICE_LIST}) answers without one — use the token mode ` +
        `(${SIGN_IN_MODE_TOKEN}) to mint a credential`,
    );
  }
  const payload = tokenSlot[TOKEN_PAYLOAD_FIELD - 1];
  if (typeof payload !== "string" || payload === "") {
    throw new SignInError("sign-in: the response's token submessage carries no payload");
  }
  const ttl = tokenSlot[TOKEN_TTL_FIELD - 1];
  const deviceData = body[RESPONSE_DEVICE_DATA_FIELD - 1];
  return {
    tachyonToken: payload,
    // int64 arrives as a number below 2^53 and a decimal string above it; both are accepted and
    // anything else reads as absent rather than as zero.
    ttlMicros:
      typeof ttl === "number" ? BigInt(ttl) : typeof ttl === "string" && ttl !== "" ? BigInt(ttl) : null,
    deviceData: deviceData ?? null,
    ownDevice: readOwnDevice(deviceData),
    phoneRegistrationId: readPhoneRegistrationId(deviceData),
  };
}
