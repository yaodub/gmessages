// The account's device list, as `Registration/SignInGaia` returns it: this client's own device record
// and the registrations among which one is the phone to pair with.
//
// Kept apart from the sign-in request and response because the question it answers is its own: WHICH
// phone. An account can carry more than one phone registration, and pairing addressed to the wrong one
// completes and is then withdrawn by the phone.

import { fromBinary } from "@bufbuild/protobuf";
import type { JsonValue } from "../codec/json.js";
import { M_ZEaSchema } from "../protocol/gen/bugle_pb.js";

/** A relay device identity: `{type, sourceId, network}`. */
export interface DeviceIdentity {
  readonly type: number;
  readonly sourceId: string;
  readonly network: string;
}

/** Inside the device data: a wrapper whose field 1 is THIS client's own device record. */
const DEVICE_DATA_SELF_FIELD = 1;
/** Inside the device data: the registration list the role marker lives in. */
const DEVICE_DATA_REGISTRATIONS_FIELD = 2;
/**
 * Inside the device data: the list Google's own client selects the phone from (`_.ge(e, _.sVa, 3, …)`
 * in `vdb`, the bundle, L62242). Each entry: 1 id (`pblite_binary`), 3 device type, 7 last-updated
 * micros, 8 a serialized status message.
 */
const DEVICE_DATA_PHONE_CANDIDATES_FIELD = 3;

/** Inside a device record: `{1: type, 2: sourceId, 3: network}`. */
const DEVICE_TYPE_FIELD = 1;
const DEVICE_SOURCE_ID_FIELD = 2;
const DEVICE_NETWORK_FIELD = 3;

/** Inside a registration entry of the field-2 list: a `pblite_binary` id, and the role marker. */
const REGISTRATION_ID_FIELD = 1;
const REGISTRATION_ROLE_FIELD = 4;

/**
 * The role marker that identifies a PHONE among the account's registrations.
 *
 * Measured 2026-08-06 on a live account: of 32 registrations, exactly one carried 1 and the other 31
 * carried 6. Pairing addressed to that one succeeded; nothing else did. It does not say WHICH phone when
 * an account has two: see {@link readPhoneRegistrationId}.
 */
const REGISTRATION_ROLE_PHONE = 1;

const CANDIDATE_ID_FIELD = 1;
const CANDIDATE_TYPE_FIELD = 3;
const CANDIDATE_STATUS_FIELD = 8;
/** `Leb = new Set([1, 4])` (the bundle, L63209): the device types that count as an Android phone. */
const PHONE_DEVICE_TYPES: ReadonlySet<number> = new Set([1, 4]);

/** A pblite bytes field arrives base64; a `pblite_binary` one carries text inside those bytes. */
function decodeBinaryText(slot: JsonValue | undefined): string | null {
  if (typeof slot !== "string" || slot === "") return null;
  const decoded = Buffer.from(slot, "base64").toString("utf8");
  // A round trip proves it really was base64 rather than a value that merely survived decoding. These
  // are opaque identifiers, so a silently mangled one would be sent and simply never arrive.
  return Buffer.from(decoded, "utf8").toString("base64") === slot ? decoded : slot;
}

/** This client's own device record, from the wrapper at the head of the device data. */
export function readOwnDevice(deviceData: JsonValue | undefined): DeviceIdentity | null {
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
 * A registration's status: whether it is enabled, and the time it became the account's phone.
 *
 * The message is the one `wLa` deserializes (the bundle, L23210-23217): field 1 a bool and field 2 an int64, read by
 * Google's selection as `_.Uq(b, 1)` and `_.Qq(b, 2)`. Anything unreadable is "not a candidate".
 */
function readRegistrationStatus(slot: JsonValue | undefined): { enabled: boolean; time: bigint } | null {
  if (typeof slot !== "string" || slot === "") return null;
  try {
    const status = fromBinary(M_ZEaSchema, new Uint8Array(Buffer.from(slot, "base64")));
    return { enabled: status.f1, time: status.f2 };
  } catch {
    return null;
  }
}

/**
 * The account's PRIMARY phone, chosen the way Google's client chooses it.
 *
 * `Seb` (the bundle, L63353-63371): among registrations whose device type is 1 or 4, take the ENABLED one
 * with the greatest status time. Google's client also unpairs itself when the phone it is paired to stops
 * being that one (`Neb`, the bundle, L63346-63348).
 *
 * Measured 2026-12-21 on a live account with two enabled phone registrations. Pairing addressed to the
 * one with the older status time completed, emoji and all, and was withdrawn by the phone at once; with a
 * single registration the same pairing held.
 */
function readPrimaryPhoneRegistrationId(deviceData: readonly JsonValue[]): string | null {
  const candidates = deviceData[DEVICE_DATA_PHONE_CANDIDATES_FIELD - 1];
  if (!Array.isArray(candidates)) return null;
  let best: { id: string; time: bigint } | null = null;
  for (const entry of candidates) {
    if (!Array.isArray(entry)) continue;
    if (!PHONE_DEVICE_TYPES.has(Number(entry[CANDIDATE_TYPE_FIELD - 1]))) continue;
    const status = readRegistrationStatus(entry[CANDIDATE_STATUS_FIELD - 1]);
    // Google's condition is `enabled && time`: a zero or absent time is not a candidate.
    if (status === null || !status.enabled || status.time === 0n) continue;
    const id = decodeBinaryText(entry[CANDIDATE_ID_FIELD - 1]);
    if (!id) continue;
    if (best === null || status.time > best.time) best = { id, time: status.time };
  }
  return best?.id ?? null;
}

/**
 * The phone's registration id, or null when the account has none registered.
 *
 * Null is a real answer and not a failure: an account whose pairing was revoked reports no phone, and
 * the right response is to stop rather than to address a request at whatever else is in the list.
 *
 * Google's own selection first ({@link readPrimaryPhoneRegistrationId}). The role-marker list is the
 * fallback for a reply that carries no candidate list. It takes the first entry marked as a phone, and
 * that list's order is not stable from one sign-in to the next, so with two phones it is a coin toss:
 * the reason it is only the fallback.
 */
export function readPhoneRegistrationId(deviceData: JsonValue | undefined): string | null {
  if (!Array.isArray(deviceData)) return null;
  const primary = readPrimaryPhoneRegistrationId(deviceData);
  if (primary !== null) return primary;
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
