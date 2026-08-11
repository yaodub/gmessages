import { GmessagesError } from "../errors.js";
import { create, toBinary } from "@bufbuild/protobuf";
import type { AuthHeader } from "../measured/gen/measured_pb.js";
import { M_gAaSchema } from "../protocol/gen/bugle_pb.js";
import { encodeAuthHeader } from "../session/codecs.js";

export class SubscribeError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "SubscribeError";
  }
}

// Field numbers, each cited to the setter Google's own client calls. Constants rather than
// descriptor lookups: the relay/bugle stubs recover hollow (`header` alone, `message_` alone), so
// most of these have no descriptor to look up, and the oracle differential in test/subscribe.test.ts
// fails loudly if Google's own output moves.

/** `Tc: 16`, `the bundle`; `operations.ts` ACTION_16. SUBSCRIBE / SetActiveSession. */
export const GET_UPDATES_ACTION = 16;
/** `_.vz(…, 19)`, `the bundle`; SESSION-STREAM — bugleRoute 19 is DataEvent. */
export const BUGLE_ROUTE_DATA_EVENT = 19;

// `OutgoingRPCData`'s field NUMBERS are the generated `M_gAaSchema`'s (descriptor `_.lAa`,
// `the bundle`), verified against Google by descriptor-oracle.test.ts — its `f1/f2/f5/f6` ARE fields
// 1/2/5/6. This module owns only the SEMANTIC assignment, and cites it at the `create()` call below:
// requestId -> f1 (`hAa = _.p(b,1,a)`, `the bundle`), action -> f2 (`iAa = _.ko(a,2,b)`,
// `the bundle`), encrypted payload -> f5 (`_.Xq(l,5,h)`, `the bundle`), sessionID -> f6
// (`kAa = _.p(a,6,b)`, `the bundle`). No standalone field constants here: they would restate the
// schema and, being unread, could drift from it without a test noticing.

/** `_.uz = _.p(a, 1, b)`, `the bundle`. requestId string; the session id for this call. */
const ENVELOPE_REQUEST_ID_FIELD = 1;
/** `_.vz = _.ko(a, 2, b)`, `the bundle`. bugleRoute enum. */
const ENVELOPE_ROUTE_FIELD = 2;
/** `setMessage = _.Xq(this, 12, a)`, `the bundle`. The binary OutgoingRPCData, carried as bytes. */
const ENVELOPE_MESSAGE_FIELD = 12;
/** `ESa = _.U(a, 23, b)`, `the bundle`. Routing submessage `CSa`. */
const ENVELOPE_ROUTING_FIELD = 23;

/**
 * Field 23 is `messageTypeData`, `{1: emptyArr, 2: messageType}`, not a bare routing priority.
 *
 * Field 1 is an EMPTY submessage that must nonetheless be PRESENT: it is a marker, so a proto3 serializer
 * that drops empty messages omits exactly the thing the relay checks for. Setting only field 2 is
 * tolerated by SUBSCRIBE and answered HTTP 400 by every other action.
 */
const MESSAGE_TYPE_DATA_EMPTY_ARR_FIELD = 1;
const MESSAGE_TYPE_DATA_TYPE_FIELD = 2;
/** `MessageType.BUGLE_MESSAGE`, the default for every data-plane call. */
const MESSAGE_TYPE_BUGLE_MESSAGE = 2;

/**
 * The SendMessage body's field 1: the device this pairing speaks as (`authentication.Device` —
 * userID 1, sourceID 2, network 3). The relay needs it for data-plane actions and special-cases SUBSCRIBE
 * without it, which is why the subscribe worked while every active read answered HTTP 400
 * "invalid argument".
 */
const SEND_MESSAGE_MOBILE_FIELD = 1;
const DEVICE_USER_ID_FIELD = 1;
const DEVICE_SOURCE_ID_FIELD = 2;
const DEVICE_NETWORK_FIELD = 3;
/**
 * Field 9, `repeated destRegistrationIDs`, and a `pblite_binary` field.
 *
 * Binary means the value on the wire is base64 of the id's bytes, not the id. A caller passes the encoded
 * form: sending a raw id here is answered HTTP 404 "Requested entity was not found", which reads like a
 * wrong destination rather than a wrong encoding.
 */
const SEND_MESSAGE_DEST_REG_FIELD = 9;

/** Field 5 of the SendMessage envelope: how long the relay should hold the message, in microseconds. */
const SEND_MESSAGE_TTL_FIELD = 5;

/** Field 3 of `OutgoingRPCData`: the payload when it travels in the CLEAR. */
const RPC_DATA_UNENCRYPTED_FIELD = 3;

/** `setMessage = _.U(this, 2, a)`, `the bundle`. TachyonEnvelope submessage. */
const SEND_MESSAGE_ENVELOPE_FIELD = 2;
/** `setHeader = _.U(this, 3, a)`, `the bundle`. The `_.$y` auth header, whose field 6 is the token. */
const SEND_MESSAGE_HEADER_FIELD = 3;

/** `_.Uq(b, 2, d)`, `the bundle`, int64; `hCa = _.zd([0,1,_.tr])`, `the bundle`. */
const PAYLOAD_TIME_FIELD = 2;

/**
 * Lay values out by field number the way the encoder does: interior holes become null, and the
 * array ends at the highest set field rather than being padded to the descriptor. A copy of
 * `codecs.ts`'s private helper — cross-module duplication is acceptable here (CLAUDE.md), and there
 * is no import for it.
 */
function pbliteEnvelope(entries: ReadonlyArray<readonly [number, unknown]>): unknown[] {
  const out: unknown[] = [];
  for (const [field, value] of entries) out[field - 1] = value;
  for (let i = 0; i < out.length; i++) if (out[i] === undefined) out[i] = null;
  return out;
}

/**
 * The SUBSCRIBE payload plaintext, `gCa{2: correctedNowMs}`, as binary protobuf.
 *
 * One int64 field at field 2 — `correctedNowMs` is server-corrected epoch MILLISECONDS
 * (SESSION-STREAM, `_.mC = rS + M2`). Hand-rolled rather than routed through a schema because
 * `gCa` recovers only as a placeholder; its byte-for-byte agreement with Google's own `hCa`
 * serializer is asserted in test/subscribe.test.ts.
 *
 * This is what the caller encrypts (the `PayloadCipher.encrypt`) to get the argument
 * `buildSubscribeRequest` wants — the cipher is not wired here.
 */
export function buildGetUpdatesPlaintext(correctedNowMs: bigint): Uint8Array {
  if (correctedNowMs < 0n) {
    throw new SubscribeError(`subscribe: the corrected time ${correctedNowMs} is negative`);
  }
  // proto3 int64, wire type 0 (varint). tag = (field << 3) | wireType.
  const out = [PAYLOAD_TIME_FIELD * 8];
  let v = correctedNowMs;
  do {
    const byte = Number(v & 0x7fn);
    v >>= 7n;
    out.push(v > 0n ? byte | 0x80 : byte);
  } while (v > 0n);
  return new Uint8Array(out);
}

export interface SubscribeInputs {
  /**
   * The device identity, field 1. REQUIRED for the subscribe as of : the working
   * client sends it on SUBSCRIBE too, and this library's subscribe had been answered HTTP 400 for its whole
   * life without it. It was never noticed because the account was already subscribed by another
   * client, so pushes arrived anyway and the failure looked like success.
   */
  readonly device?: { readonly userId: string; readonly sourceId: string; readonly network: string };
  readonly destRegistrationId?: string;
  /**
   * The relay auth header (`_.$y`), carrying the Tachyon token at field 6. Built by the caller, the
   * same header the receive and refresh bodies carry. Its own field-1 requestId is a
   * per-request correlation id, independent of the session id.
   */
  readonly auth: AuthHeader;
  /** The minted session id. SUBSCRIBE goes out under `requestId === sessionId`. */
  readonly sessionId: string;
  /**
   * DEPRECATED and no longer sent. The working client sends NO payload on this action at all, and
   * sending one is what the relay answered HTTP 400 to. Kept in the type so a caller passing it still
   * compiles, and ignored on purpose.
   */
  readonly encryptedPayload?: Uint8Array;
}

/**
 * The outbound RPC envelope for SUBSCRIBE: `OutgoingRPCData` (`_.gAa`) as binary protobuf.
 *
 * `requestId` (field 1) and `sessionID` (field 6) are both the session id, and the action (field 2)
 * is hard-wired to 16 — this builds one action, and OBSERVE-ONLY forbids the rest. Field 3 (`""`)
 * is a proto3 default Google's serializer drops, so it is left unset.
 */
function buildOutgoingRpcData(
  requestId: string,
  action: number,
  sessionId: string,
  payload: { readonly bytes: Uint8Array; readonly encrypted: boolean },
): Uint8Array {
  // Field 3 and field 5 are DIFFERENT SLOTS, and which one a payload goes in is not cosmetic: field 3 is
  // `unencryptedProtoData` and field 5 is `encryptedProtoData`. Plaintext written to field 5 is read by
  // the relay as ciphertext, so the POST is accepted, the payload decrypts to nothing, and the request
  // silently never arrives. That failure mode cost a pairing attempt that answered 200 and did nothing.
  const slot = payload.encrypted ? "f5" : `f${RPC_DATA_UNENCRYPTED_FIELD}`;
  const message = create(M_gAaSchema, {
    f1: requestId, // requestId (the bundle) — the correlation id; === sessionId for SUBSCRIBE
    f2: action, // action     (the bundle)
    // Only when there IS a payload: proto3 drops an empty bytes field anyway, and Google's client leaves
    // it unset for a request with no fields.
    ...(payload.bytes.length > 0 ? { [slot]: payload.bytes } : {}),
    f6: sessionId, // sessionID  = sessionId   (the bundle)
  });
  return toBinary(M_gAaSchema, message);
}

/**
 * The `TachyonEnvelope` (`_.wz`) as a pblite array. Field 5 (ack-class) is 0 for SUBSCRIBE, a
 * proto3 enum default that Google's serializer drops, so it is not set. Field 12 carries the binary
 * `OutgoingRPCData` as base64, the `binary_slot` shape one level down.
 */
function buildTachyonEnvelope(requestId: string, rpcData: Uint8Array, messageType: number): unknown[] {
  return pbliteEnvelope([
    [ENVELOPE_REQUEST_ID_FIELD, requestId],
    [ENVELOPE_ROUTE_FIELD, BUGLE_ROUTE_DATA_EVENT],
    [ENVELOPE_MESSAGE_FIELD, Buffer.from(rpcData).toString("base64")],
    [
      ENVELOPE_ROUTING_FIELD,
      // REVERTED 2026-08-05. Emitting `emptyArr` as `[]` made the SUBSCRIBE start answering HTTP 400
      // — it had worked for months as a HOLE at field 1. So an empty submessage is carried as a hole
      // here, not as an empty array, and the field-1 marker is not what the relay was checking for.
      // The reads' 404 is a separate, later-stage error, so this shape is not what blocks them.
      pbliteEnvelope([[MESSAGE_TYPE_DATA_TYPE_FIELD, messageType]]),
    ],
  ]);
}

/** An int64 rides as a number below 2^53 and a decimal string above it, which pblite requires. */
function encodeTtl(value: bigint): number | string {
  return value <= 9_007_199_254_740_991n && value >= -9_007_199_254_740_991n ? Number(value) : String(value);
}

/** A generalized SendMessage body for ANY action. The subscribe below is the action-16 special case. */
export interface RpcRequestInputs {
  readonly auth: AuthHeader;
  /** The correlation id the response will carry back. Equal to `sessionId` for SUBSCRIBE only. */
  readonly requestId: string;
  readonly sessionId: string;
  readonly action: number;
  /** `PayloadCipher.encrypt(...)` output. The cipher is not wired here. */
  readonly encryptedPayload: Uint8Array;
  /**
   * A payload that travels in the CLEAR, at field 3 instead of field 5.
   *
   * Only the pairing handshake needs this: actions 44 and 45 are sent before the payload keys exist, so
   * encrypting them is impossible rather than merely unnecessary. Mutually exclusive with
   * `encryptedPayload`; passing both is a caller error and throws.
   */
  readonly unencryptedPayload?: Uint8Array;
  /**
   * Which channel the message travels on. Defaults to the ordinary message channel.
   *
   * Pairing init uses a different one. Sent on the default it is accepted and never reaches the handset,
   * so a wrong value here is a silent failure rather than an error.
   */
  readonly messageType?: number;
  /** How long the relay should hold the message, in microseconds. Omitted means the relay's default. */
  readonly ttlMicros?: bigint;
  /**
   * The device identity, for the body's field 1. Optional: a session imported before has none,
   * and the subscribe does not need one — but an active read does, and omitting it is what the relay
   * answers 400 to. A read path should refuse rather than send a body it knows is incomplete.
   */
  readonly device?: { readonly userId: string; readonly sourceId: string; readonly network: string };
  /** Destination registration id, for the body's field 9. */
  readonly destRegistrationId?: string;
}

/**
 * The `Messaging/SendMessage` request body for an arbitrary action, as a pblite JSON string.
 *
 * Generalises the envelope: same field layout, `action` and `requestId` now parameters rather
 * than hard-wired 16 / sessionId. The auth header rides at SendMessageRequest field 3; field 6's
 * absence is what the relay rejects (020, 013). Returns the body; it never sends, and it does not
 * gate — issuing a non-read action is the DISPATCHER's decision, not the builder's.
 */
export function buildRpcRequestBody(inputs: RpcRequestInputs): string {
  const { auth, requestId, sessionId, action, encryptedPayload } = inputs;
  if (encryptedPayload.length > 0 && inputs.unencryptedPayload !== undefined) {
    throw new SubscribeError(
      "rpc: a payload is either encrypted or not; passing both leaves it ambiguous which slot the relay reads",
    );
  }
  if (sessionId === "") throw new SubscribeError("rpc: the session id is empty");
  if (requestId === "") throw new SubscribeError("rpc: the request id is empty");
  // An EMPTY payload is legitimate: an operation with no request fields (IS_BUGLE_DEFAULT) encodes
  // to zero bytes, and Google's own client then sets NO payload field at all rather than an empty
  // one. Padding it with a byte produces field 0 / wire 0, which is not valid protobuf, and the
  // relay answers HTTP 400 (observed 2026-08-05).

  const payload =
    inputs.unencryptedPayload !== undefined
      ? { bytes: inputs.unencryptedPayload, encrypted: false }
      : { bytes: encryptedPayload, encrypted: true };
  const rpcData = buildOutgoingRpcData(requestId, action, sessionId, payload);
  const envelope = buildTachyonEnvelope(
    requestId,
    rpcData,
    inputs.messageType ?? MESSAGE_TYPE_BUGLE_MESSAGE,
  );
  const slots: Array<readonly [number, unknown]> = [
    [SEND_MESSAGE_ENVELOPE_FIELD, envelope],
    [SEND_MESSAGE_HEADER_FIELD, encodeAuthHeader(auth)],
  ];
  if (inputs.device) {
    // userId is a decimal STRING in because it can exceed 2^53; pblite carries an int64 as a
    // string for exactly that reason, so it goes on the wire unchanged.
    slots.unshift([
      SEND_MESSAGE_MOBILE_FIELD,
      pbliteEnvelope([
        [DEVICE_USER_ID_FIELD, inputs.device.userId],
        [DEVICE_SOURCE_ID_FIELD, inputs.device.sourceId],
        [DEVICE_NETWORK_FIELD, inputs.device.network],
      ]),
    ]);
  }
  if (inputs.destRegistrationId) {
    slots.push([SEND_MESSAGE_DEST_REG_FIELD, [inputs.destRegistrationId]]); // repeated
  }
  if (inputs.ttlMicros !== undefined) {
    slots.push([SEND_MESSAGE_TTL_FIELD, encodeTtl(inputs.ttlMicros)]);
  }
  return JSON.stringify(pbliteEnvelope(slots));
}

/**
 * The `Messaging/SendMessage` request body for SUBSCRIBE — action 16, `requestId === sessionId`.
 * Subscribes this client’s own stream to updates, ungated.
 */
export function buildSubscribeRequest(inputs: SubscribeInputs): string {
  // No payload, and the device identity present: the two corrections in  The
  // encrypted timestamp the module derived is deliberately NOT sent — the working client omits it, and
  // this library's subscribe was answered 400 for as long as it sent one.
  return buildRpcRequestBody({
    auth: inputs.auth,
    requestId: inputs.sessionId,
    sessionId: inputs.sessionId,
    action: GET_UPDATES_ACTION,
    encryptedPayload: new Uint8Array(0),
    ...(inputs.device ? { device: inputs.device } : {}),
    ...(inputs.destRegistrationId ? { destRegistrationId: inputs.destRegistrationId } : {}),
  });
}
