// Writes whose request shape came off the wire rather than from a descriptor, asserted byte-for-byte in
// the tests. Kept separate from `writes.ts` because those assertions are the only thing holding them.

import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { Action23ResponseSchema } from "../protocol/gen/bugle_pb.js";
import {
  DeleteMessageRequestSchema,
  GetFullSizeMediaRequestSchema,
  NotifyActivityRequestSchema,
} from "../measured/gen/measured_pb.js";
import { operationByName } from "../dispatch/operation-names.js";
import { WriteError } from "./writes.js";
import type { OperationDispatcher } from "../dispatch/operation-dispatch.js";

/**
 * DELETE_MESSAGE (action 23). IRREVERSIBLE.
 *
 *     {2: messageId}
 *
 * Google's bundle records no request shape here, and five generated messages are `{2: string}` with
 * nothing to tell them apart. The captured body settles the shape without needing to name the message.
 */
export function buildDeletePlaintext(messageId: string): Uint8Array {
  if (messageId === "") throw new WriteError("the message id is empty");
  return toBinary(DeleteMessageRequestSchema, create(DeleteMessageRequestSchema, { messageId }));
}

/** What DELETE_MESSAGE answered: `{2: bool success}` (`AGa = [0, 1, _.pt]`, the bundle). */
export interface DeleteResult {
  readonly raw: Uint8Array;
  /** Field 2, read as `_.Uq(a, 2) ? 1 : 2` (`the bundle, L60427`). */
  readonly success: boolean;
}

/** Decode a DELETE_MESSAGE reply. */
export function parseDeleteReply(raw: Uint8Array): DeleteResult {
  return { raw, success: fromBinary(Action23ResponseSchema, raw).f2 };
}

/** Delete a message. There is no undo, and no read-back can confirm anything except its absence. */
export async function deleteMessage(
  dispatcher: OperationDispatcher,
  messageId: string,
): Promise<DeleteResult> {
  return parseDeleteReply(
    await dispatcher.issueRaw(operationByName("DELETE_MESSAGE"), buildDeletePlaintext(messageId)),
  );
}

/**
 * GET_FULL_SIZE_MEDIA (action 36). `{1: messageId, 2: partId}`.
 *
 * The second id was recorded as unidentified when this builder was written; it is the enclosing part's
 * id, which {@link InboundAttachment.partId} carries. {@link getFullSizeMedia} issues these bytes.
 */
export function buildFullSizeMediaPlaintext(messageId: string, partId: string): Uint8Array {
  if (messageId === "") throw new WriteError("the message id is empty");
  if (partId === "") throw new WriteError("the part id is empty");
  return toBinary(
    GetFullSizeMediaRequestSchema,
    create(GetFullSizeMediaRequestSchema, { messageId, partId }),
  );
}

/** `NotifyActivityRequest` field 2: the browser is present. `kKa(1)`, `the bundle, L60568`. */
export const ACTIVITY_ACTIVE = 1;
/** Field 2: the browser is gone. `kKa(2)`, `the bundle, L60580`. */
export const ACTIVITY_INACTIVE = 2;

/**
 * NOTIFY_ACTIVITY (action 22). Measured active: `{2: 1}`, two bytes.
 *
 * Ten generated messages match `{2: varint}` and nothing distinguishes them, so this shape comes from a
 * capture rather than from a guess at which placeholder it is. Field 2 is an ENUM — 1 active, 2
 * inactive — not a bool: an earlier bool declaration encoded "inactive" as an EMPTY payload, because
 * proto3 drops a false. Google's builder is `_.jq(b, 2, a)`, the enum setter (`the bundle, L22890-22893`).
 *
 * The inactive notice also carries a bool at field 3 (`_.lq(b, 3, a.Y0)`, `the bundle, L60581`) taken from the
 * tab-close activity's `Y0` flag (`the bundle, L50306`). The bundle does not name it, so it is exposed by number
 * and sent only when the caller sets it — a false is dropped by proto3 exactly as Google's is.
 *
 * This is what the web client sends to say the browser is present. Harmless in itself, and it does
 * announce something about the operator.
 */
export function buildActivityPlaintext(active: boolean, options: { readonly f3?: boolean } = {}): Uint8Array {
  return toBinary(
    NotifyActivityRequestSchema,
    create(NotifyActivityRequestSchema, {
      state: active ? ACTIVITY_ACTIVE : ACTIVITY_INACTIVE,
      ...(!active && options.f3 !== undefined ? { f3: options.f3 } : {}),
    }),
  );
}

/**
 * Tell the relay the browser is present or gone — what the web client emits on focus changes.
 *
 * ONE-WAY: Google issues action 22 with no response parser (`the bundle, L60569-60575`, `60582-60588`), so no
 * waiter is registered and the ack is the completion. Whether a reply ever comes back is unmeasured.
 * Google only sends this while its session is ACTIVE; that gate is the caller's.
 */
export function notifyActivity(
  dispatcher: OperationDispatcher,
  active: boolean,
  options: { readonly f3?: boolean } = {},
): Promise<void> {
  return dispatcher.issueOneWay(operationByName("NOTIFY_ACTIVITY"), buildActivityPlaintext(active, options));
}
