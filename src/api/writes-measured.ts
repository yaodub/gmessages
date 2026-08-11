// Writes whose request shape came off the wire rather than from a descriptor, asserted byte-for-byte in
// the tests. Kept separate from `writes.ts` because those assertions are the only thing holding them.

import { create, toBinary } from "@bufbuild/protobuf";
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

/** Delete a message. There is no undo, and no read-back can confirm anything except its absence. */
export function deleteMessage(
  dispatcher: OperationDispatcher,
  messageId: string,
): Promise<Uint8Array> {
  return dispatcher.issueRaw(operationByName("DELETE_MESSAGE"), buildDeletePlaintext(messageId));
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

/**
 * NOTIFY_ACTIVITY (action 22). Measured: `{2: 1}`, two bytes.
 *
 * Ten generated messages match `{2: varint}` and nothing distinguishes them, so this shape comes from a
 * capture rather than from a guess at which placeholder it is.
 *
 * This is what the web client sends to say the browser is present. Harmless in itself, and it does
 * announce something about the operator.
 */
export function buildActivityPlaintext(active: boolean): Uint8Array {
  return toBinary(NotifyActivityRequestSchema, create(NotifyActivityRequestSchema, { active }));
}

/** Tell the relay the browser is present or gone — what the web client emits on focus changes. */
export function notifyActivity(
  dispatcher: OperationDispatcher,
  active: boolean,
): Promise<Uint8Array> {
  return dispatcher.issueRaw(operationByName("NOTIFY_ACTIVITY"), buildActivityPlaintext(active));
}
