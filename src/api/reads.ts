// The active reads: conversations, message history, contacts and thumbnails.

import { GmessagesError } from "../errors.js";
import { create, toBinary, fromBinary, type DescMessage, type MessageShape } from "@bufbuild/protobuf";
// The conversation id sits at field 1 for GET_CONVERSATION and at field 2 for GET_CONVERSATION_TYPE. Two
// recovered field names say so and a live probe found it the hard way, so it is not a transcription slip.
import {
  ConversationSchema,
  M_ADaSchema,
  M_FCaSchema,
  M_aBaSchema,
  M_VAaSchema,
  M_dBaSchema,
  M_dCaSchema,
  MessageSchema,
  type Conversation,
  type Message,
} from "../protocol/gen/bugle_pb.js";
// The response ENVELOPE only. The generated `Action43Response` is an empty stub.
import { GetConversationResponseSchema } from "../measured/gen/measured_pb.js";
// Request shapes taken from captures of Google's own client, every field number confirmed against the
// capture. Google's bundle does not describe these three.
import {
  CursorSchema,
  GetFullSizeMediaResponseSchema,
  ListContactsRequestSchema,
  ListConversationsRequestSchema,
  ListMessagesRequestSchema,
  type Cursor,
} from "../measured/gen/measured_pb.js";
import { operationByAction, operationByName, type NamedOperation } from "../dispatch/operation-names.js";
import type { OperationDispatcher } from "../dispatch/operation-dispatch.js";
import {
  toConversationSummary,
  toConversationTypeInfo,
  type ContactRecord,
  type ContactThumbnail,
  type ConversationSummary,
  type ConversationParticipant,
  type ConversationTypeInfo,
} from "./types.js";
import { describeMessage, type InboundMessage } from "./inbound.js";
import { buildFullSizeMediaPlaintext } from "./writes-measured.js";

/** Folder value 1: the inbox. Values only; the member names are not this client's to assert. */
export const FOLDER_INBOX = 1;
/** Folder value 2: the archive. Pass to `listConversations` to page archived threads. */
export const FOLDER_ARCHIVE = 2;

/** A read operation refused, unanswered, or answered with a body that does not decode. */
export class ReadError extends GmessagesError {
  constructor(message: string, public readonly cause?: unknown) {
    super(message);
    this.name = "ReadError";
  }
}

/**
 * Issue a named READ and decode its response with the operation's own generated schema.
 *
 * An operation whose response type the bundle did not recover cannot be decoded, and says so rather than
 * handing back a shape nobody checked.
 */
async function read<Req extends DescMessage>(
  dispatcher: OperationDispatcher,
  // A NAME for the operations this library has established, or the operation itself for one it has exercised without
  // establishing a meaning (action 31). Both, rather than a name for everything, so an unnamed action cannot
  // acquire a name just to satisfy this signature.
  operation: string | NamedOperation,
  requestSchema: Req,
  request: MessageShape<Req>,
  // `unknown` is correct here and stays. Which response schema applies is known only at RUNTIME, from the
  // operation table, so there is no type parameter to carry it. Every exported read narrows this; nothing
  // outside this module sees it.
): Promise<unknown> {
  const op = typeof operation === "string" ? operationByName(operation) : operation;
  // One rendering for every message below. Interpolating the `operation` PARAMETER instead prints
  // "[object Object]" whenever a caller passed the operation rather than a name — which is exactly the
  // unnamed-action path (`probeAction31`), so the least self-explaining operation got the least
  // informative error.
  const label = op.semantic ?? `action ${op.action}`;
  if (op.direction !== "READ") {
    throw new ReadError(`${label} is ${op.direction}, not a read — use the gated dispatcher`);
  }
  // An empty request (IS_BUGLE_DEFAULT) encodes to zero bytes and is passed through as such: the
  // dispatcher forwards it and the envelope omits the payload field, which is what Google's client
  // does. The earlier version padded it with a 0x00 byte — field 0, wire 0, not valid protobuf —
  // and the relay answered HTTP 400.
  const plaintext = toBinary(requestSchema, request);
  const bytes = await dispatcher.issueRaw(op, plaintext);
  if (!op.response) {
    throw new ReadError(`${label} has no recovered response schema; raw bytes only`);
  }
  try {
    return fromBinary(op.response, bytes);
  } catch (cause) {
    throw new ReadError(`${label}: response did not decode with its derived schema`, cause);
  }
}

/** Paging and folder controls for `listConversations`. Defaults list the inbox from the newest thread. */
export interface ListConversationsOptions {
  readonly count?: number;
  readonly folder?: number;
  readonly cursor?: Cursor;
}

/**
 * LIST_CONVERSATIONS (action 1).
 *
 * Returns the listing as `ConversationSummary` records rather than the decoded response, so a caller reads
 * `conversationId` and `participants` instead of destructuring `f2` twice — once for the list and again for
 * the participants inside each record.
 *
 * No cursor comes back with it. Paging needs a last-item id and TIMESTAMP, and no timestamp field on a
 * conversation has an established name, so there is nothing honest to hand over. `cursor()` builds one from
 * values a caller can establish itself.
 */
export async function listConversations(
  dispatcher: OperationDispatcher,
  options: ListConversationsOptions = {},
): Promise<readonly ConversationSummary[]> {
  const response = await read(dispatcher, "LIST_CONVERSATIONS", ListConversationsRequestSchema, {
    ...create(ListConversationsRequestSchema, {
      count: options.count ?? 25,
      folder: options.folder ?? FOLDER_INBOX,
    }),
    ...(options.cursor ? { cursor: options.cursor } : {}),
  });
  return repeatedAt<Conversation>(response, 2).map(toConversationSummary);
}

/**
 * The repeated records at a placeholder response's field `field`.
 *
 * Every listing response is a placeholder shape, so its list is reached by field number rather than by a
 * name the schema does not carry. An absent or non-array field yields nothing rather than throwing: an
 * empty listing is a real answer, and the relay sends the field only when it has one.
 *
 * The cast is the one place this file asserts a type the compiler cannot check, and it is confined here so
 * there is a single site to audit rather than one per read.
 */
function repeatedAt<T>(response: unknown, field: number): readonly T[] {
  const list = (response as Record<string, unknown> | null)?.[`f${field}`];
  return Array.isArray(list) ? (list as T[]) : [];
}

/**
 * LIST_MESSAGES (action 2).
 *
 * Returns the same `InboundMessage` shape a push decodes to, so history and live traffic are one type and
 * an application does not need two readers for the same thing.
 */
export async function listMessages(
  dispatcher: OperationDispatcher,
  conversationId: string,
  options: { count?: number; cursor?: Cursor } = {},
): Promise<readonly InboundMessage[]> {
  if (conversationId === "") throw new ReadError("listMessages: conversation id is empty");
  const response = await read(dispatcher, "LIST_MESSAGES", ListMessagesRequestSchema, {
    ...create(ListMessagesRequestSchema, {
      conversationId,
      count: BigInt(options.count ?? 25),
    }),
    ...(options.cursor ? { cursor: options.cursor } : {}),
  });
  return repeatedAt<Message>(response, 2).map(describeMessage);
}

/**
 * LIST_CONTACTS (action 6). The three int32s are opaque — Google's client sends 1, 350, 50 and does not say
 * what they mean, so they are passed through at their observed numbers with no semantic claim.
 */
export async function listContacts(dispatcher: OperationDispatcher): Promise<readonly ContactRecord[]> {
  const response = await read(
    dispatcher,
    "LIST_CONTACTS",
    ListContactsRequestSchema,
    create(ListContactsRequestSchema, { f5: 1, f6: 350, f7: 50 }),
  );
  return repeatedAt<ContactRecord>(response, 2);
}

/**
 * GET_PARTICIPANT_THUMBNAILS (action 37) and GET_CONTACT_THUMBNAILS (action 29).
 *
 * Both requests are `repeated string` at field 1, and 37's is named `participantInternalId` by the
 * bundle's own accessors. Captures send ONE id per request even though the field is repeated, so the
 * batching here is this library's choice rather than the client's habit — worth knowing if the relay turns out to
 * cap a batch, which is untested.
 *
 * The id spaces differ and are not interchangeable: participant ids are short numerics scoped to a
 * conversation, contact ids are longer opaque strings.
 */
export async function getParticipantThumbnails(
  dispatcher: OperationDispatcher,
  participantInternalIds: readonly string[],
): Promise<void> {
  if (participantInternalIds.length === 0) {
    throw new ReadError("getParticipantThumbnails: no ids given");
  }
  // Nothing is returned because the response declares NO fields — `Action37Response` is empty. Whether the
  // images arrive some other way is untested, so this resolves on acceptance and claims nothing more.
  await read(
    dispatcher,
    "GET_PARTICIPANT_THUMBNAILS",
    M_dCaSchema,
    create(M_dCaSchema, { participantInternalId: [...participantInternalIds] }),
  );
}

/** Thumbnails by CONTACT id — the id `listContacts` returns, not a conversation participant's. */
export async function getContactThumbnails(
  dispatcher: OperationDispatcher,
  contactIds: readonly string[],
): Promise<readonly ContactThumbnail[]> {
  if (contactIds.length === 0) throw new ReadError("getContactThumbnails: no ids given");
  const response = await read(
    dispatcher,
    "GET_CONTACT_THUMBNAILS",
    M_VAaSchema,
    create(M_VAaSchema, { f1: [...contactIds] }),
  );
  return repeatedAt<ContactThumbnail>(response, 1);
}

/**
 * The group id for a conversation, or null when it is a 1:1.
 *
 * `UPDATE_CONVERSATION` needs this to act on a group: field 6 carries a participant address for a 1:1 and a
 * nested group id for a group, and the two forms are exclusive. The listing does NOT carry it —
 * `getConversation` does, at `f31.f2.f1`, which is why archiving a group requires a read first.
 *
 * Located by scanning a real group's record for an id-shaped string, so the PATH is measured rather than
 * derived; `f31` is a placeholder and stays one. Two id formats have been seen, a dashed UUID and a
 * 32-character hex string, so nothing here validates the format.
 */
export function groupIdOf(conversation: Conversation): string | null {
  const id = (conversation as unknown as { f31?: { f2?: { f1?: string } } }).f31?.f2?.f1;
  return id !== undefined && id !== "" ? id : null;
}

/**
 * The conversation's participant roster, from `getConversation`'s record — the mapping the listing
 * does not carry (`ConversationSummary.participants` is display strings with no ids).
 *
 * `participantId` is the join key: it is the same id an inbound message carries as
 * `InboundMessage.participantId`, which is what lets a group thread's sender be resolved to a name.
 * Names come from the account's address book, so expect `fullName`/`firstName` populated only for
 * saved contacts; an unsaved group member usually carries just `formattedNumber`. Field names were
 * established by cross-reference (mautrix-gmessages' independently recovered proto agrees
 * field-for-field, types included) — see the overlay's nameEvidence for bugle.Participant.
 */
export function participantsOf(conversation: Conversation): readonly ConversationParticipant[] {
  return (conversation.participants ?? []).map((p) => ({
    participantId: p.id?.participantId ?? "",
    number: p.id?.number ?? "",
    firstName: p.firstName ?? "",
    fullName: p.fullName ?? "",
    formattedNumber: p.formattedNumber ?? "",
    isMe: p.isMe ?? false,
  }));
}

/**
 * GET_FULL_SIZE_MEDIA (action 36). Resolve a message's media, and return the message with it attached.
 *
 * An attachment can arrive from `listMessages` carrying a mime type and a size but NO media id and no
 * key — `downloadMedia` then has nothing to work with. This is what causes them to be populated.
 *
 * **Resolution is ASYNCHRONOUS, and the returned message does not carry it.** Measured: the reply
 * echoes the requested part with an empty media id and a zero-length key, an immediate re-read shows
 * the same, and roughly five seconds later the id and a 32-byte key are present. So a caller that
 * inspects THIS return value concludes the call failed when it in fact succeeded — poll `listMessages`
 * for the handle instead. The effect then persists: later reads of the thread carry the id.
 *
 * Does NOT go through `read`, for the reason `getConversation` does not: the recovered
 * `Action36Response` types its payload as a string, and decoding a nested message through a string
 * corrupts every byte over 0x7f. The envelope is decoded with the measured shape and the payload with
 * Google's own `Message`.
 *
 * `partId` is the enclosing part's id, which {@link InboundAttachment.partId} carries — not the media's.
 */
export async function getFullSizeMedia(
  dispatcher: OperationDispatcher,
  messageId: string,
  partId: string,
): Promise<InboundMessage> {
  // Guarded here as well as in the builder, which is shared with the write-side module: without this a
  // READ throws `WriteError`, and `code` is what callers match on.
  if (messageId === "") throw new ReadError("getFullSizeMedia: message id is empty");
  if (partId === "") throw new ReadError("getFullSizeMedia: part id is empty");
  const bytes = await dispatcher.issueRaw(
    operationByName("GET_FULL_SIZE_MEDIA"),
    buildFullSizeMediaPlaintext(messageId, partId),
  );
  const envelope = fromBinary(GetFullSizeMediaResponseSchema, bytes);
  if (envelope.message.length === 0) {
    throw new ReadError(`getFullSizeMedia(${messageId}, ${partId}): the response carried no message`);
  }
  return describeMessage(fromBinary(MessageSchema, envelope.message));
}

/** LIST_TOP_CONTACTS (action 28). */
export async function listTopContacts(
  dispatcher: OperationDispatcher,
  count = 8,
): Promise<readonly ContactRecord[]> {
  const response = await read(
    dispatcher,
    "LIST_TOP_CONTACTS",
    M_ADaSchema,
    create(M_ADaSchema, { f1: count }),
  );
  // Field 1 here, not 2: this response carries the list at a different slot from the other listings.
  return repeatedAt<ContactRecord>(response, 1);
}

/**
 * GET_CONVERSATION (action 43). Note: id at field 1 here, field 2 in the type probe below.
 *
 * Does NOT go through `read`. The generated `Action43Response` is an empty stub: the recovery recovered
 * the codec's name and none of its fields, so decoding with it put every byte in `$unknown` and the read
 * appeared to succeed while returning nothing. The envelope is decoded with the captured shape and the
 * payload with the generated `Conversation`.
 */
export async function getConversation(
  dispatcher: OperationDispatcher,
  conversationId: string,
): Promise<Conversation> {
  if (conversationId === "") throw new ReadError("getConversation: conversation id is empty");
  const bytes = await dispatcher.issueRaw(
    operationByName("GET_CONVERSATION"),
    toBinary(M_aBaSchema, create(M_aBaSchema, { conversationId })),
  );
  const envelope = fromBinary(GetConversationResponseSchema, bytes);
  if (envelope.conversation.length === 0) {
    throw new ReadError(
      `getConversation(${conversationId}): the response carried no conversation payload at field 1`,
    );
  }
  return fromBinary(ConversationSchema, envelope.conversation);
}

/** GET_CONVERSATION_TYPE (action 21). The id sits at field 2, unlike GET_CONVERSATION. */
export async function getConversationType(
  dispatcher: OperationDispatcher,
  conversationId: string,
): Promise<ConversationTypeInfo> {
  if (conversationId === "") throw new ReadError("getConversationType: conversation id is empty");
  const response = await read(
    dispatcher,
    "GET_CONVERSATION_TYPE",
    M_dBaSchema,
    create(M_dBaSchema, { conversationId }),
  );
  return toConversationTypeInfo(response as { conversationId: string; type: number });
}

/**
 * ACTION 31, deliberately unnamed.
 *
 * Issued live, and it answered `true`. That is the whole of what is known: the request is empty, the
 * response is one boolean, and there is no evidence here for what the boolean means. So it is dispatched by
 * action number, and the function is named for what it does rather than what it might mean.
 *
 * The empty request makes this the cheapest live probe available. It exercises the whole dispatch path,
 * envelope through cipher, correlation and decode, with no request fields to get wrong.
 */
export async function probeAction31(dispatcher: OperationDispatcher): Promise<boolean> {
  const response = await read(dispatcher, operationByAction(31), M_FCaSchema, create(M_FCaSchema, {}));
  // One boolean at field 1, and its MEANING is unknown — see above. Returning the bit is the whole of what
  // this can honestly offer; naming it would be the borrowing the operation registry exists to avoid.
  return (response as { f1?: boolean }).f1 === true;
}

/** Build a pagination cursor from a previous response's last item. */
/**
 * Build a pagination cursor. The timestamp is MILLISECONDS — the unit the wire field
 * `lastItemTimestampMillis` carries — but an `InboundMessage` exposes `timestampMicros`, a thousand
 * times larger. Passing a message's micros in directly pages from the wrong point, silently, since both
 * are `bigint`. The parameter is named for its unit so that mismatch shows at the call site;
 * `cursorFromMessage` does the conversion for the common case.
 */
export function cursor(lastItemId: string, lastItemTimestampMillis: bigint): Cursor {
  return create(CursorSchema, { lastItemId, lastItemTimestampMillis });
}

/** A cursor at a received message, converting its microsecond timestamp to the cursor's milliseconds. */
export function cursorFromMessage(message: InboundMessage): Cursor {
  return cursor(message.messageId, message.timestampMicros / 1000n);
}
