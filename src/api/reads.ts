// The active reads: conversations, message history, contacts and thumbnails.

import { GmessagesError } from "../errors.js";
import { create, toBinary, fromBinary, type DescMessage, type MessageShape } from "@bufbuild/protobuf";
// The conversation id sits at field 1 for GET_CONVERSATION and at field 2 for GET_CONVERSATION_TYPE. Two
// recovered field names say so and a live probe found it the hard way, so it is not a transcription slip.
import {
  Action29ResponseSchema,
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
  // unnamed-action path (`isDefaultSmsApp`, action 31), so the least self-explaining operation got the
  // least informative error.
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

/**
 * `read`, but every block of the reply, each decoded on its own. A reply can span several blocks and
 * each is a complete response message (confirmed in the bundle); a listing whose Google caller
 * merges the blocks needs all of them, and `read` hands back only the last.
 */
async function readBlocks<Req extends DescMessage>(
  dispatcher: OperationDispatcher,
  operation: string | NamedOperation,
  requestSchema: Req,
  request: MessageShape<Req>,
): Promise<readonly unknown[]> {
  const op = typeof operation === "string" ? operationByName(operation) : operation;
  const label = op.semantic ?? `action ${op.action}`;
  if (op.direction !== "READ") {
    throw new ReadError(`${label} is ${op.direction}, not a read — use the gated dispatcher`);
  }
  const response = op.response;
  if (!response) {
    throw new ReadError(`${label} has no recovered response schema; raw bytes only`);
  }
  const blocks = await dispatcher.issueRawAll(op, toBinary(requestSchema, request));
  try {
    return blocks.map((bytes) => fromBinary(response, bytes));
  } catch (cause) {
    throw new ReadError(`${label}: a response block did not decode with its derived schema`, cause);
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
 * The reply DOES carry a cursor, at field 5, and a total at field 4 (`Lxa = [0, 1, _.Kv, tw, _.X, _.Fv,
 * Exa]`, the bundle); Google reads the cursor as `uo: _.T(f, Dxa, 5)`
 * (`the bundle, L58419`) and feeds it to the next page. {@link listConversationsPage} returns both. This
 * function keeps its original shape, the items alone.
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

/** One page of a listing: the items, the cursor for the next page, and the total when the relay states one. */
export interface ListPage<T> {
  readonly items: readonly T[];
  /** Reply field 5, re-expressed as the request cursor. Null when the reply carried none. */
  readonly cursor: Cursor | null;
  /**
   * Reply field 4, an int32. Null when it reads 0: proto3 cannot tell an absent int32 from a zero, so an
   * empty listing's total is indistinguishable from "not stated".
   */
  readonly total: number | null;
}

/**
 * The page envelope common to LIST_CONVERSATIONS and LIST_MESSAGES: `{2: list, 4: int32 total, 5: cursor}`
 * (confirmed in the bundle). Field 5's derived type is a placeholder (`M_cDa` / `M_qDa`,
 * both `{1: string, 2: int64}`), the same two fields the request cursor carries, so it is re-expressed as one.
 */
function pageOf<T>(response: unknown, items: readonly T[]): ListPage<T> {
  const r = response as { f4?: number; f5?: { f1?: string; f2?: bigint } } | null;
  const at = r?.f5;
  return {
    items,
    cursor:
      at !== undefined && at.f1 !== undefined && at.f2 !== undefined
        ? create(CursorSchema, { lastItemId: at.f1, lastItemTimestampMillis: at.f2 })
        : null,
    total: r?.f4 !== undefined && r.f4 !== 0 ? r.f4 : null,
  };
}

/**
 * The block a page is read from. Google's LIST_CONVERSATIONS and LIST_MESSAGES callers end in `_.ak()`
 * (`the bundle, L58421`, `58482`), which is `first()` (`the bundle, L6215`: filter, `take(1)`, throw on empty) — so for a
 * reply that spans blocks they keep the FIRST, unlike the contact listings, which merge every block, and
 * the single-answer writes, which keep the last. Matched here; no multi-block reply to either listing has
 * been observed.
 */
function firstBlock(label: string, blocks: readonly unknown[]): unknown {
  if (blocks.length === 0) throw new ReadError(`${label}: the reply carried no blocks`);
  return blocks[0];
}

/**
 * LIST_CONVERSATIONS (action 1) as a page: the summaries plus the reply's cursor and total, so a caller
 * pages by handing `cursor` back as `options.cursor` instead of rebuilding one from a last item.
 */
export async function listConversationsPage(
  dispatcher: OperationDispatcher,
  options: ListConversationsOptions = {},
): Promise<ListPage<ConversationSummary>> {
  const blocks = await readBlocks(dispatcher, "LIST_CONVERSATIONS", ListConversationsRequestSchema, {
    ...create(ListConversationsRequestSchema, {
      count: options.count ?? 25,
      folder: options.folder ?? FOLDER_INBOX,
    }),
    ...(options.cursor ? { cursor: options.cursor } : {}),
  });
  const response = firstBlock("listConversationsPage", blocks);
  return pageOf(response, repeatedAt<Conversation>(response, 2).map(toConversationSummary));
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

/** The boolean at a placeholder response's field `field`; false when absent. Same narrowing as `repeatedAt`. */
function boolAt(response: unknown, field: number): boolean {
  return (response as Record<string, unknown> | null)?.[`f${field}`] === true;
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
 * LIST_MESSAGES (action 2) as a page: the messages plus the reply's cursor and total
 * (`Zxa = [0, 1, _.Kv, Pw, _.X, _.Fv, Sxa]`, the bundle). Google reads the cursor as
 * `uo: _.T(d, Rxa, 5)` (`the bundle, L58478`). Pass `cursor` back as `options.cursor` for the next page.
 */
export async function listMessagesPage(
  dispatcher: OperationDispatcher,
  conversationId: string,
  options: { count?: number; cursor?: Cursor } = {},
): Promise<ListPage<InboundMessage>> {
  if (conversationId === "") throw new ReadError("listMessagesPage: conversation id is empty");
  const blocks = await readBlocks(dispatcher, "LIST_MESSAGES", ListMessagesRequestSchema, {
    ...create(ListMessagesRequestSchema, {
      conversationId,
      count: BigInt(options.count ?? 25),
    }),
    ...(options.cursor ? { cursor: options.cursor } : {}),
  });
  const response = firstBlock("listMessagesPage", blocks);
  return pageOf(response, repeatedAt<Message>(response, 2).map(describeMessage));
}

/**
 * LIST_CONTACTS (action 6). The three int32s are opaque — Google's client sends 1, 350, 50 and does not say
 * what they mean, so they are passed through at their observed numbers with no semantic claim.
 *
 * Every block of the reply is merged: Google's caller `scan`s over the blocks, concatenating each one's
 * field 2 (`the bundle, L58230-58235`), and the dispatcher hands them back in
 * block order because action 6 is one Google resequences. The same merge is what its callers for
 * actions 52 (`the bundle, L58253-58258`) and 53 (`the bundle, L58270-58274`) do, and action 49's reads its list off the
 * last block after `Gx` resequencing (`the bundle, L58345`); none of those three is implemented here.
 */
export async function listContacts(dispatcher: OperationDispatcher): Promise<readonly ContactRecord[]> {
  const blocks = await readBlocks(
    dispatcher,
    "LIST_CONTACTS",
    ListContactsRequestSchema,
    create(ListContactsRequestSchema, { f5: 1, f6: 350, f7: 50 }),
  );
  return blocks.flatMap((block) => repeatedAt<ContactRecord>(block, 2));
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
): Promise<readonly ContactThumbnail[]> {
  if (participantInternalIds.length === 0) {
    throw new ReadError("getParticipantThumbnails: no ids given");
  }
  // Does NOT go through `read`: the generated `Action37Response` is an EMPTY stub, so decoding with it
  // would put every byte in `$unknown` and return nothing. Google's descriptor for the reply, `Hwa =
  // [0, _.Kv, [0, _.X, $v]]`, is the same `{1: repeated {1: id, 2: thumbnail}}` as action 29's `Kva`
  // (read at `the bundle, L58321-58327`), so it is decoded with action 29's schema.
  const op = operationByName("GET_PARTICIPANT_THUMBNAILS");
  const bytes = await dispatcher.issueRaw(
    op,
    toBinary(M_dCaSchema, create(M_dCaSchema, { participantInternalId: [...participantInternalIds] })),
  );
  try {
    return fromBinary(Action29ResponseSchema, bytes).f1;
  } catch (cause) {
    throw new ReadError("GET_PARTICIPANT_THUMBNAILS: response did not decode as the action-29 shape", cause);
  }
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
 * established by cross-reference: an independently recovered proto agrees field-for-field, types
 * included.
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
 * Whether the paired phone's Messages app is the default SMS app — action 31's one boolean, as
 * Google's client reads it.
 *
 * `getCapabilities` (`the bundle, L58638-58650`) issues the empty request at session open, reads field 1
 * (`_.bt(a, 1)`) and fans it out to three capability flags that gate create-conversation, delete and
 * send LOCALLY — each of those paths returns a refusal without touching the relay when it is false
 * (confirmed in the bundle). A client that wants Google's behaviour reads this once after
 * connecting and refuses those three itself; the relay is not known to enforce it.
 *
 * The action itself stays unnamed and is dispatched by number: the request is empty, the response is one
 * boolean (answered `true` live), and what the boolean means is Google's reading above, not something a
 * live run has watched change. The empty request also makes this the cheapest live probe there is — the
 * whole dispatch path, envelope through cipher, correlation and decode, with no request fields to get
 * wrong.
 */
export async function isDefaultSmsApp(dispatcher: OperationDispatcher): Promise<boolean> {
  const response = await read(dispatcher, operationByAction(31), M_FCaSchema, create(M_FCaSchema, {}));
  return boolAt(response, 1);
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
