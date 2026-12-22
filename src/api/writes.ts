// The mutating operations other than send: reactions, mark-read, and the conversation-level changes.

import { GmessagesError } from "../errors.js";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  Action15ResponseSchema,
  Action3ResponseSchema,
  Action38ResponseSchema,
  M_DBaSchema,
  M_FDaSchema,
  M_gEaSchema,
  M_lsSchema,
  M_ls_f2Schema,
  M_oEaSchema,
  M_tCaSchema,
  M_uEaSchema,
  M_zEaSchema,
  type M_oEa,
} from "../protocol/gen/bugle_pb.js";
import { REACTIONS, reactionWireCode } from "../protocol/reactions.js";
import { operationByName } from "../dispatch/operation-names.js";
import type { OperationDispatcher } from "../dispatch/operation-dispatch.js";

/** An outward-visible write refused before it left (bad emoji, empty id) or by the relay's ack. */
export class WriteError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "WriteError";
  }
}

/**
 * What to do with a reaction.
 *
 * The NUMBERS are measured, and the only part of this file that is not derived. `M_gEa` field 3
 * is an int32 the bundle does not name, so its meaning comes from watching what the relay does:
 * measured live, an ADD put the emoji on a message and a REMOVE of the same emoji took it off.
 */
export const REACTION_ADD = 1;
/** The remove half of the {@link REACTION_ADD} measurement — same evidence status, see there. */
export const REACTION_REMOVE = 2;

/** The emoji this protocol accepts, as glyphs. Anything else is refused rather than sent. */
export const REACTABLE_EMOJI: readonly string[] = [...REACTIONS.keys()];

/** What `sendReaction` / `buildReactionPlaintext` need: the message, the emoji, and add-or-remove. */
export interface ReactionParams {
  readonly messageId: string;
  /** One of `REACTABLE_EMOJI`. The numeric code Google keys it by is looked up, never passed in. */
  readonly emoji: string;
  /** `REACTION_ADD` or `REACTION_REMOVE`. */
  readonly action?: number;
}

/**
 * SEND_REACTION (action 38), from Google's own descriptors:
 *
 *     M_gEa  1 messageId   2 reactionData(M_DBa)   3 action
 *     M_DBa  1 emoji(glyph)   2 type(the WIRE code)
 *
 * The shape and the emoji table corroborate each other, which is why this is worth more than a
 * transcription: `M_DBa` has a string field beside an int32 named `type` (a recovered accessor
 * name, not a placeholder), and the table is exactly a glyph→code map read out of the bundle's
 * own `_.rH`. Two independent extractions from the same bundle agreeing on the same pairing.
 *
 * Field 2 is NOT the `_.rH` code itself. Google's reaction write `Jm` (`the bundle, L60856-60865`) maps that
 * display code through the `$$a` bimap before writing it, and ❤️/😢/😡 change under the map
 * (10→12, 11→10, 12→11). `reactionWireCode` is that map.
 */
export function buildReactionPlaintext(params: ReactionParams): Uint8Array {
  if (params.messageId === "") throw new WriteError("the message id is empty");
  if (!REACTIONS.has(params.emoji)) {
    // Google would send an unlisted glyph as code 8; this client refuses instead, because asking the
    // relay to key a reaction by the CUSTOM slot is not something a live run has watched work.
    throw new WriteError(
      `${JSON.stringify(params.emoji)} is not one of the ${REACTIONS.size} reaction emoji Google's ` +
        `client offers`,
    );
  }
  const request = create(M_gEaSchema, {
    f1: params.messageId,
    f2: create(M_DBaSchema, { f1: params.emoji, type: reactionWireCode(params.emoji) }),
    f3: params.action ?? REACTION_ADD,
  });
  return toBinary(M_gEaSchema, request);
}

/** What SEND_REACTION answered: the reply's one enum, and the bytes it was decoded from. */
export interface ReactionResult {
  readonly raw: Uint8Array;
  /**
   * Reply field 1 (`LKa = [0, _.At]`, an enum, not a bool). Google's caller passes 1 and 2 through
   * and collapses everything else to 0 (`the bundle, L60874-60882`) without naming either; a live add and
   * remove both answered 1 here. What 2 signifies is not stated by the bundle.
   */
  readonly status: number;
}

/** Decode a SEND_REACTION reply. Zero bytes decode to status 0. */
export function parseReactionReply(raw: Uint8Array): ReactionResult {
  return { raw, status: fromBinary(Action38ResponseSchema, raw).f1 };
}

/** React to a message. The raw reply stays reachable at `result.raw`. */
export async function sendReaction(
  dispatcher: OperationDispatcher,
  params: ReactionParams,
): Promise<ReactionResult> {
  return parseReactionReply(
    await dispatcher.issueRaw(operationByName("SEND_REACTION"), buildReactionPlaintext(params)),
  );
}

/** Reply field 3 of SEND_MESSAGE on a send the relay accepted: measured live. */
export const SEND_STATUS_SUCCESS = 1;

/** What SEND_MESSAGE answered, decoded with Google's own `Action3Response`. */
export interface SendReply {
  readonly raw: Uint8Array;
  /**
   * Field 2: the server-assigned message id, read as `id: _.X(a, 2)` (`the bundle, L60544`). Measured EMPTY
   * on the only live send whose reply has been decoded (the reply was `18 01`, field 3 alone), so a
   * caller matches its send on the push stream and treats this as a bonus when present.
   */
  readonly messageId: string;
  /**
   * Field 3, the status: {@link SEND_STATUS_SUCCESS} on the measured send. Google's `Zwa`
   * (`the bundle, L14123-14135`) passes 1, 2, 3 and 4 through and collapses anything else to 0 — four
   * distinct outcomes, of which only 1 has been observed here. The bundle does not name 2, 3 or 4.
   */
  readonly status: number;
}

/**
 * Decode a SEND_MESSAGE reply — the bytes `sendMessage` returns. Kept as a separate parser so the raw
 * escape hatch stays. A timeout on the send itself is NOT a failed send: the relay accepted the POST
 * and the phone may still deliver; `OperationDispatcher` says so in its error.
 */
export function parseSendReply(raw: Uint8Array): SendReply {
  const reply = fromBinary(Action3ResponseSchema, raw);
  return { raw, messageId: reply.f2, status: reply.f3 };
}

/** What `markRead` needs. Marking read fires a read receipt to the sender — an outward-visible act. */
export interface MarkReadParams {
  readonly conversationId: string;
  /** The message to mark read up to. Field 3 is descriptor-only, so this is the standing guess. */
  readonly messageId?: string;
}

/**
 * MARK_READ (action 10):
 *
 *     M_FDa  2 conversationId   3 (string, descriptor-only)
 *
 * Field 2's name is RECOVERED from the bundle's accessors, so the conversation half is certain.
 * Field 3 is a placeholder — a string beside a conversation id, in a mark-read request, which
 * reads as the message id to mark up to. The request goes out without it when the caller omits it,
 * since an absent proto3 string is indistinguishable from an empty one and the relay's own client
 * does not always set it.
 */
export function buildMarkReadPlaintext(params: MarkReadParams): Uint8Array {
  if (params.conversationId === "") throw new WriteError("the conversation id is empty");
  const request = create(M_FDaSchema, {
    conversationId: params.conversationId,
    ...(params.messageId ? { f3: params.messageId } : {}),
  });
  return toBinary(M_FDaSchema, request);
}

/**
 * Mark a conversation read. The sender of an RCS message sees the read receipt this fires.
 *
 * ONE-WAY: Google issues action 10 with no response parser, so it registers no waiter and the ack is
 * the completion (`the bundle, L60482-60486`, `59453`). A zero-byte correlated reply was
 * measured live; with no waiter it is reported unmatched and dropped, harmlessly.
 */
export function markRead(
  dispatcher: OperationDispatcher,
  params: MarkReadParams,
): Promise<void> {
  return dispatcher.issueOneWay(operationByName("MARK_READ"), buildMarkReadPlaintext(params));
}

/** Typing state. Field 3 of the inner message is a bool, so there are exactly two values. */
export interface TypingParams {
  readonly conversationId: string;
  readonly typing: boolean;
}

/**
 * SET_TYPING (action 12) — tell the relay this is typing.
 *
 *     M_uEa  2 data(M_tCa)   3 simPayload(M_Sr)
 *     M_tCa  1 conversationId   3 typing
 *
 * `M_Sr` is the SIM payload and is omitted. It also sits at field 4 of the reaction request, which goes
 * out without it and is accepted, so it is not required here either.
 *
 * Google's own descriptor marks action 12 READ, and it is nothing of the kind: the other party is shown
 * the indicator. That fact lives in `OUTBOUND_DESPITE_READ_LABEL` for any policy layer classifying
 * calls by what another person can observe.
 */
export function buildTypingPlaintext(params: TypingParams): Uint8Array {
  if (params.conversationId === "") throw new WriteError("the conversation id is empty");
  return toBinary(
    M_uEaSchema,
    create(M_uEaSchema, {
      f2: create(M_tCaSchema, { f1: params.conversationId, f3: params.typing }),
    }),
  );
}

/**
 * Send a typing indicator.
 *
 * ONE-WAY: measured, the relay accepts this and answers nothing, so awaiting a correlated response
 * times out after the full window rather than succeeding; Google registers no waiter for it either
 * (`the bundle, L59453-59474`). The dispatcher also marks the outer envelope's ack class 2 and sets the 24 h
 * TTL for action 12, as Google does (`HL: 2`, `Gg: 864E5`, `the bundle, L60849-60853`).
 */
export function setTyping(
  dispatcher: OperationDispatcher,
  params: TypingParams,
): Promise<void> {
  return dispatcher.issueOneWay(operationByName("SET_TYPING"), buildTypingPlaintext(params));
}

/** `M_zEa` field 2, the action. Captured from Google's own client archiving a thread. */
export const CONVERSATION_ARCHIVE = 4;
/** The reverse, captured the same way. */
export const CONVERSATION_UNARCHIVE = 3;
/** Mark the thread unread, captured the same way. */
export const CONVERSATION_MARK_UNREAD = 14;
/**
 * Block and unblock, each confirmed by its own capture.
 *
 * Block additionally carries field 5, `{2: 1}`, which unblock does not. The generated schema already types
 * field 5 as `M_oEa` with an int32 at 2; what the capture adds is that block needs it at all.
 */
export const CONVERSATION_BLOCK = 7;
/** Unblock, confirmed by its own capture — carries no field 5, unlike {@link CONVERSATION_BLOCK}. */
export const CONVERSATION_UNBLOCK = 2;

/**
 * How field 6 names the thread. A 1:1 conversation carries the participant's address; a GROUP carries a
 * group id instead, in a nested message. Captures of both show the two forms are exclusive, so this is
 * a union rather than two optional fields — there is no request with both and none with neither.
 */
export type ConversationTarget =
  | { readonly kind: "participant"; readonly address: string }
  | { readonly kind: "group"; readonly groupId: string };

/** What `updateConversation` needs: the target thread and which action (archive, block, …) to apply. */
export interface ConversationActionParams {
  readonly conversationId: string;
  /** Who the thread is with: an address for 1:1, a group id for a group. */
  readonly target: ConversationTarget;
  /** One of the measured action constants. Anything else is refused. */
  readonly action: number;
}

/**
 * UPDATE_CONVERSATION (action 15), rebuilt from a captured request body.
 *
 *     M_zEa  2 action   3 conversationId   6 {1 conversationId, 3 participant}
 *
 * A structural trap worth naming. An earlier form set field 1 with the conversation's status inside it,
 * which is a plausible reading: field 1 does carry an update message whose field 12 is a status, and that
 * status's ARCHIVED value is 2, exactly where `FOLDER_ARCHIVE` already sat. The relay accepted it with
 * HTTP 200 and did nothing, because Google's client archives through the field-2/field-6 branch
 * entirely. (Fields 1 and 6 are NOT a oneof — `M_zEa`'s only oneof holds fields 5 and 7 — so the reason
 * the old form failed is that the relay ignores field 1 here, not that setting it excluded field 6.)
 *
 * Two corrections came out of the same capture:
 *
 *   - field 6 carries the participant address at its field 3, which the generated `M_ls` types correctly.
 *   - the action value is 4.
 *
 * A 200 from this relay means "parsed", not "done". Nothing here is trustworthy until a read-back shows
 * the thread moved.
 */
export function buildConversationActionPlaintext(params: ConversationActionParams): Uint8Array {
  if (params.conversationId === "") throw new WriteError("the conversation id is empty");
  const MEASURED_ACTIONS = [
    CONVERSATION_ARCHIVE,
    CONVERSATION_UNARCHIVE,
    CONVERSATION_MARK_UNREAD,
    CONVERSATION_BLOCK,
    CONVERSATION_UNBLOCK,
  ];
  if (!MEASURED_ACTIONS.includes(params.action)) {
    // Every other value in this field is unestablished, and destructive actions sit numerically nearby.
    // Refusing what has not been observed keeps a typo from becoming an irreversible action.
    throw new WriteError(
      `conversation action ${params.action} is not established; only ${MEASURED_ACTIONS.join(", ")} ` +
        `have been measured`,
    );
  }
  const target =
    params.target.kind === "participant"
      ? (() => {
          if (params.target.address === "") throw new WriteError("the participant address is empty");
          // Field 3 is not decoration: the captured 1:1 request carries it.
          return create(M_lsSchema, { f1: params.conversationId, f3: params.target.address });
        })()
      : (() => {
          if (params.target.groupId === "") throw new WriteError("the group id is empty");
          // A group names itself at field 2 instead, and does NOT carry field 3.
          return create(M_lsSchema, {
            f1: params.conversationId,
            f2: create(M_ls_f2Schema, { f1: params.target.groupId }),
          });
        })();
  return toBinary(
    M_zEaSchema,
    create(M_zEaSchema, {
      f2: params.action,
      conversationId: params.conversationId,
      f6: target,
      // Block carries field 5 and nothing else does. Captured on block, absent on the unblock that
      // reversed it, so this is a per-action requirement rather than a general envelope field.
      ...(params.action === CONVERSATION_BLOCK
        ? { value: { case: "f5" as const, value: create(M_oEaSchema, { f2: 1 }) } }
        : {}),
    }),
  );
}

/**
 * The `QKa` block an UPDATE_CONVERSATION reply carries at field 3: `{1: Participant, 2: enum, 3: enum,
 * 4: message}`. An ALIAS of the generated message, as `ContactRecord` is: none of
 * its fields has a surviving accessor name, so there is nothing to name inside it.
 */
export type ConversationUpdateContext = M_oEa;

/**
 * What UPDATE_CONVERSATION answered (confirmed in the bundle). The reply's oneof grew a third
 * arm in the 2026-09-18 build: `_.Bv = [3, 4, 5]` (`the bundle, L23139`), arm 5 being
 * `{1: enum, 2: packed repeated enum}`. Since the 2026-12-18 build Google's client reads arm 5, its field 1
 * as an error and its field 2 as a list (`PH`, `the bundle, L59632-59639`), but only on the delete and the
 * block-family writes and only behind a gate that needs both a client flag and a capability the phone
 * reports (`zk`, `the bundle, L61036-61038`). It is still not named here; a reply that took it reads as
 * neither `error` nor `context`, and its bytes are in `raw`.
 */
export interface ConversationUpdateResult {
  readonly raw: Uint8Array;
  /** Field 1, read as `Pe: _.Uq(d, 1)` (`the bundle, L60827`). A 200 ack means "parsed"; this means "done". */
  readonly success: boolean;
  /** Field 4's `{1: enum}` when the oneof took that arm (`_.Ls(b, _.uv, 4, _.Bv)`, `the bundle, L60406`); the bundle does not name the values. */
  readonly error: number | null;
  /**
   * Field 3's `QKa` when the oneof took that arm. Google caches it per conversation after every
   * block-family action (2, 7, 8, 9) because the undo, action 13, requires it and throws without it
   * (`the bundle, L60636-60648`). Hand it back to a later call that needs it.
   */
  readonly context: ConversationUpdateContext | null;
}

/** Decode an UPDATE_CONVERSATION reply. */
export function parseConversationUpdateReply(raw: Uint8Array): ConversationUpdateResult {
  const reply = fromBinary(Action15ResponseSchema, raw);
  return {
    raw,
    success: reply.f1,
    error: reply.value.case === "f4" ? reply.value.value.f1 : null,
    context: reply.value.case === "f3" ? reply.value.value : null,
  };
}

/** Archive, unarchive, block or unblock a conversation, per `params.action`. The raw reply stays at `result.raw`. */
export async function updateConversation(
  dispatcher: OperationDispatcher,
  params: ConversationActionParams,
): Promise<ConversationUpdateResult> {
  return parseConversationUpdateReply(
    await dispatcher.issueRaw(
      operationByName("UPDATE_CONVERSATION"),
      buildConversationActionPlaintext(params),
    ),
  );
}

/**
 * WRITE actions with no derived request shape and no implementation, BY ACTION NUMBER.
 *
 * Numbers rather than names, following `UNNAMED_BUT_EXERCISED`: an action this library has never
 * exercised has no observed name to call it by. This list once read `["RESEND_MESSAGE"]` — a name that
 * appears nowhere in `operations.ts` or `operation-names.ts`, invented rather than observed, and an
 * unobserved name asserts a meaning nothing supports.
 *
 * Each of these records `direction: "WRITE"` and `request: null` in `operations.ts`, so implementing one
 * means capturing it live first. Actions 9, 15, 22 and 23 all LEFT this list once a capture settled each
 * shape and each was implemented — the list tracks what is still blocked on evidence, not what was ever
 * hard, and an implemented write must not linger here claiming to be absent.
 */
export const UNDERIVED_WRITES: readonly number[] = [19, 20, 25, 47, 50, 54];

/**
 * Requests the relay ACCEPTS and then ignores. The most expensive kind of unknown: no error to notice,
 * and an HTTP 200 that means nothing. Only a read-back catches these, which is why every write here is
 * confirmed by observing state rather than by a status code.
 */
export const ACCEPTED_BUT_NO_EFFECT: readonly string[] = [];

/**
 * Reachable and deliberately NOT implemented, for reasons other than a missing shape.
 *
 * Unpairing destroys the pairing this whole project depends on, and cancelling one aborts a handshake
 * mid-flight. Neither is blocked by a missing shape, so listing them under `UNDERIVED_WRITES` would
 * misstate why they are absent.
 *
 * These strings are DESCRIPTIVE LABELS, not names `operationByName` resolves — an action nobody here has
 * exercised earns no observed name, which is why the underived list above uses numbers instead.
 *
 * Two entries left this list: the GAIA pairing client-init and client-finished actions (44 and 45) are
 * implemented and exercised live — `pairFromCookies` IS that handshake — so they belong to neither the
 * underived nor the deliberately-withheld set. DELETE_MESSAGE left for the same reason.
 */
export const DELIBERATELY_UNIMPLEMENTED: readonly string[] = [
  "UNPAIR_GAIA_PAIRING",
  "CANCEL_GAIA_PAIRING",
];
