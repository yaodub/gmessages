// The domain types the read API hands back, and the mappers that produce them.
//
// A domain type carries only fields whose meaning is established, and the decoded message stays reachable
// at `raw` for everything else. Adding a field here asserts a meaning, so it needs one.

import type { Conversation, M_Xr, M_ZAa_f1 } from "../protocol/gen/bugle_pb.js";
import { CONVERSATION_TYPE_RCS, CONVERSATION_TYPE_SMS } from "./inbound.js";

/**
 * What kind of thread this is, as something a caller can switch on.
 *
 * `unknown` is not defensive padding, it is the honest arm. Google declares the underlying field as
 * `int32` rather than an enum — `Conversation` carries no enum field at all, while the recovery does mark
 * enums elsewhere — and only two values have ever been observed, on one account. A union of those two
 * would assert the set is closed, and an exhaustive switch built on that assertion would mishandle a third
 * value silently the first time one arrived.
 *
 * So the wire value stays a number and this is the narrowing a caller can rely on.
 */
export type ConversationKind = "sms" | "rcs" | "unknown";

/** Classify the wire value. An unrecognised type is reported as such rather than guessed into a bucket. */
export function conversationKind(type: number): ConversationKind {
  if (type === CONVERSATION_TYPE_SMS) return "sms";
  if (type === CONVERSATION_TYPE_RCS) return "rcs";
  return "unknown";
}

/**
 * A conversation as the listing describes it.
 *
 * Deliberately thin. Everything the listing carries beyond this has no established meaning, and a fatter
 * type would be mostly invented. `f12` in particular is NOT an archive flag: archive membership is decided
 * by which folder a listing was requested for, so that field stays unnamed.
 */
export interface ConversationSummary {
  /** Field 1, from a surviving accessor. The id every other operation takes. */
  readonly conversationId: string;

  /**
   * Field 22, from a surviving accessor. The raw wire value.
   *
   * Kept as a number because Google declares the field `int32`, not an enum. Switch on `kind` instead;
   * this is here for a caller that needs the value Google actually sent.
   */
  readonly type: number;

  /**
   * The same field, narrowed to something switchable.
   *
   * Worth branching on before waiting for a delivery receipt: an SMS thread never reports past `accepted`,
   * which `reportsDelivery` also answers from `type`.
   */
  readonly kind: ConversationKind;

  /**
   * The participants, as the listing renders them.
   *
   * DISPLAY strings, not addresses. A saved contact appears under the name in the address book rather than
   * a number, so this is what to show a person and not what to send to — resolve a thread through
   * `getOrCreateConversation` when an address is needed.
   *
   * Field 2 arrives as one comma-joined string and is split here. The field is a placeholder in the
   * descriptor, so the name rests on observation rather than on a recovered accessor.
   */
  readonly participants: readonly string[];

  /**
   * The decoded message, for the fields with no established name.
   *
   * Present so a thin honest type does not become a ceiling. `groupIdOf` takes this, and a caller reading
   * anything else off it is on its own — which is the correct amount of support for a field nobody can name.
   */
  readonly raw: Conversation;
}

/** Split the listing's comma-joined participant string, dropping the empties a trailing comma leaves. */
function participantsOf(joined: string): readonly string[] {
  return joined
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part !== "");
}

/** One conversation record from the listing. */
export function toConversationSummary(conversation: Conversation): ConversationSummary {
  return {
    conversationId: conversation.conversationId,
    type: conversation.type,
    kind: conversationKind(conversation.type),
    // `f2` is a placeholder in the generated type, so it is reached through the message rather than by a
    // name the schema does not carry.
    participants: participantsOf((conversation as { f2?: string }).f2 ?? ""),
    raw: conversation,
  };
}

/**
 * What the conversation-type read establishes about a thread.
 *
 * Two named fields, both from surviving accessors, so this is a domain type rather than an alias. It is
 * deliberately not `ConversationSummary`: that carries participants, which this response does not.
 */
export interface ConversationTypeInfo {
  readonly conversationId: string;
  readonly type: number;
  readonly kind: ConversationKind;
}

/**
 * A contact record, as the contact listings return it.
 *
 * An ALIAS, not a domain type, and the distinction is the point. The action is named — `LIST_CONTACTS`
 * says what these are — but not one of the record's eleven fields has a surviving accessor, so there is
 * nothing to name inside it. Aliasing the wire message states that honestly: a caller gets a real array
 * type and reaches fields by the numbers Google's compiler emitted, rather than by names this library
 * would have had to invent.
 *
 * When a field's meaning is established, it belongs in a domain type like `ConversationSummary` and this
 * alias narrows. Until then the shape is the shape.
 */
export type ContactRecord = M_Xr;

/** One entry from the contact-thumbnail read. Placeholder fields throughout, for the same reason. */
export type ContactThumbnail = M_ZAa_f1;

/**
 * One entry of a conversation's participant roster, as `participantsOf` returns it.
 *
 * `participantId` is the id inbound messages carry as `InboundMessage.participantId` — the join key
 * for resolving a group sender to a person. Name fields mirror the account's address book: populated
 * for saved contacts, empty otherwise, with `formattedNumber` the usual fallback for strangers.
 */
export interface ConversationParticipant {
  readonly participantId: string;
  readonly number: string;
  readonly firstName: string;
  readonly fullName: string;
  readonly formattedNumber: string;
  readonly isMe: boolean;
}

/** The conversation-type response, from its two named fields. */
export function toConversationTypeInfo(response: {
  conversationId: string;
  type: number;
}): ConversationTypeInfo {
  return {
    conversationId: response.conversationId,
    type: response.type,
    kind: conversationKind(response.type),
  };
}
