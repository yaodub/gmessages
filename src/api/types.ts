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
 * `int32` rather than an enum — `Conversation` carries no enum field at all, while the recovered schema does mark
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
   * Field 2 verbatim: the thread's NAME, which is what Google's own model calls it (`name: _.X(b, 2)`,
   * the bundle, L58648). For a 1:1 it is the other party's display string; for a group it is the group's
   * name when one is set, or Google's rendering of the members. A display string either way, never an
   * address.
   */
  readonly name: string;

  /**
   * The listing's DISPLAY strings for the thread's members: {@link name} split on commas. That is all a
   * listing record carries — it has been seen without a field-20 roster — so this is the one member-ish
   * view available without a `getConversation` round trip, and it is a rendering, not a member list: a
   * named group reads as one entry here. Google's own model never derives members from field 2 (it reads
   * the roster, L58649), so prefer `name` for display, `isGroup` for the group test, and {@link roster} or
   * `participantsOf` for members with ids.
   *
   * Never addresses. A saved contact appears under its address-book name rather than a number, so this is
   * what to show a person and not what to send to — resolve a thread through `getOrCreateConversation`
   * when an address is needed.
   */
  readonly participants: readonly string[];

  /**
   * The field-20 roster, mapped like `participantsOf` does for `getConversation`'s record: the same
   * six named fields, with `participantId` the join key against `InboundMessage.participantId`.
   *
   * Empty when the listing record carries no roster, which is the usual case — the listing has been
   * seen without one, and `getConversation` is where the roster reliably arrives. Populated here only so
   * a record that does carry one is not flattened back into {@link participants}.
   */
  readonly roster: readonly ConversationParticipant[];

  /**
   * Field 10, the bool Google's own model reads as its group flag (`tb: _.Uq(b, 10)`, L58638, dumped as
   * `["group", a.tb]`, the fZRov module, L74692). Not yet checked against a live listing. This does not replace `groupIdOf`
   * (reads.ts), which digs the GROUP ID out of field 31 of a `getConversation` record — the id
   * `UPDATE_CONVERSATION` needs to act on a group — and that field was located by measurement on a
   * real group, so the two are complementary rather than in conflict: this answers "is it a group",
   * that answers "which group".
   */
  readonly isGroup: boolean;

  /**
   * The decoded message, for the fields with no established name.
   *
   * Present so a thin honest type does not become a ceiling. `groupIdOf` takes this, and a caller reading
   * anything else off it is on its own — which is the correct amount of support for a field nobody can name.
   */
  readonly raw: Conversation;
}

/** Split the listing's comma-joined name, dropping the empties a trailing comma leaves. */
function participantsOf(joined: string): readonly string[] {
  return joined
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part !== "");
}

/**
 * The field-20 roster, mapped inline. Same six fields as `participantsOf` in reads.ts, deliberately not
 * imported from there: this module is the one reads.ts imports its types from.
 */
function rosterOf(conversation: Conversation): readonly ConversationParticipant[] {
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
 * A conversation record's id: field 1, or else the identity block's id at `f31.f1`.
 *
 * Measured 2026-12-03: the relay had stopped sending field 1 on every record, from both listings and
 * GET_CONVERSATION, and the id arrived only inside field 31 (`_.Jq`, `{1: id, 2: {1: group id}, 3: …}`).
 * Field 31 is where Google's own client takes a conversation's identity from (the "GCI" mapping, the bundle,
 * L56687-56727, fed from `_.V(b, _.Jq, 31)` at L58735). Field 1 is still preferred where present, so
 * a record from before the change reads as it did.
 */
export function conversationIdOf(conversation: Conversation): string {
  return conversation.conversationId || conversation.f31?.f1 || "";
}

/** One conversation record from the listing. */
export function toConversationSummary(conversation: Conversation): ConversationSummary {
  const name = conversation.f2 ?? "";
  return {
    conversationId: conversationIdOf(conversation),
    type: conversation.type,
    kind: conversationKind(conversation.type),
    name,
    participants: participantsOf(name),
    roster: rosterOf(conversation),
    isGroup: conversation.f10 === true,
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
