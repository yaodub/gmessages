// Turn a server push into something an application can use: who sent what, in which thread, and what
// happened to it.

import type { M_oBa, Message } from "../protocol/gen/bugle_pb.js";
import type { ServerEventUnion } from "../protocol/gen/bugle_pb.js";

/**
 * The send-status codes, MEASURED by sending a text and watching the successive pushes for it.
 * `Message.f4` is an `M_Bza` whose field 2 is a code and field 5 the label Google's
 * own client renders, so the label is not invented here — the relay sends both.
 *
 *     5 "Sending"   in flight
 *     1 "SMS"       delivered over SMS
 *
 * Only the codes the relay NAMED are listed. Field 5 is not special to these two: Google's own client
 * reads it for EVERY code and shows it verbatim as the status text (the bundle, L58058), and
 * `InboundMessage.statusLabel` passes it through the same way. The relay simply populated it on these
 * two and left it empty on every other code seen so far, so this map stays at two entries and the rest
 * are recorded as bare numbers in `SEEN_STATUS_CODES` — an unnamed code is still worth knowing about,
 * and a consumer needs to tell "never seen" from "seen, no name given". For MEANING rather than a label,
 * use {@link directionOf} and {@link deliveryStateOf}, which follow Google's own status tables.
 */
export const OBSERVED_STATUS: ReadonlyMap<number, string> = new Map([
  [5, "Sending"],
  [1, "SMS"],
]);

/**
 * Every status code seen in real traffic, named or not. Harvested across 347 messages from live pushes.
 *
 * 100 is the one with a meaning attached by observation rather than by a label: it was the status on a
 * genuinely INBOUND message, sent from another handset, whose participant id was not this client’s. The others
 * (2, 6, 11, 105, 300) were seen on history and carry no label, so they stay numbers.
 */
export const SEEN_STATUS_CODES: ReadonlySet<number> = new Set([1, 2, 5, 6, 11, 100, 105, 206, 229, 300]);

/**
 * The status observed on a message received from another party. Measured, not named by the relay.
 *
 * ONE inbound code, not THE inbound code: Google's client reads the whole range 100–199 as incoming
 * (see {@link directionOf}), and 101–199 values have been seen live on history. An equality test
 * against this constant drops an inbound MMS in any other 1xx state; test `directionOf` instead.
 */
export const STATUS_INBOUND = 100;

/** Deleted. Its own class in Google's status table, and the one code that always passes {@link isRenderable}. */
export const STATUS_DELETED = 300;

/**
 * The codes Google's client marks as system rows (thread created, protocol switch and the like) rather
 * than messages: 200–211 and 217, and since the 2026-12-18 build also 255–258, 262, 263, 266, 267, 269
 * and 270, from the bundle's own switch (L57940-57966). The same passage marks a row a system row when
 * `Message` field 16 is set, whatever the status; {@link isSystemRow} checks both.
 * 229, seen live, is NOT in Google's list and reads as `unknown` from {@link directionOf}.
 */
export const SYSTEM_STATUS_CODES: ReadonlySet<number> = new Set([
  200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 217,
  255, 256, 257, 258, 262, 263, 266, 267, 269, 270,
]);

/**
 * Which way a message went, read off its status code the way Google's client does.
 *
 * `outgoing` is the range [1, 100): the bundle derives its outgoing flag as `status >= 1 && status < 100`
 * (L58019). `incoming` is 100–199, which is where every received message and every MMS-download state
 * sits ({@link mmsDownloadStateOf}). `system` is {@link SYSTEM_STATUS_CODES}. Everything else, including
 * 0 (no status block), {@link STATUS_DELETED} and the live-seen 229, is `unknown`.
 */
export type MessageDirection = "outgoing" | "incoming" | "system" | "unknown";

/** Classify a status code by direction. See {@link MessageDirection} for the ranges and their source. */
export function directionOf(statusCode: number): MessageDirection {
  if (statusCode >= 1 && statusCode < 100) return "outgoing";
  if (statusCode >= 100 && statusCode < 200) return "incoming";
  if (SYSTEM_STATUS_CODES.has(statusCode)) return "system";
  return "unknown";
}

/**
 * `Conversation.type`: 1 for SMS, 2 for RCS. MEASURED, not derived — the field name is recovered but its
 * values are not, and these two were established by what the statuses do (below).
 */
export const CONVERSATION_TYPE_SMS = 1;
/** The RCS half of the {@link CONVERSATION_TYPE_SMS} measurement — the type whose threads report delivery. */
export const CONVERSATION_TYPE_RCS = 2;

/**
 * Outbound statuses, and the transport that produces them.
 *
 * Measured two ways, and the second corrected the first.
 *
 * Tabulating twelve threads of history, six of each type, produced `1, 206` on SMS and `2, 11, 229` on RCS,
 * which read as a total split. A live RCS send then went `5 -> 1 -> 2` in five seconds — so **1 happens on RCS
 * too**, as the step before delivery. The history sample missed it because those threads' recent messages had
 * already advanced past 1; absence in a sample is not absence on the wire.
 *
 * What survives, and is what matters:
 *
 *     1        both transports. Handed off. On SMS this is the END; on RCS it is a step.
 *     2, 11    RCS ONLY. Never once on an SMS thread, and a 40-second watch on an SMS send never got past 1.
 *
 * 206 and 229 are newly seen and unexplained; they are in `SEEN_STATUS_CODES` and named nowhere.
 */
export const STATUS_SMS_COMPLETE = 1;
/** Delivered to the recipient's device. RCS only. */
export const STATUS_RCS_DELIVERED = 2;
/** Displayed on the recipient's device. RCS only. */
export const STATUS_RCS_DISPLAYED = 11;
/** In flight, not yet handed off. */
export const STATUS_SENDING = 5;

/**
 * Google's own grouping of outbound codes, from the status switch in its message model (`Oab`, the
 * bundle, L57848-57895). The bundle groups by NUMBER only — its app-status enum carries no names — so
 * the state names below are this library's measured ones ({@link STATUS_SENDING} and friends), and
 * each set is the switch's arm verbatim.
 *
 * Still in flight: 3, 4, 5, 6, 7 and 10 share one arm with the measured `5 "Sending"`.
 */
export const STATUS_PENDING_CODES: ReadonlySet<number> = new Set([3, 4, 5, 6, 7, 10]);
/** Handed off: 1 and 15 share the arm the measured `1` sits in. */
export const STATUS_SENT_CODES: ReadonlySet<number> = new Set([1, 15]);
/**
 * Failed: the one arm of the switch for which Google's client also derives a reason
 * ({@link failureReasonOf}). Note 114, which sits in the incoming NUMBER range yet is a failure here —
 * direction and delivery are separate axes. 14 has an arm of its own that nothing labels; it stays
 * `unknown`.
 */
export const STATUS_FAILED_CODES: ReadonlySet<number> = new Set([8, 9, 12, 13, 19, 21, 22, 24, 27, 114]);

/** What can be said about an outbound message's fate, given the thread it is in. */
export type DeliveryState =
  /** Still in flight. Any of {@link STATUS_PENDING_CODES}. */
  | "sending"
  /** Handed off successfully. On SMS this is the END of the road — it does NOT mean delivered. */
  | "accepted"
  /** The recipient's device acknowledged receipt. RCS only. */
  | "delivered"
  /** The recipient's device reported it as read. RCS only. */
  | "read"
  /** The send failed. Any of {@link STATUS_FAILED_CODES}; {@link failureReasonOf} narrows it. */
  | "failed"
  /** A code this build has not established a meaning for. */
  | "unknown";

/**
 * Interpret an outbound status, and be honest about the ceiling.
 *
 * The `conversationType` argument is not decoration: **on an SMS thread there is no delivery signal at all**,
 * so an application that waits for one waits forever. Passing the type makes that answerable — `accepted` on
 * an SMS thread is a terminal state, and the same code on RCS is not.
 *
 * The groupings are Google's (the bundle, L57848): the measured codes 5/1/2/11 each sit in an arm with
 * others, and every arm is honoured, so a send that fails no longer reads as `unknown` forever.
 */
export function deliveryStateOf(statusCode: number, conversationType?: number): DeliveryState {
  if (STATUS_PENDING_CODES.has(statusCode)) return "sending";
  const state: DeliveryState =
    statusCode === STATUS_RCS_DELIVERED
      ? "delivered"
      : statusCode === STATUS_RCS_DISPLAYED
        ? "read"
        : STATUS_SENT_CODES.has(statusCode)
          ? "accepted"
          : STATUS_FAILED_CODES.has(statusCode)
            ? "failed"
            : "unknown";
  // Honour `conversationType`, which the doc above says is load-bearing:
  // SMS has no delivery signal, so a code that reads as `delivered`/`read` cannot mean that on
  // an SMS thread — cap it at the terminal `accepted`. Only cap when the type is KNOWN to be SMS; an
  // absent type leaves the raw reading rather than guessing SMS and hiding a real RCS delivery.
  if (conversationType === CONVERSATION_TYPE_SMS && (state === "delivered" || state === "read")) {
    return "accepted";
  }
  return state;
}

/**
 * Can this thread ever report delivery? False for SMS, and knowing that up front is the difference between
 * "not delivered yet" and "will never say".
 */
export function reportsDelivery(conversationType: number): boolean {
  return conversationType === CONVERSATION_TYPE_RCS;
}

/**
 * Google's failure-reason index for a failed code: the bundle's `Qab` switch (L57915-57936), consulted
 * only once a message reads as `failed` (L58058). The bundle maps a reason to a NUMBER and never to a
 * string, so the values are reproduced as numbers and nothing here pretends to know what 6 means.
 * Code 8 is `failed` with no arm here at all, so it maps to nothing.
 */
export const FAILURE_REASON_CODES: ReadonlyMap<number, number> = new Map([
  [9, 0],
  [12, 1],
  [13, 2],
  [19, 5],
  [22, 6],
  [114, 7],
  [24, 8],
  [27, 9],
  [21, 10],
]);

/**
 * The reason index Google's client attaches to a failed send, or null when it attaches none — which
 * is the case for every non-failed code and for the failed code 8. See {@link FAILURE_REASON_CODES}
 * for why this is a number rather than a name.
 */
export function failureReasonOf(statusCode: number): number | null {
  return FAILURE_REASON_CODES.get(statusCode) ?? null;
}

/**
 * The three arms Google's status switch (the bundle, L57879-57892) reserves for incoming MMS whose
 * media is still on the carrier's server. The bundle assigns them its app-status values 9, 10 and 11
 * and labels none of them, so these names are those values — a grouping, not a meaning. What is
 * known: all three sit in the incoming range, and 105 is the one code the not-ready filter singles out
 * ({@link isRenderable}).
 *
 *     class-9   102, 103, 104, 105
 *     class-10  101, 106, 110, 115
 *     class-11  107, 111, 112
 */
export type MmsDownloadState = "class-9" | "class-10" | "class-11";

/** Which MMS-download arm a status code falls in, or null when it is not one of them. */
export function mmsDownloadStateOf(statusCode: number): MmsDownloadState | null {
  switch (statusCode) {
    case 102:
    case 103:
    case 104:
    case 105:
      return "class-9";
    case 101:
    case 106:
    case 110:
    case 115:
      return "class-10";
    case 107:
    case 111:
    case 112:
      return "class-11";
    default:
      return null;
  }
}

/**
 * An attachment on an inbound message, with everything `downloadMedia` needs.
 *
 * The KEY comes off the wire here rather than being minted locally, which is the difference between
 * receiving media and sending it. A 32-byte key means the bytes are encrypted; an empty one means they are
 * not, which is a legitimate state (encryption is flag-gated in the client) rather than an error.
 *
 * `fileName` is advisory in both directions and useless as an identifier: the relay renamed a sent
 * PNG to `14525`, and an inbound photo arrived as `Attachment0`.
 */
export interface InboundAttachment {
  /**
   * The handle {@link downloadMedia} needs, and EMPTY until the media has been resolved.
   *
   * An attachment can arrive carrying a mime type and a size but no id and no key; both appear only
   * once `GET_FULL_SIZE_MEDIA` (action 36) has been issued for the message, and stay thereafter. So an
   * empty id means "not resolved yet", never "not fetchable" — a caller that reports failure here
   * reports a permanent problem where the remedy is one more request. The caller issues it
   * (`getFullSizeMedia`, which takes the message id and {@link partId}) and then POLLS the thread:
   * resolution is asynchronous and the id lands on a later read, roughly five seconds on. Until then
   * {@link previewBytes} or the {@link thumbnailMediaId} pair is all there is to show.
   */
  readonly mediaId: string;
  /**
   * The enclosing part's id (`M_sBa` field 1), not the media's. `GET_FULL_SIZE_MEDIA` identifies what
   * to resolve by message id AND part id, since a message can carry several parts.
   */
  readonly partId: string;
  readonly key: Uint8Array;
  readonly mimeType: string;
  /** The PLAINTEXT size. Confirmed live: it matched the decrypted length exactly. */
  readonly sizeBytes: bigint;
  readonly fileName: string;
  /**
   * `M_oBa` field 7: an inline preview. For an image Google's client renders it as `image/jpeg`
   * unconditionally (the bundle, L57653-57665). For a video it is the poster frame, typed by the
   * thumbnail block's MIME when that is one of the image types Google's client knows and as `image/jpeg`
   * otherwise (the bundle, L57698-57702); {@link thumbnailMimeType} carries the block's value.
   * No fetch needed, and empty when the relay sent none. A preview, not the media: the full bytes are
   * behind {@link mediaId}.
   */
  readonly previewBytes: Uint8Array;
  /**
   * The thumbnail's own handle on the media endpoint, with {@link thumbnailKey} as its key — the pair
   * Google's model surfaces beside the full-size id (L57612-57613). Read the way the 2026-09-18 build
   * reads it (`the bundle, L57693-57699`): the field-15 thumbnail block's field 15 when present, else
   * `M_oBa` field 9. A video carries its thumbnail in the block; everything else in 9/12.
   * Fetching it with `downloadMedia(thumbnailMediaId, thumbnailKey)` is the natural reading and is
   * how the bundle treats the id (as an already-uploaded one, L54793), but that fetch has not been
   * exercised here. Empty when absent.
   */
  readonly thumbnailMediaId: string;
  /**
   * The thumbnail's key: the field-15 block's field 16 when present, else field 12. Same length rule
   * as {@link key}: 32 bytes decrypts, anything else means plaintext.
   */
  readonly thumbnailKey: Uint8Array;
  /**
   * The thumbnail's MIME type: the field-15 block's field 17, else `image/jpeg`, which is Google's own
   * fallback (`the bundle, L57700-57701`). Only the block can say otherwise, so for everything but a
   * video with a thumbnail block this is `image/jpeg`.
   */
  readonly thumbnailMimeType: string;
  /**
   * `M_oBa` field 13, the int64 Google's own accessor calls `getDuration` (L22233) and its readers pass
   * through for audio and video (L57603, L57685). The UNIT is not established: the bundle copies the
   * number without scaling it anywhere in the captured chunks, so it is passed through the same way,
   * as the raw value. Zero when absent or for anything that is not audio or video.
   */
  readonly duration: bigint;
}

/**
 * One decoded message off the stream — the shape `messagesOf` and `describeMessage` produce for every
 * push, own sends echoed back included (`isOwnMessage` tells them apart).
 */
export interface InboundMessage {
  /** The relay's own id for the message. Authoritative, and NOT the tmpId a send minted. */
  readonly messageId: string;
  readonly conversationId: string;
  /** The sender's participant id, scoped to the conversation rather than globally. */
  readonly participantId: string;
  /** Concatenated text of every text part. Empty when the message carries only media. */
  readonly text: string;
  /** Microseconds, as the relay sends it. Not converted, so no precision is lost on the way through. */
  readonly timestampMicros: bigint;
  /** `M_Bza` field 2. */
  readonly statusCode: number;
  /** `M_Bza` field 5 — the relay's own label, passed through, or null when it sends none. */
  readonly statusLabel: string | null;
  /**
   * `Message` field 11, the message type. Google's model passes 1–6 through and reads anything else as
   * 0 (the bundle, L57897); the raw value is kept here. The one type with an established consequence is
   * 3, which changes what {@link isRenderable} means.
   */
  readonly messageType: number;
  /**
   * A system row — thread created, protocol switch and the like — rather than a message. Google's
   * client marks these from the status code or `Message` field 16 ({@link isSystemRow}) and renders
   * them as events. `messagesOf` still yields them; a consumer that wants only messages filters here.
   */
  readonly isSystemRow: boolean;
  /**
   * Whether Google's client would render this update at all ({@link isRenderable}). The phone pushes an
   * MMS before its parts have content and the real content on a later push; the first one reads false.
   * `messagesOf` does not filter on it.
   */
  readonly isRenderable: boolean;
  /** The reaction emoji currently on the message, from `Message.f19`. */
  readonly reactions: readonly string[];
  /**
   * Attachments, from the MEDIA branch of the same oneof the text comes out of. Empty for a text message.
   *
   * Without this an application could see that a message existed and never reach its photo, which is the
   * same shape of gap `onEvent` closed for messages themselves.
   */
  readonly attachments: readonly InboundAttachment[];
}

/** Text parts only. `M_sBa`'s oneof carries text at case f2; media at f3 is skipped, not guessed at. */
function textOf(message: Message): string {
  return (message.f10 ?? [])
    .map((part) => (part.value?.case === "f2" ? (part.value.value?.f1 ?? "") : ""))
    .filter((t) => t !== "")
    .join("");
}

/**
 * The thumbnail triple, block first, in the order Google's client reads them (`the bundle, L57693-57701`):
 * the id is `f15.f15 || f9`; the key is the block's `f16` when its `byteLength > 0` and `f12` otherwise,
 * an explicit length test since the 2026-12-18 build; the MIME is `f15.f17`, which Google's client then
 * passes through its list of known image types and replaces with `"image/jpeg"` when it is not on it.
 * This reader applies the same empty-falls-through rule to all three and carries the block's MIME as
 * sent, defaulting only an empty one.
 */
function thumbnailOf(
  media: M_oBa,
): Pick<InboundAttachment, "thumbnailMediaId" | "thumbnailKey" | "thumbnailMimeType"> {
  const block = media.f15;
  const blockKey = block?.f16 ?? new Uint8Array();
  return {
    thumbnailMediaId: block?.f15 || media.f9 || "",
    thumbnailKey: blockKey.length > 0 ? blockKey : (media.f12 ?? new Uint8Array()),
    thumbnailMimeType: block?.f17 || "image/jpeg",
  };
}

/** Attachments: `M_sBa`'s oneof at case f3, the branch text does not take. */
function attachmentsOf(message: Message): readonly InboundAttachment[] {
  const out: InboundAttachment[] = [];
  for (const part of message.f10 ?? []) {
    if (part.value?.case !== "f3") continue;
    const media = part.value.value;
    out.push({
      mediaId: media.f2 ?? "",
      // From the PART, not the media message inside it.
      partId: part.f1 ?? "",
      key: media.f11 ?? new Uint8Array(),
      mimeType: media.f14 ?? "",
      sizeBytes: BigInt(media.f5 ?? 0),
      fileName: media.f4 ?? "",
      // 7, 9, 12 and 13 are read-only on Google's web client (its writer never sets them) and are the
      // preview tier an unresolved attachment can still show. Sources at the interface.
      previewBytes: media.f7 ?? new Uint8Array(),
      ...thumbnailOf(media),
      duration: BigInt(media.f13 ?? 0),
    });
  }
  return out;
}

/** Reaction glyphs on a message: `Message.f19[].f1` is the same `M_DBa` a reaction request sends. */
function reactionsOf(message: Message): readonly string[] {
  return (message.f19 ?? []).map((r) => r.f1?.f1 ?? "").filter((e) => e !== "");
}

/**
 * Is this raw row a system event rather than a message? Google's client answers yes when `Message`
 * field 16 is set, or else when the status is one of {@link SYSTEM_STATUS_CODES} (the bundle,
 * L57940-57966), and renders such rows as events, not bubbles. Exposed on the raw `Message` because
 * field 16 lives there; {@link InboundMessage.isSystemRow} carries the same answer downstream.
 */
export function isSystemRow(message: Message): boolean {
  return message.f16 === true || SYSTEM_STATUS_CODES.has(message.f4?.f2 ?? 0);
}

/**
 * Would Google's client render this update, or log it as "parts are not ready for rendering" and
 * drop it? Exactly the bundle's predicate (L59765-59771): the update passes when the status is
 * {@link STATUS_DELETED} (300), or the message type is 3 and the status is not 105, or the message has
 * at least one part and every part has its content oneof set (L59800-59803). An MMS the phone is still
 * downloading arrives as a part with no content and fails the last test; its content follows on a
 * later push. `messagesOf` yields it regardless, so a consumer that only wants renderable rows checks
 * here or reads {@link InboundMessage.isRenderable}.
 */
export function isRenderable(message: Message): boolean {
  const status = message.f4?.f2 ?? 0;
  if (status === STATUS_DELETED) return true;
  if (message.type === 3 && status !== 105) return true;
  const parts = message.f10 ?? [];
  return parts.length > 0 && parts.every((part) => part.value?.case !== undefined);
}

/**
 * A message's id: field 1, or else the first id in the block at field 24.
 *
 * The relay has started leaving field 1 empty, as it already does for a conversation's (see
 * `conversationIdOf`). Google's 20261201 client handles it the same way: its dedupe key is
 * `f1 || f24.f1` (the bundle, L59763), and the id its model writes into delete, reaction and full-size
 * media requests is f24's first string (L58048, via `_.Sq`). The 20260918 client read field 1 alone.
 * Field 1 is still preferred where present, so a record from before the change reads exactly as it did.
 */
export function messageIdOf(message: Message): string {
  return message.f1 || message.f24?.f1 || "";
}

/**
 * The conversation a message belongs to: field 7, or else the conversation-identity block at field 23.
 *
 * Field 23 is the same identity block a `Conversation` carries at field 31, and it is where Google's client
 * takes a message's conversation from, in both 20260918 and 20261201 (the bundle, L57970).
 */
export function messageConversationIdOf(message: Message): string {
  return message.conversationId || message.f23?.f1 || "";
}

/** Decode one raw `Message` into an {@link InboundMessage}. `messagesOf` is the per-push wrapper. */
export function describeMessage(message: Message): InboundMessage {
  const status = message.f4;
  return {
    messageId: messageIdOf(message),
    conversationId: messageConversationIdOf(message),
    participantId: message.f9,
    text: textOf(message),
    timestampMicros: BigInt(message.f5 ?? 0),
    statusCode: status?.f2 ?? 0,
    statusLabel: status?.f5 ? status.f5 : null,
    messageType: message.type ?? 0,
    isSystemRow: isSystemRow(message),
    isRenderable: isRenderable(message),
    reactions: reactionsOf(message),
    attachments: attachmentsOf(message),
  };
}

/**
 * Every message carried by a push, or an empty array when the push was about something else.
 *
 * A push carries a BATCH (`MessagePush.data` is repeated), and the same message arrives more than
 * once as its status advances — three times for a send, on the traffic measured so far. So a consumer
 * has to be idempotent on `messageId` rather than assuming one push per message. {@link createMessageTracker}
 * does that collapsing for you.
 */
export function messagesOf(update: ServerEventUnion["event"]): readonly InboundMessage[] {
  if (update.case !== "message") return [];
  return (update.value.data ?? []).map(describeMessage);
}

/**
 * Is this the echo of something this client sent, rather than something that arrived?
 *
 * Correlating a send by its tmpId is impossible: the relay clears field 12 and never echoes it back.
 * What it does echo is the participant id, so a caller that knows its
 * own device identity can tell its own traffic from an inbound message. The comparison is on the
 * conversation-scoped participant id, so it is only meaningful against an id read from the same
 * conversation's own view.
 */
export function isOwnMessage(message: InboundMessage, ownParticipantId: string): boolean {
  return ownParticipantId !== "" && message.participantId === ownParticipantId;
}

/**
 * A message off the stream, classified against what a tracker has already seen — the relay's redundant
 * re-pushes turned into meaning. Produced by {@link createMessageTracker}.
 */
export type MessageEvent =
  /** First sighting of this message id: the event a consumer reacts to, once. */
  | { readonly type: "message"; readonly message: InboundMessage }
  /** A message already seen, whose delivery status moved (e.g. `accepted` → `read`). */
  | {
      readonly type: "delivery";
      readonly message: InboundMessage;
      readonly previous: DeliveryState;
      readonly current: DeliveryState;
    }
  /**
   * A message already seen, re-pushed at the SAME status with different content: a media id that was
   * empty now resolved, the reaction set changed, or the text edited. `previous` is the message as it
   * was last seen, so a consumer can diff the two. Added because Google's client treats such a re-push
   * as an update, not a duplicate (see {@link createMessageTracker}).
   */
  | { readonly type: "update"; readonly message: InboundMessage; readonly previous: InboundMessage };

/**
 * Collapse the relay's redundant re-pushes into classified events.
 *
 * The same message arrives several times as its delivery status advances — three pushes for a send on
 * the traffic measured, and some carry the SAME status (see {@link messagesOf}). Feed each decoded
 * {@link InboundMessage} through the returned function: it answers a `message` event on first sighting,
 * a `delivery` event when a seen message's status moves, an `update` event when the status is unchanged
 * but the content is not, and `null` for an exact repeat — so a consumer reacts to a new message ONCE
 * and can ignore the churn.
 *
 * Stateful and BOUNDED: it remembers the last `maxIds` messages as last seen (default 1024), evicting
 * oldest-first, so a long-lived stream cannot grow without limit. Size `maxIds` against how much history
 * matters for your traffic — an id evicted and then re-pushed reads as a fresh `message`.
 *
 * A status move is judged on the raw `statusCode`, so `sending → accepted` is one `delivery` event and
 * wins over any content change on the same push. With the status unchanged, `update` fires when the
 * text, the attachments' media ids or the reaction set differ from the last sighting, and nothing else
 * counts. Google's own client keeps only a per-message push timestamp and drops an update solely for
 * being OLDER than the last one (the bundle, L59758-59764 and L59794-59799): a same-status re-push with new content is
 * a legitimate update there, and this tracker now agrees rather than swallowing a resolved attachment.
 * The push timestamp itself is not on {@link InboundMessage}, so a stale re-push is not detected here.
 */
export function createMessageTracker(
  options: { readonly maxIds?: number } = {},
): (message: InboundMessage) => MessageEvent | null {
  const maxIds =
    options.maxIds !== undefined && options.maxIds > 0 ? Math.floor(options.maxIds) : 1024;
  // messageId -> the message as last seen. Map insertion order is the eviction order (oldest id first).
  const seen = new Map<string, InboundMessage>();

  return (message: InboundMessage): MessageEvent | null => {
    const previous = seen.get(message.messageId);

    if (previous === undefined) {
      seen.set(message.messageId, message);
      // A NEW id is the only thing that grows the map, so this is the one place the bound can be crossed.
      if (seen.size > maxIds) {
        const oldest = seen.keys().next().value;
        if (oldest !== undefined) seen.delete(oldest);
      }
      return { type: "message", message };
    }

    // Updating an existing key keeps its insertion position, which is what we want: recency is by
    // first-sighting, and a status move does not reset an id's place in the eviction queue.
    if (previous.statusCode !== message.statusCode) {
      seen.set(message.messageId, message);
      return {
        type: "delivery",
        message,
        previous: deliveryStateOf(previous.statusCode),
        current: deliveryStateOf(message.statusCode),
      };
    }

    if (!contentChanged(previous, message)) return null; // exact repeat — dropped

    seen.set(message.messageId, message);
    return { type: "update", message, previous };
  };
}

/** The three things a same-status re-push can change that a consumer would act on. Order-sensitive on purpose. */
function contentChanged(previous: InboundMessage, current: InboundMessage): boolean {
  if (previous.text !== current.text) return true;
  if (previous.reactions.length !== current.reactions.length) return true;
  if (previous.reactions.some((r, i) => r !== current.reactions[i])) return true;
  if (previous.attachments.length !== current.attachments.length) return true;
  return previous.attachments.some((a, i) => a.mediaId !== current.attachments[i]?.mediaId);
}
