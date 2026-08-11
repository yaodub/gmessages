// Turn a server push into something an application can use: who sent what, in which thread, and what
// happened to it.

import type { Message } from "../protocol/gen/bugle_pb.js";
import type { ServerEventUnion } from "../protocol/gen/bugle_pb.js";

/**
 * The send-status codes, MEASURED by sending a text and watching the successive pushes for it.
 * `Message.f4` is an `M_Bza` whose field 2 is a code and field 5 the label Google's
 * own client renders, so the label is not invented here — the relay sends both.
 *
 *     5 "Sending"   in flight
 *     1 "SMS"       delivered over SMS
 *
 * Only the codes the relay NAMED are listed. It populates that label field only sometimes: 1 and 5 come
 * with strings, and every other code seen so far comes with none. So this map stays at two entries and
 * the rest are recorded as bare numbers in `SEEN_STATUS_CODES` — an unnamed code is still worth knowing
 * about, and a consumer needs to tell "never seen" from "seen, no name given".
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

/** The status observed on a message received from another party. Measured, not named by the relay. */
export const STATUS_INBOUND = 100;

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

/** What can be said about an outbound message's fate, given the thread it is in. */
export type DeliveryState =
  /** Still in flight. */
  | "sending"
  /** Handed off successfully. On SMS this is the END of the road — it does NOT mean delivered. */
  | "accepted"
  /** The recipient's device acknowledged receipt. RCS only. */
  | "delivered"
  /** The recipient's device reported it as read. RCS only. */
  | "read"
  /** A code this build has not established a meaning for. */
  | "unknown";

/**
 * Interpret an outbound status, and be honest about the ceiling.
 *
 * The `conversationType` argument is not decoration: **on an SMS thread there is no delivery signal at all**,
 * so an application that waits for one waits forever. Passing the type makes that answerable — `accepted` on
 * an SMS thread is a terminal state, and the same code on RCS is not.
 */
export function deliveryStateOf(statusCode: number, conversationType?: number): DeliveryState {
  if (statusCode === STATUS_SENDING) return "sending";
  const state: DeliveryState =
    statusCode === STATUS_RCS_DELIVERED
      ? "delivered"
      : statusCode === STATUS_RCS_DISPLAYED
        ? "read"
        : statusCode === STATUS_SMS_COMPLETE
          ? "accepted"
          : "unknown";
  // Honour `conversationType`, which the doc above promises is load-bearing and the body previously
  // ignored: SMS has no delivery signal, so a code that reads as `delivered`/`read` cannot mean that on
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
 * An attachment on an inbound message, with everything `downloadMedia` needs.
 *
 * The KEY comes off the wire here rather than being minted locally, which is the difference between
 * receiving media and sending it. A 32-byte key means the bytes are encrypted; an empty one means they are
 * not, which is a legitimate state (encryption is flag-gated in the client) rather than an error.
 *
 * `fileName` is advisory in both directions and useless as an identifier: the relay renamed a sent
 * `this library-probe.png` to `14525`, and an inbound photo arrived as `Attachment0`.
 */
export interface InboundAttachment {
  /**
   * The handle {@link downloadMedia} needs, and EMPTY until the media has been resolved.
   *
   * An attachment can arrive carrying a mime type and a size but no id and no key; both appear only
   * once `GET_FULL_SIZE_MEDIA` (action 36) has been issued for the message, and stay thereafter. So an
   * empty id means "not resolved yet", never "not fetchable" — a caller that reports failure here
   * reports a permanent problem where the remedy is one more request. That request is not implemented
   * in this build; {@link partId} is the other half of it.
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
    });
  }
  return out;
}

/** Reaction glyphs on a message: `Message.f19[].f1` is the same `M_DBa` a reaction request sends. */
function reactionsOf(message: Message): readonly string[] {
  return (message.f19 ?? []).map((r) => r.f1?.f1 ?? "").filter((e) => e !== "");
}

/** Decode one raw `Message` into an {@link InboundMessage}. `messagesOf` is the per-push wrapper. */
export function describeMessage(message: Message): InboundMessage {
  const status = message.f4;
  return {
    messageId: message.f1,
    conversationId: message.conversationId,
    participantId: message.f9,
    text: textOf(message),
    timestampMicros: BigInt(message.f5 ?? 0),
    statusCode: status?.f2 ?? 0,
    statusLabel: status?.f5 ? status.f5 : null,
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
    };

/**
 * Collapse the relay's redundant re-pushes into classified events.
 *
 * The same message arrives several times as its delivery status advances — three pushes for a send on
 * the traffic measured, and some carry the SAME status (see {@link messagesOf}). Feed each decoded
 * {@link InboundMessage} through the returned function: it answers a `message` event on first sighting,
 * a `delivery` event when a seen message's status moves, and `null` for an exact repeat — so a consumer
 * reacts to a new message ONCE and can ignore the churn.
 *
 * Stateful and BOUNDED: it remembers the last `maxIds` message ids and their status (default 1024),
 * evicting oldest-first, so a long-lived stream cannot grow without limit. Size `maxIds` against how
 * much history matters for your traffic — an id evicted and then re-pushed reads as a fresh `message`.
 *
 * Change is judged on the raw `statusCode`, so `sending → accepted` is one `delivery` event and two
 * identical `sending` pushes collapse to nothing. A re-push that changes ONLY reactions, with no status
 * move, reads as a duplicate; reaction updates are not surfaced through this path.
 */
export function createMessageTracker(
  options: { readonly maxIds?: number } = {},
): (message: InboundMessage) => MessageEvent | null {
  const maxIds =
    options.maxIds !== undefined && options.maxIds > 0 ? Math.floor(options.maxIds) : 1024;
  // messageId -> last statusCode seen. Map insertion order is the eviction order (oldest id first).
  const seen = new Map<string, number>();

  return (message: InboundMessage): MessageEvent | null => {
    const previousCode = seen.get(message.messageId);

    if (previousCode === undefined) {
      seen.set(message.messageId, message.statusCode);
      // A NEW id is the only thing that grows the map, so this is the one place the bound can be crossed.
      if (seen.size > maxIds) {
        const oldest = seen.keys().next().value;
        if (oldest !== undefined) seen.delete(oldest);
      }
      return { type: "message", message };
    }

    if (previousCode === message.statusCode) return null; // exact repeat — dropped

    // Updating an existing key keeps its insertion position, which is what we want: recency is by
    // first-sighting, and a status move does not reset an id's place in the eviction queue.
    seen.set(message.messageId, message.statusCode);
    return {
      type: "delivery",
      message,
      previous: deliveryStateOf(previousCode),
      current: deliveryStateOf(message.statusCode),
    };
  };
}
