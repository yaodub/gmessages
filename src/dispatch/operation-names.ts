// Names for the action numbers, each describing what this library watched the action do.
//
// An action nobody here has exercised gets NO name, and `operations.ts`'s `ACTION_<n>` stands. Naming one
// from a guess is how an unfounded meaning enters the API.

import { OPERATIONS, type Direction, type Operation } from "../protocol/operations.js";
import { ServerEventUnionSchema } from "../protocol/gen/bugle_pb.js";

/** What earned a name. Recorded per entry so a reader can weigh it rather than trust the label. */
export type NameEvidence =
  /** this library issued it and READ BACK the change, or read back real data. The strongest kind here. */
  | "live"
  /** A capture of Google's client shows the request, and this library built the same bytes. */
  | "capture"
  /** The request or response carries a RECOVERED accessor name that states the purpose. */
  | "recovered";

interface ObservedName {
  readonly action: number;
  /** Present only to split a reused action number (33 is both READ and WRITE). Absent matches any. */
  readonly direction?: Direction;
  readonly name: string;
  readonly evidence: readonly NameEvidence[];
  /** What was actually observed. One line, concrete. */
  readonly because: string;
}

const OBSERVED: readonly ObservedName[] = [
  { action: 1, name: "LIST_CONVERSATIONS", evidence: ["live"],
    because: "returned 40 real conversations, and field 4 selects inbox or archive" },
  { action: 2, name: "LIST_MESSAGES", evidence: ["live"],
    because: "returned the messages of the conversation id it was given, paged by a cursor at field 5" },
  { action: 3, name: "SEND_MESSAGE", evidence: ["live", "recovered"],
    because: "text appeared in the thread; the request's own accessors are `conversationId` and `content`" },
  { action: 6, name: "LIST_CONTACTS", evidence: ["live"],
    because: "returned contact records" },
  { action: 9, name: "GET_OR_CREATE_CONVERSATION", evidence: ["capture"],
    because: "captured starting a thread with a number that had none; carries the recipient in E.164" },
  { action: 10, name: "MARK_READ", evidence: ["live"],
    because: "the conversation's unread count went 1 -> 0 and nothing else changed" },
  { action: 12, name: "SET_TYPING", evidence: ["live", "capture"],
    because: "carries a conversation id and a bool, is accepted, and answers nothing — outbound, not a query" },
  { action: 15, name: "UPDATE_CONVERSATION", evidence: ["live", "recovered"],
    because: "moved a thread between folders and blocked one; field 3's accessor is `conversationId`" },
  { action: 16, name: "SUBSCRIBE", evidence: ["live"],
    because: "pushes begin arriving after it and not before" },
  { action: 21, name: "GET_CONVERSATION_TYPE", evidence: ["live", "recovered"],
    because: "returned a response whose recovered accessors are `conversationId` and `type`" },
  { action: 22, name: "NOTIFY_ACTIVITY", evidence: ["capture"],
    because: "a two-byte outbound enum captured while the client was in use; Google sends it with no response parser, so whether a reply ever comes is unmeasured" },
  { action: 23, name: "DELETE_MESSAGE", evidence: ["live"],
    because: "the message it named was gone from the thread on read-back" },
  { action: 28, name: "LIST_TOP_CONTACTS", evidence: ["live"],
    because: "returned contacts, and its one field is the count it returns" },
  { action: 29, name: "GET_CONTACT_THUMBNAILS", evidence: ["capture"],
    because: "one opaque contact id per request, captured while a contact list rendered" },
  { action: 36, name: "GET_FULL_SIZE_MEDIA", evidence: ["capture"],
    because: "captured on opening an image full-screen; carries a message id and a second id" },
  { action: 37, name: "GET_PARTICIPANT_THUMBNAILS", evidence: ["capture", "recovered"],
    because: "the request's own accessor is `participantInternalId`, repeated" },
  { action: 38, name: "SEND_REACTION", evidence: ["live"],
    because: "an emoji appeared on a message and a second call removed it" },
  { action: 43, name: "GET_CONVERSATION", evidence: ["live", "recovered"],
    because: "returned one Conversation for the id given; the request's accessor is `conversationId`" },
];

/**
 * Actions this library has NOT exercised, and therefore does not name.
 *
 * Several have derived request shapes sitting ready (`operations.ts` records a `requestCtor`), which is
 * exactly why the distinction is worth keeping: having the shape is not knowing the purpose. Action 31 is
 * the sharpest case — this library has issued it live and received `true`; Google's client reads that
 * boolean as its default-SMS-app capability (`the bundle, L58638-58650`), which is what
 * `isDefaultSmsApp` in `api/reads.ts` exposes, but no live run here has watched the flag flip, so the
 * action itself keeps its number.
 */
export const UNNAMED_BUT_EXERCISED: readonly number[] = [31, 32, 53];

/**
 * Actions Google issues with NO response parser, so no waiter is registered and the POST's ack is the
 * completion (`b.Xd ? a.mM(…) : _.E({…})`, `the bundle, L57683-57704`; the same six are the "expected" set its
 * inbound router drops replies for, `U5a`, `the bundle, L57597`). A reply
 * MAY still arrive — MARK_READ (10) was measured answering zero bytes live — and is
 * dropped as unmatched. `issueOneWay` is the path for these.
 */
export const FIRE_AND_FORGET_ACTIONS: readonly number[] = [10, 12, 17, 22, 25, 27];

/**
 * Actions whose wire effect is OUTWARD-VISIBLE even though Google's table labels them READ.
 *
 * Direction alone gets these wrong: a call that answers nothing is a notification, not a query, and
 * action 12 is how a client announces it is typing — which the other party sees. The library does not
 * act on this fact (it sends whatever it is told); a policy layer deciding which calls need a human's
 * approval does, so the fact is exported as data with its evidence stated per entry.
 */
export interface OutwardVisibleFact {
  readonly action: number;
  /** `observed` = this library exercised it and watched the effect. `inferred` = shape heuristic only. */
  readonly confidence: "observed" | "inferred";
  /** What was actually seen, or what the inference rests on. One line, concrete. */
  readonly because: string;
}

/**
 * The gating seam, as data: actions a policy layer should treat as outward-visible despite Google's
 * READ label, each with its evidence. See {@link OutwardVisibleFact} for why direction alone gets
 * these wrong.
 */
export const OUTBOUND_DESPITE_READ_LABEL: readonly OutwardVisibleFact[] = [
  {
    action: 12, // SET_TYPING
    confidence: "observed",
    because: "issued live: accepted, answers nothing, and the other party is shown a typing indicator",
  },
  {
    action: 27,
    confidence: "inferred",
    because:
      "labelled READ with no recovered response codec, the shape a notification has — but it was " +
      "never exercised here, and a read whose response codec was simply not recovered looks the same",
  },
];

/**
 * The inbound push cases, DERIVED from `ServerEventUnion`'s oneof.
 *
 * These names were recovered from the bundle's own accessors, so unlike the action numbers there is a
 * source to read. Built from the schema at runtime rather than transcribed, so it cannot drift from it.
 */
export const PUSH_NAMES: ReadonlyMap<number, string> = new Map(
  ServerEventUnionSchema.fields
    .filter((f) => f.oneof !== undefined)
    .map((f) => [f.number, f.name.replace(/_$/, "").replace(/([a-z0-9])([A-Z])/g, "$1_$2").toUpperCase()]),
);

/** this library's name for an operation, or null where this library has not established what it does. */
export function operationName(op: Operation): string | null {
  const hit = OBSERVED.find(
    (e) => e.action === op.action && (e.direction === undefined || e.direction === op.direction),
  );
  return hit?.name ?? null;
}

/** The evidence behind a name, for anyone weighing it. Null when the operation has no name. */
export function nameEvidence(name: string): { evidence: readonly NameEvidence[]; because: string } | null {
  const hit = OBSERVED.find((e) => e.name === name);
  return hit ? { evidence: hit.evidence, because: hit.because } : null;
}

/** An operation with this library's name and evidence status attached — what the dispatcher is handed. */
export interface NamedOperation extends Operation {
  /** this library's own name, or null where nothing was observed. */
  readonly semantic: string | null;
  /** `observed` when this library watched it work, `placeholder` when neither the wire nor this library named it. */
  readonly via: "observed" | "placeholder";
}

/** OPERATIONS with this library's names attached. Preserves order and the honest placeholders. */
export const NAMED_OPERATIONS: readonly NamedOperation[] = OPERATIONS.map((op) => {
  const semantic = operationName(op);
  return { ...op, semantic, via: semantic ? "observed" : "placeholder" };
});

/**
 * Look an operation up by name. Throws on an unknown one: a caller asking for an operation this library has not
 * established is a bug, not a runtime condition to swallow.
 */
export function operationByName(name: string): NamedOperation {
  const hit = NAMED_OPERATIONS.find((op) => op.semantic === name);
  if (!hit) throw new Error(`no operation named ${name} — this library names only what it has observed`);
  return hit;
}

/**
 * Look an operation up by ACTION NUMBER, for the ones this library has exercised without establishing a meaning.
 *
 * Deliberately separate from `operationByName`. A caller reaching for this is saying: the action is known, and its name is not. That
 * is a different and more honest claim than passing a
 * name that was borrowed from somewhere.
 */
export function operationByAction(action: number, direction?: Direction): NamedOperation {
  const hit = NAMED_OPERATIONS.find(
    (op) => op.action === action && (direction === undefined || op.direction === direction),
  );
  if (!hit) throw new Error(`no operation with action ${action}`);
  return hit;
}

/** How many actions carry a name earned from observed behaviour, rather than only an action number. */
export const OBSERVED_COUNT = NAMED_OPERATIONS.filter((op) => op.via === "observed").length;
