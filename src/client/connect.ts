// Wires the layers into a live client and hands back what a caller acts through.
//
// Not a program: no argument parsing, no configuration file, no environment variable and no send gate. The
// caller supplies endpoints and a session, and everything it can then do is a function it calls. Policy
// belongs to the layer above; see docs/AGENTS.md.

import { fromBinary } from "@bufbuild/protobuf";
import { BinaryReader, WireType } from "@bufbuild/protobuf/wire";
import { parseLossless, type JsonValue } from "../codec/json.js";
import { pbliteDecode } from "../codec/pblite.js";
import { readRefreshKey } from "../crypto/keys.js";
import { createPayloadCrypto, type PayloadCrypto } from "../crypto/payload-keys.js";
import { CorrelationRegistry } from "../dispatch/correlation.js";
import {
  createDispatcher,
  PUSH_ACTION,
  type InboundEvent,
  type InboundEnvelope,
} from "../dispatch/dispatch.js";
import { OperationDispatcher } from "../dispatch/operation-dispatch.js";
import { BUGLE_ROUTE_DATA_EVENT, buildSubscribeRequest } from "../dispatch/subscribe.js";
import {
  M_oAaSchema,
  ServerEventUnionSchema,
  TachyonEnvelopeSchema,
} from "../protocol/gen/bugle_pb.js";
import { createAckQueue } from "../session/acks.js";
import { createSessionAdapter } from "../session/adapter.js";
import {
  createAuthHeader,
  type UnaryResponse,
} from "../session/transport.js";
import {
  buildAckMessagesRequest,
  buildReceiveRequest,
  createRegisterRefreshBuilder,
  decodeAuthToken,
  parseConfigIdentity,
  parseRefreshResponse,
} from "../session/codecs.js";
import { SessionStore } from "../session/persist.js";
import { Session, type DeathReason, type RotationEvent } from "../session/session.js";
import type { MediaDeps } from "../api/media.js";
import {
  deriveAckMessagesUrl,
  deriveSendMessageUrl,
  EndpointError,
  type Endpoints,
} from "./endpoints.js";

/** The push oneof a `ClientEvent` update carries — `ServerEventUnion.event`, straight off the schema. */
export type ServerEventUnion_Event = ReturnType<typeof readUpdate>;

/**
 * Field 11 of an inbound block, decrypted: the relay saying which account this session now belongs to.
 *
 * This library's own reading as of the 2026-12-18 build. Google's client read the field up to its
 * 2026-09-18 build and no longer does (the push handler at `the bundle, L59287-59437` reads fields 5 and 8
 * only), so nothing in the pinned bundle says whether the relay still sends one.
 */
export interface AccountNotice {
  /** The address the notice names, or `""` when it carries none. */
  readonly email: string;
}

/**
 * The inbound envelope as this client reads it: every `InboundEnvelope` field the reader can populate
 * (the outer slots the ack queue, the cursor and the session-control signals key on; the inner
 * multi-block and preemption flags), plus the decrypted field-11 notice when a block carried one.
 */
export interface ClientEnvelope extends InboundEnvelope {
  /** Field 11, decrypted. Present only on a block that carried one; see `AccountNotice`. */
  readonly accountNotice?: AccountNotice;
}

/**
 * A decoded event off the read stream. Pushes and correlated responses both arrive here, and so do the
 * signals the stream carries beside them. `account-notice` is emitted BEFORE, and instead of, the
 * block's own push/response unless the action is 1. That is where Google's client stopped while it read
 * field 11 (through its 2026-09-18 build); see {@link AccountNotice}.
 * `subscribe-failed` is also observable as `Client.subscribed` resolving false.
 */
export type ClientEvent =
  | InboundEvent<ClientEnvelope, ServerEventUnion_Event>
  /**
   * A block on bugle route 14, the pair route. `revoked` is the one case Google's client acts on — the
   * phone withdrew this pairing — and the session is terminated `unpaired` right after this is delivered.
   * Any other pair event is passed through with its raw message bytes in `envelope.payload`.
   */
  | { readonly kind: "pair-event"; readonly envelope: ClientEnvelope; readonly revoked: boolean };

/** Route 14 on the outer envelope: a pair event, not a data event (`the bundle, L59432`). */
const BUGLE_ROUTE_PAIR_EVENT = 14;

/** A route that is neither the data route nor the pair route: a block Google's client does not read. */
function isOtherRoute(route: number | undefined): boolean {
  return route !== undefined && route !== BUGLE_ROUTE_DATA_EVENT && route !== BUGLE_ROUTE_PAIR_EVENT;
}

/** Actions whose payload travels in the clear at field 5: the GAIA pairing handshake (`the bundle, L59311`). */
const PLAINTEXT_ACTIONS: ReadonlySet<number> = new Set([44, 45, 47]);

/**
 * The one action a field-11 notice does not pre-empt. `c !== 1` was the gate in the push handler of
 * Google's 2026-09-18 build; the 2026-12-18 handler (`the bundle, L59287-59437`) has no field-11 gate at
 * all, and this library keeps the older one.
 */
const ACTION_UNAFFECTED_BY_NOTICE = 1;

/** `UserAlertEvent.type` values the session acts on (`the bundle, L59378-59395`). */
const ALERT_BROWSER_ACTIVE = 2;
const ALERT_PREEMPTED = 1;
const ALERT_INACTIVE_TIMEOUT = 7;
const ALERT_LACK_OF_ACTIVITY = 8;

/** A timeout alert inside this window of the session's start is ignored (`3E4`, `the bundle, L59392`). */
const RECENT_SESSION_MS = 30_000;

/**
 * The session identity as the relay sees it: the id requests go out under, and whether the relay has
 * confirmed this client as the active one. A BROWSER_ACTIVE alert does both at once, and may carry a new
 * id.
 */
interface ActiveSession {
  id(): string;
  confirmed(): boolean;
  /** A BROWSER_ACTIVE alert: confirm, and adopt the id it carries when it carries one. */
  confirm(idFromAlert: string): void;
}

function createActiveSession(initialId: string): ActiveSession {
  let state: { readonly status: "unconfirmed" | "active"; readonly id: string } = {
    status: "unconfirmed",
    id: initialId,
  };
  return {
    id: () => state.id,
    confirmed: () => state.status === "active",
    confirm(idFromAlert) {
      state = { status: "active", id: idFromAlert !== "" ? idFromAlert : state.id };
    },
  };
}

/** The outer envelope's slots this client reads, beside the inner message at field 12. */
interface OuterEnvelope {
  readonly messageId?: string;
  readonly route?: number;
  readonly timestampMicros?: bigint;
  readonly ackClass?: number;
  readonly message: Uint8Array;
}

function readInt64Slot(raw: JsonValue | undefined): bigint | undefined {
  if (typeof raw === "bigint") return raw;
  if (typeof raw === "number") return Number.isInteger(raw) ? BigInt(raw) : undefined;
  if (typeof raw === "string" && /^-?\d+$/.test(raw)) return BigInt(raw);
  return undefined;
}

function readIntSlot(raw: JsonValue | undefined): number | undefined {
  return typeof raw === "number" && Number.isInteger(raw) ? raw : undefined;
}

/**
 * The outer `TachyonEnvelope` (`_.eB`). The generated schema names only field 12, so the scalar slots
 * are read straight off the pblite array: 1 message id (`_.cB(b)`, `the bundle, L40527`), 2 route
 * (`_.Po(b, 2)`, `the bundle, L59290`), 3 int64 timestamp (`_.Qq(y, 3)`, `the bundle, L40701`), 5 ack class
 * (`_.Po(a, 5)`, `the bundle, L40819`). Field 3 may arrive as a number, a bigint or a decimal string.
 */
function readOuterEnvelope(raw: string): OuterEnvelope {
  const slots = parseLossless(raw);
  if (!Array.isArray(slots)) throw new Error("envelope: block is not a pblite array");
  const envelope = pbliteDecode(slots, TachyonEnvelopeSchema);
  const messageId = typeof slots[0] === "string" ? slots[0] : undefined;
  const route = readIntSlot(slots[1]);
  const timestampMicros = readInt64Slot(slots[2]);
  const ackClass = readIntSlot(slots[4]);
  return {
    ...(messageId !== undefined ? { messageId } : {}),
    ...(route !== undefined ? { route } : {}),
    ...(timestampMicros !== undefined ? { timestampMicros } : {}),
    ...(ackClass !== undefined ? { ackClass } : {}),
    message: envelope.message,
  };
}

/** Whether plaintext at field 5 is an `UpdateEvents` case 14 (unpaired): the one push sent in the clear. */
function isUnpairedUpdate(plaintext: Uint8Array): boolean {
  try {
    return fromBinary(ServerEventUnionSchema, plaintext).event.case === "unpaired";
  } catch {
    return false;
  }
}

/**
 * Field 11's plaintext: a oneof over fields 1 and 2, and the notice is member 2, `{1: string email}`.
 * Read that way by the notice handler of Google's 2026-09-18 build, which decrypted field 11, took oneof
 * member 2 and read its field 1. The 2026-12-18 build has no such reader, so this shape rests on the older
 * build alone; the envelope descriptor still declares the slot (`RGa`, `the bundle, L22036`).
 */
function readAccountNotice(plaintext: Uint8Array): AccountNotice {
  let email = "";
  const outer = new BinaryReader(plaintext);
  while (outer.pos < outer.len) {
    const [field, wireType] = outer.tag();
    if (field === 2 && wireType === WireType.LengthDelimited) {
      const inner = new BinaryReader(outer.bytes());
      while (inner.pos < inner.len) {
        const [innerField, innerWire] = inner.tag();
        if (innerField === 1 && innerWire === WireType.LengthDelimited) email = inner.string();
        else inner.skip(innerWire, innerField);
      }
    } else {
      outer.skip(wireType, field);
    }
  }
  return { email };
}

/** `UserAlertEvent` is `[0, 1, _.At]` (`the bundle, L22593`): the alert type is the enum at field 2. */
function readUserAlertType(payload: Uint8Array): number | undefined {
  let type: number | undefined;
  const reader = new BinaryReader(payload);
  while (reader.pos < reader.len) {
    const [field, wireType] = reader.tag();
    if (field === 2 && wireType === WireType.Varint) type = reader.int32();
    else reader.skip(wireType, field);
  }
  return type;
}

/**
 * A pair-route message revokes the pairing when its oneof member 5 is set: `_.Ls(c, Gbb, 5, Hbb)`
 * then "Revoke pairing" (`the bundle, L59432-59434`; the group `Hbb` and descriptor `Ibb` at `the bundle, L59202-59207`).
 */
function pairEventRevoked(message: Uint8Array): boolean {
  const reader = new BinaryReader(message);
  while (reader.pos < reader.len) {
    const [field, wireType] = reader.tag();
    if (field === 5 && wireType === WireType.LengthDelimited) return true;
    reader.skip(wireType, field);
  }
  return false;
}

/** What the reader reports for every block, before the inner message is even parsed. */
interface EnvelopeHooks {
  /**
   * Every outer envelope, decodable or not. Google acks and advances its cursor off this same stream
   * (`Kl`, `the bundle, L40527`, `40701`), before any inner parse or decrypt, so a block that will not decode
   * is still acknowledged and still moves the cursor.
   */
  readonly onOuter: (outer: OuterEnvelope) => void;
}

/**
 * The relay's inbound envelope, decrypted.
 *
 * Which slot carries the payload is decided by ACTION, not by which slot is non-empty (`the bundle, L59311-59331`):
 * field 5 is plaintext only for actions 44/45/47, and for a push whose field 5
 * decodes to the unpaired case (the keys are gone, so it must be in the clear). Every other block carries
 * its payload encrypted at field 8 and must arrive with field 5 EMPTY. Google's handler logs an error and
 * returns on one that does not (`the bundle, L59316-59319`), before it decrypts anything, so such a block is
 * never processed. This reader throws for it, which the dispatcher reports as `undecodable` at stage
 * `envelope`: the event a failed decrypt already produces, and Google's handler stops at the same point
 * for both. The outer envelope was acked and the cursor moved before this reader ran.
 *
 * Field 11 is checked first, and that order is this library's own: a block carrying one is an
 * account-switch notice, and its own payload is not read unless the action is 1. Google's 2026-12-18
 * handler does not read field 11; see {@link AccountNotice}.
 */
function createEnvelopeReader(
  cipher: PayloadCrypto,
  hooks: EnvelopeHooks,
): (raw: string) => Promise<ClientEnvelope> {
  return async (raw: string): Promise<ClientEnvelope> => {
    const outer = readOuterEnvelope(raw);
    hooks.onOuter(outer);
    const outerSlots = {
      ...(outer.messageId !== undefined ? { messageId: outer.messageId } : {}),
      ...(outer.route !== undefined ? { route: outer.route } : {}),
      ...(outer.timestampMicros !== undefined ? { timestampMicros: outer.timestampMicros } : {}),
      ...(outer.ackClass !== undefined ? { ackClass: outer.ackClass } : {}),
    };

    // A pair-route message is not an `RPCMessageData` at all (`Ibb`, `the bundle, L59203`); it is carried whole
    // in `payload` for the emit wrapper to classify, under no action and no request id.
    if (outer.route === BUGLE_ROUTE_PAIR_EVENT) {
      return { ...outerSlots, requestId: "", action: 0, payload: outer.message };
    }
    // Only a data-route block is an `RPCMessageData`. Google's handler reads one when the route is 19, tests
    // a route-14 block for a revoke, and does nothing with any other (`the bundle, L59290` and `L59431-59435`).
    // A block on another route is therefore carried through unparsed and dropped by the emit wrapper: parsing
    // it as `RPCMessageData` is what produced an `undecodable` in the backlog right after a pairing (measured
    // 2026-12-22, "illegal tag"). A block with NO route is still read as data, which is this library's own
    // leniency: every block seen live carries one.
    if (isOtherRoute(outer.route)) {
      return { ...outerSlots, requestId: "", action: 0, payload: outer.message };
    }

    const rpc = fromBinary(M_oAaSchema, outer.message);
    const base: ClientEnvelope = {
      ...outerSlots,
      requestId: rpc.f1,
      action: rpc.f4,
      payload: new Uint8Array(0),
      ...(rpc.f6 ? { finalBlock: true } : {}),
      ...(rpc.f7 !== 0 ? { blockIndex: rpc.f7 } : {}),
      ...(rpc.f9 ? { preempted: true } : {}),
    };

    let accountNotice: AccountNotice | undefined;
    if (rpc.f11.length > 0) {
      // The notice handler of Google's 2026-09-18 build logged a decrypt failure and its gate still returned
      // for every action but 1, so an undecodable notice is a notice with no address, not a block to
      // process. Kept as that build had it; the 2026-12-18 handler has no counterpart.
      try {
        accountNotice = readAccountNotice(await cipher.decrypt(rpc.f11));
      } catch {
        accountNotice = { email: "" };
      }
      if (rpc.f4 !== ACTION_UNAFFECTED_BY_NOTICE) return { ...base, accountNotice };
    }

    const plaintext =
      PLAINTEXT_ACTIONS.has(rpc.f4) ||
      (rpc.f4 === PUSH_ACTION && rpc.f5.length > 0 && isUnpairedUpdate(rpc.f5));
    // Unconditional in Google's handler (`the bundle, L59316-59319`): it returns here without decrypting
    // field 8, so the block settles no request and reaches no push arm.
    if (!plaintext && rpc.f5.length > 0) {
      throw new Error(
        `envelope: action ${rpc.f4} carries ${rpc.f5.length} bytes in the plaintext slot (field 5), which only ` +
          "the pairing actions and the unpaired push may use; the block is dropped",
      );
    }
    const payload = plaintext
      ? rpc.f5
      : rpc.f8.length > 0
        ? await cipher.decrypt(rpc.f8)
        : new Uint8Array(0);
    return { ...base, payload, ...(accountNotice !== undefined ? { accountNotice } : {}) };
  };
}

const readUpdate = (payload: Uint8Array) => fromBinary(ServerEventUnionSchema, payload).event;

function asError(cause: unknown): Error {
  return cause instanceof Error ? cause : new Error(String(cause));
}

/**
 * Everything {@link connect} needs. Persistence is a controlled blob, not a file the library owns: you
 * hand in the last serialized session (`session`) and receive the new one on every rotation
 * (`onSessionUpdate`), persisting it however your runtime allows. `nodeFileStore(path)` wires both to a
 * file for the common Node case; Lambda/edge/browser callers wire them to their own store.
 *
 * The stance is explicit wiring: no environment variables, no configuration file, no hidden defaults —
 * this is the protocol layer of a larger system (see the package readme), wired once by a composition
 * root. `endpoints` and `fetchImpl` are required with no safe default (the destination and the network
 * trust boundary); `session`/`onSessionUpdate` are optional (omit them for an in-memory-only session
 * that will not survive a restart). `clock`, `sleep`, `newId` default to the real clock, timer, and
 * `crypto.randomUUID`; the rest are observation hooks that no-op when omitted.
 */
export interface ConnectOptions {
  /**
   * Where the client sends everything, credentials included. Pass {@link GOOGLE_ENDPOINTS} for the real
   * service. No default, on principle: this is where the jar and token go, so naming it is a deliberate
   * act rather than an inherited one — and pointing elsewhere (a proxy, a capture rig) then stays an
   * ordinary argument, not an override of hidden state. See {@link Endpoints} for the trust boundary.
   */
  readonly endpoints: Endpoints;
  /**
   * The session as an opaque serialized blob — a `serializeSessionFile(...)` string, from wherever you
   * last stored it. Omit for a fresh session that must then be paired. The library treats it as a token
   * to hold and hand back; it does not parse it beyond loading, and never reads a file for it.
   */
  readonly session?: string;
  /**
   * Called with the new serialized blob every time durable state changes (cookie rotation, token
   * refresh, resume-cursor advance), debounced to the latest. Persist it however your runtime allows —
   * a file (see `nodeFileStore`), a KV store, memory. The library performs NO I/O of its own. Whatever
   * consumes this must be the SOLE writer of that slot, or two sessions clobber each other; a throwing
   * or rejecting callback leaves the session running on in-memory state.
   */
  readonly onSessionUpdate?: (session: string) => void | Promise<void>;
  /**
   * The fetch every request passes through. Required, no global default, and that is load-bearing: this
   * one function is both the audit seam — wrap it and you have a complete log of every URL the client
   * touches — and the trust boundary, since it sees the cookie jar and the token. A silent fallback to
   * global `fetch` would give back exactly the unaudited network path the library is designed to refuse.
   */
  readonly fetchImpl: typeof fetch;
  /**
   * The `X-Goog-Api-Key`. Optional in the type, but the real relay (`GOOGLE_ENDPOINTS`) answers HTTP 403
   * without it, so with those endpoints it is effectively required — pass {@link GOOGLE_WEB_API_KEY}. It
   * is the public web-client key, not a secret. Left optional because a custom `endpoints` target may not
   * want it.
   */
  readonly apiKey?: string;
  /**
   * Every decoded inbound event, pushes included.
   *
   * A client that cannot be heard through is not useful, so this is the primary way to observe traffic. A
   * listener that throws is swallowed: rejecting here would poison the frame chain and silence every later
   * event, which is a much worse failure than one bad handler.
   */
  readonly onEvent?: (event: ClientEvent) => void;
  /** Aborts the run. */
  readonly stopSignal?: AbortSignal;
  /** Injection seam for tests. Defaults to the real clock and real timers. */
  readonly clock?: {
    /** Milliseconds since epoch. */
    now: () => number;
    /** Timer source for the ack queue, sweep and rotation timers. Defaults to the global `setTimeout`. */
    setTimeout?: (fn: () => void, ms: number) => unknown;
    /** Cancels a timer `setTimeout` returned. Defaults to the global `clearTimeout`. */
    clearTimeout?: (timer: unknown) => void;
  };
  /** Injection seam for tests. Defaults to a real timer. */
  readonly sleep?: (ms: number) => Promise<void>;
  /** Request-id source. Defaults to `crypto.randomUUID`. */
  readonly newId?: () => string;
  /** Off-stack persistence failures (a rejecting `onSessionUpdate`). The client keeps running in memory. */
  readonly onSessionError?: (error: unknown) => void;
  /**
   * Cookie rotation outcomes.
   *
   * A session survives only as long as its cookies keep advancing, so this is the signal that says whether
   * that is happening. Rotation reschedules itself from the interval the server names; a run of no-effect
   * outcomes means the jar has stopped advancing and the session is dying, which `finished()` will then
   * report. Worth logging in anything long-running.
   */
  readonly onRotation?: (event: RotationEvent) => void;
  /**
   * Delivery acks, on by default. Every inbound block's relay message id is acknowledged in batches
   * (`Messaging/AckMessages`) the way Google's client does it; without them the relay redelivers each
   * block on the next poll. An ack is a transport receipt to the relay — it notifies no sender and marks
   * nothing read — so this is not an outward-visible act. `false` is for a strictly passive diagnostic.
   */
  readonly acks?: boolean;
  /** An `AckMessages` POST that failed after the transport's retries. Those ids are dropped. */
  readonly onAckError?: (error: unknown) => void;
  /**
   * Rebind the stream when no frame (heartbeats count) has arrived for this long. OFF by default:
   * Google's own threshold is page-injected and not in the bundle, so there is no value to copy. Set
   * one from a measured heartbeat cadence, with margin — too low and every quiet stretch becomes a
   * reconnect.
   */
  readonly silenceTimeoutMs?: number;
}

/**
 * A connected, receiving client. Not a method surface: every capability — reads, sends, reactions —
 * is a free function that takes `operations`, so what a caller can do is exactly what it imported.
 */
export interface Client {
  /** The dispatcher every `api/` function takes. Null is impossible; a client always has one. */
  readonly operations: OperationDispatcher;
  /** Media dependencies, or null when no `mediaUrl` was configured — absent, not merely refused. */
  readonly media: MediaDeps | null;
  /** The live session store, for callers that persist or inspect state alongside the stream. */
  readonly store: SessionStore;
  /**
   * Whether the subscribe that makes the relay push anything was accepted. Resolves once, false after a
   * `subscribe-failed` event: the stream is up but will carry only heartbeats.
   */
  readonly subscribed: Promise<boolean>;
  /** Resolves with why the stream died, or null on a clean stop. */
  finished(): Promise<DeathReason | null>;
  /** Tear down the stream, timers and store, then settle `finished()` with null. Idempotent. */
  stop(): Promise<void>;
}

/**
 * Open a session and start receiving.
 *
 * Throws before any network use if the session file carries no pairing, if the signing key cannot be read
 * unambiguously, or if the payload keys cannot be. Each of those would otherwise surface much later as an
 * authentication failure that says nothing about its cause.
 *
 * It also throws AFTER network use: a jar the relay refuses fails startup with `JarDeadError` rather
 * than resolving a client whose `finished()` reports `jar-dead`. The same condition therefore reaches a
 * caller two ways depending on when it happens, and a supervisor that classifies only the
 * {@link DeathReason} will retry a permanently dead session forever. Match `GmessagesError.code`.
 */
export async function connect(options: ConnectOptions): Promise<Client> {
  const now = options.clock?.now ?? (() => Date.now());
  const clock = {
    now,
    setTimeout:
      options.clock?.setTimeout ?? ((fn: () => void, ms: number) => setTimeout(fn, ms)),
    clearTimeout:
      options.clock?.clearTimeout ??
      ((timer: unknown) => clearTimeout(timer as ReturnType<typeof setTimeout>)),
  };
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const newId = options.newId ?? (() => crypto.randomUUID());

  const store = SessionStore.create({
    ...(options.session !== undefined ? { initial: options.session } : {}),
    // The blob sink. No I/O here — the caller persists. A rejecting update is reported, not thrown: the
    // session in memory is still usable, and killing the run over a persistence hiccup would lose a
    // working stream.
    onUpdate: (blob) => options.onSessionUpdate?.(blob),
    clock,
    ...(options.onSessionError ? { onError: options.onSessionError } : {}),
  });

  const pairing = store.state.pairing;
  if (pairing === null) {
    throw new EndpointError("the session carries no pairing, so there is no token to refresh — pair first");
  }

  // Both joins are fatal here, by name. A misread key produces requests the relay cannot read and pushes
  // that will not decrypt, and neither failure mentions a key when it happens.
  const signingKey = readRefreshKey(pairing.ecdsaRefreshKey).privateKey;
  const payload = await createPayloadCrypto(pairing);

  const sendMessageUrl = deriveSendMessageUrl(options.endpoints.receiveUrl);
  const ackMessagesUrl = deriveAckMessagesUrl(options.endpoints.receiveUrl);

  const adapter = createSessionAdapter({
    fetchImpl: options.fetchImpl,
    now: () => now(),
    sleep,
    store,
    endpoints: options.endpoints,
    ...(options.apiKey !== undefined ? { apiKey: options.apiKey } : {}),
    codecs: {
      buildReceiveRequest,
      buildRegisterRefresh: createRegisterRefreshBuilder({
        privateKey: signingKey,
        // Read per call, never captured: the token is replaced on every refresh, and a closure would sign
        // against one the store has already superseded.
        currentToken: () => decodeAuthToken(store.state.pairing?.tachyonToken ?? ""),
        // Absent on a session that predates it, and the refresh then carries none.
        deviceId: () => store.state.pairing?.signInDeviceId,
      }),
      parseRefreshResponse,
      parseConfigIdentity,
      decodeAuthToken,
    },
  });

  // The session is assigned below; everything that needs it at runtime reaches it through this ref so
  // nothing here closes over a binding before it exists.
  let sessionRef: Session | null = null;
  const liveSession = (): Session => {
    if (sessionRef === null) throw new EndpointError("the session is not open yet");
    return sessionRef;
  };

  /**
   * The header's own request id EQUALS the envelope's: Google mints it from the request's id
   * (`_.ZA(…, {requestId: h})` → `Uk({requestId})`, `the bundle, L61351-61355`, `40532-40536`).
   * A header-only call (ack, media) mints a fresh id and passes it here.
   */
  const authFor = async (requestId: string) =>
    createAuthHeader({
      requestId,
      tachyonAuthToken: decodeAuthToken(await liveSession().ensureFreshToken()),
    });

  const acksEnabled = options.acks ?? true;
  const acks = createAckQueue({
    send: async (ids) => {
      await adapter.httpTransport.callUnary({
        url: ackMessagesUrl,
        kind: "relay",
        body: buildAckMessagesRequest(await authFor(newId()), ids),
      });
    },
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
    sleep,
    ...(options.onAckError ? { onError: options.onAckError } : {}),
  });

  const sessionStartedAtMs = now();
  // The session identity as the relay sees it — one object with verbs, not two locals mutated from the
  // event path, so "which id" and "confirmed active" cannot drift apart. The id is minted here and
  // REPLACED by a BROWSER_ACTIVE alert (`the bundle, L59379-59382`); the same alert
  // is the confirmation (`bT`, `the bundle, L59380`), and field-9 preemption on a response is honoured only
  // after it (`d = a.bT`, `the bundle, L59449`, `59462`); a preemption alert only when stamped with this id
  // (`onPush`). Read through `active.id()` on every request, never captured.
  const active = createActiveSession(newId());
  /** The session id each in-flight request went out under, so a stale preemption is not acted on. */
  const requestSession = new Map<string, string>();

  const deliver = (event: ClientEvent): void => {
    try {
      options.onEvent?.(event);
    } catch {
      // See `onEvent`. One listener's failure must not stop the stream.
    }
  };

  const terminate = (reason: DeathReason): void => {
    acks.stop();
    void liveSession()
      .terminate(reason)
      .catch((error: unknown) => options.onSessionError?.(error));
  };

  const onPush = (event: Extract<ClientEvent, { kind: "push" }>): void => {
    const update = event.update;
    if (update.case === "unpaired") {
      // "Unpair G pairing" (`the bundle, L59421-59422`): the phone withdrew this pairing.
      terminate({ kind: "unpaired" });
      return;
    }
    if (update.case !== "userAlert") return;
    const alertType = readUserAlertType(update.value);
    if (alertType === ALERT_BROWSER_ACTIVE) {
      active.confirm(event.envelope.requestId);
      return;
    }
    // Every other alert counts only when it is stamped with this session's id. Google's client drops a push
    // carrying any other id before its alert switch, letting only a genuine BROWSER_ACTIVE through
    // (`the bundle, L59296`, `59333`). A restart on the same pairing shows why: the relay retires the old
    // session with a type-1 alert stamped with the OLD id and delivers it on the new session's stream.
    if (event.envelope.requestId !== active.id()) return;
    switch (alertType) {
      case ALERT_PREEMPTED:
      case ALERT_LACK_OF_ACTIVITY:
        terminate({ kind: "preempted", source: "alert", alertType });
        break;
      case ALERT_INACTIVE_TIMEOUT:
        // Ignored while the session is young (`the bundle, L59392`): the relay may still be settling which client
        // is active when a new one has just claimed the session.
        if (now() - sessionStartedAtMs >= RECENT_SESSION_MS) {
          terminate({ kind: "preempted", source: "alert", alertType });
        }
        break;
      default:
        break;
    }
  };

  const onResponse = (event: Extract<ClientEvent, { kind: "response" }>): void => {
    const envelope = event.envelope;
    if (
      envelope.preempted === true &&
      active.confirmed() &&
      requestSession.get(envelope.requestId) === active.id()
    ) {
      terminate({ kind: "preempted", source: "response" });
    }
  };

  const correlation = new CorrelationRegistry<ClientEnvelope>(() => now(), 600_000);
  const dispatcher = createDispatcher<ClientEnvelope, ServerEventUnion_Event>({
    readEnvelope: createEnvelopeReader(payload, {
      onOuter: (outer) => {
        if (acksEnabled && outer.messageId !== undefined) acks.enqueue(outer.messageId, outer.ackClass);
        // The cursor is the LATEST envelope's field 3, not the greatest (`Eh`, `the bundle, L40701`), kept as a
        // decimal string because the value exceeds 2^53. Persisted where Google only holds it in memory.
        if (outer.timestampMicros !== undefined && outer.timestampMicros > 0n) {
          store.setLastSeen(outer.timestampMicros.toString());
        }
      },
    }),
    readUpdate,
    correlator: {
      // A pair-route block has no request id, and a block carrying a field-11 notice is not processed
      // past the notice unless its action is 1 (see `ACTION_UNAFFECTED_BY_NOTICE`), so neither may settle
      // a waiter.
      settle: (requestId, envelope) =>
        envelope.route === BUGLE_ROUTE_PAIR_EVENT ||
        isOtherRoute(envelope.route) ||
        (envelope.accountNotice !== undefined && envelope.action !== ACTION_UNAFFECTED_BY_NOTICE)
          ? false
          : correlation.settle(requestId, envelope),
    },
    // Every session-control signal is read here, off the same events the caller sees, and nothing here
    // throws into the stream: a terminate is a request to the session, delivered off-stack.
    emit: (event) => {
      if (event.kind !== "push" && event.kind !== "response") {
        deliver(event);
        return;
      }
      const envelope = event.envelope;
      // Not this client's to read (see the envelope reader): nothing is delivered, as Google's handler
      // does nothing. The block was acked and the cursor moved when its outer envelope was read.
      if (isOtherRoute(envelope.route)) return;
      if (envelope.route === BUGLE_ROUTE_PAIR_EVENT) {
        const revoked = pairEventRevoked(envelope.payload);
        deliver({ kind: "pair-event", envelope, revoked });
        if (revoked) terminate({ kind: "unpaired" });
        return;
      }
      if (envelope.accountNotice !== undefined) {
        // `flag` is the constant true the notice handler of Google's 2026-09-18 build hardcoded for a
        // field-11 notice; only the case-15 push carries one on the wire, at its field 2. The 2026-12-18
        // push switch has no case-15 arm either (`the bundle, L59333-59423`).
        deliver({ kind: "account-notice", email: envelope.accountNotice.email, flag: true });
        if (envelope.action !== ACTION_UNAFFECTED_BY_NOTICE) return;
      }
      if (event.kind === "push") onPush(event);
      else onResponse(event);
      deliver(event);
    },
  });

  let settle: (reason: DeathReason | null) => void = () => {};
  const finished = new Promise<DeathReason | null>((resolve) => {
    settle = resolve;
  });

  const session = await Session.connect({
    transport: adapter.transport,
    store,
    rotator: adapter.rotator,
    clock,
    correlation,
    onFrame: dispatcher.onFrame,
    onDead: (reason) => {
      acks.stop();
      settle(reason);
    },
    ...(options.onRotation ? { onRotation: options.onRotation } : {}),
    ...(options.silenceTimeoutMs !== undefined ? { silenceTimeoutMs: options.silenceTimeoutMs } : {}),
  });
  sessionRef = session;

  // `stopSignal` is wired to the real teardown at the end of this function, once `stop` exists — it has
  // to tear down the session, not just settle `finished`.

  // Subscribe AFTER the long poll is open. Without it the relay pushes nothing and the stream carries
  // only heartbeats.
  //
  // Three things here are load-bearing and easy to undo by accident. The session id is NOT registered with
  // the correlator: the subscribe goes out under `requestId === sessionId` and every push repeats that id,
  // so a waiter on it would be settled by the first unrelated push. It goes through the one transport, so
  // `Set-Cookie` is absorbed by the single sink. And `destRegistrationIDs` is deliberately absent — a
  // registration id this client did not mint makes the relay answer 404.
  //
  // A failure does not tear anything down: the session, the poll and the framing are all still working,
  // and destroying them would destroy the evidence that says so. It is REPORTED — as a `subscribe-failed`
  // event and as `subscribed` resolving false — because "connected, heartbeats, no pushes" is otherwise
  // indistinguishable from a quiet account. Google sends GET_UPDATES once per connect and never again on
  // a rebind, so neither does this.
  let resolveSubscribed: (ok: boolean) => void = () => {};
  const subscribed = new Promise<boolean>((resolve) => {
    resolveSubscribed = resolve;
  });
  try {
    const pairing2 = store.state.pairing;
    await adapter.httpTransport.callUnary({
      url: sendMessageUrl,
      kind: "relay",
      body: buildSubscribeRequest({
        // The header's request id is the envelope's, and GET_UPDATES goes out under the session id
        // (`requestId: a.sessionId`, `the bundle, L59822`).
        auth: await authFor(active.id()),
        sessionId: active.id(),
        ...(pairing2?.device ? { device: pairing2.device } : {}),
      }),
    });
    resolveSubscribed(true);
  } catch (cause) {
    deliver({ kind: "subscribe-failed", cause: asError(cause) });
    resolveSubscribed(false);
  }

  const operations = new OperationDispatcher({
    auth: authFor,
    // A getter, not a value: the id is replaced by a BROWSER_ACTIVE alert, and every later request must
    // go out under the new one.
    sessionId: () => active.id(),
    newRequestId: newId,
    encrypt: (plaintext) => payload.encrypt(plaintext),
    register: async (requestId, registerOptions) => {
      requestSession.set(requestId, active.id());
      try {
        return (await correlation.register(requestId, registerOptions)).map((e) => e.payload);
      } finally {
        requestSession.delete(requestId);
      }
    },
    // Read per call from the store, like `auth`, so a session replaced mid-run is picked up.
    device: () => store.state.pairing?.device,
    destRegistrationId: () => store.state.pairing?.destRegistrationId,
    post: async (body) => {
      const response: UnaryResponse = await adapter.httpTransport.callUnary({
        url: sendMessageUrl,
        kind: "relay",
        body,
      });
      // The POST returns an ack only; the real response arrives correlated off the stream.
      return { ok: response.status >= 200 && response.status < 300, status: response.status };
    },
  });

  const media: MediaDeps | null =
    options.endpoints.mediaUrl === undefined
      ? null
      : {
          mediaUrl: options.endpoints.mediaUrl,
          auth: () => authFor(newId()),
          device: () => store.state.pairing?.device,
          fetchImpl: options.fetchImpl,
        };

  const stop = async (): Promise<void> => {
    // Acks first: nothing is sent after a stop begins, and the timer must not outlive the session.
    acks.stop();
    try {
      await session.stop();
      await dispatcher.idle();
    } finally {
      // Settle `finished` in a `finally`, so it settles even when `session.stop()` rejects (a failed
      // final flush). `Session.stop()` does not go through `onDead` — stopping is not dying — so without
      // this the promise stays pending forever, contradicting `finished`'s contract ("resolves with why
      // the stream died, or null on a clean stop") and hanging any caller that awaits it. A direct
      // `await client.stop()` still sees the flush rejection; `finished()` just no longer hangs on it.
      settle(null);
    }
  };

  // `stopSignal` promised to abort the run and only ever settled `finished`, leaving the long poll, the
  // rotator and the refresh timer running behind a caller who had been told the run was over. Wire it to
  // the real teardown. An ALREADY-aborted signal is handled the same way rather than merely settling,
  // since `Session.connect` above has already opened the stream by this point.
  // `stop()` rejects only if the final flush does, and a persistence failure is explicitly NOT fatal here
  // — `onSessionError` exists to say so. Unhandled, that rejection exits the process on Node >= 15 and
  // skips the `settle` inside `stop`, leaving `finished()` pending forever.
  const stopFromSignal = (): void => {
    void stop().catch((error: unknown) => {
      options.onSessionError?.(error);
      settle(null);
    });
  };
  if (options.stopSignal?.aborted === true) stopFromSignal();
  else options.stopSignal?.addEventListener("abort", stopFromSignal, { once: true });

  return {
    operations,
    media,
    store,
    subscribed,
    finished: () => finished,
    stop,
  };
}
