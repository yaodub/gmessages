// Wires the layers into a live client and hands back what a caller acts through.
//
// Not a program: no argument parsing, no configuration file, no environment variable and no send gate. The
// caller supplies endpoints and a session, and everything it can then do is a function it calls. Policy
// belongs to the layer above; see docs/AGENTS.md.

import { fromBinary } from "@bufbuild/protobuf";
import { pbliteParse } from "../codec/pblite.js";
import { readRefreshKey } from "../crypto/keys.js";
import { createPayloadCrypto, type PayloadCrypto } from "../crypto/payload-keys.js";
import { CorrelationRegistry } from "../dispatch/correlation.js";
import { createDispatcher, type InboundEvent, type InboundEnvelope } from "../dispatch/dispatch.js";
import { OperationDispatcher } from "../dispatch/operation-dispatch.js";
import { buildGetUpdatesPlaintext, buildSubscribeRequest } from "../dispatch/subscribe.js";
import {
  M_oAaSchema,
  ServerEventUnionSchema,
  TachyonEnvelopeSchema,
} from "../protocol/gen/bugle_pb.js";
import { createSessionAdapter } from "../session/adapter.js";
import {
  createAuthHeader,
  type UnaryResponse,
} from "../session/transport.js";
import {
  buildReceiveRequest,
  createRegisterRefreshBuilder,
  decodeAuthToken,
  parseConfigIdentity,
  parseRefreshResponse,
} from "../session/codecs.js";
import { SessionStore } from "../session/persist.js";
import { Session, type DeathReason, type RotationEvent } from "../session/session.js";
import type { MediaDeps } from "../api/media.js";
import { deriveSendMessageUrl, EndpointError, type Endpoints } from "./endpoints.js";

/** A decoded event off the read stream. Pushes and correlated responses both arrive here. */
export type ClientEvent = InboundEvent<InboundEnvelope, ServerEventUnion_Event>;
/** The push oneof a `ClientEvent` update carries — `ServerEventUnion.event`, straight off the schema. */
export type ServerEventUnion_Event = ReturnType<typeof readUpdate>;

/** The relay's inbound envelope, decrypted. Field 5 is plaintext; field 8 is ciphertext. */
function createEnvelopeReader(cipher: PayloadCrypto): (raw: string) => Promise<InboundEnvelope> {
  return async (raw: string): Promise<InboundEnvelope> => {
    const envelope = pbliteParse(raw, TachyonEnvelopeSchema);
    const rpc = fromBinary(M_oAaSchema, envelope.message);
    const payload = rpc.f5.length === 0 && rpc.f8.length > 0 ? await cipher.decrypt(rpc.f8) : rpc.f5;
    return { requestId: rpc.f1, action: rpc.f4, payload };
  };
}

const readUpdate = (payload: Uint8Array) => fromBinary(ServerEventUnionSchema, payload).event;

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
  /** Injection seam for tests. Defaults to the real clock. */
  readonly clock?: {
    /** Milliseconds since epoch. */
    now: () => number;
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
    setTimeout: (fn: () => void, ms: number) => setTimeout(fn, ms),
    clearTimeout: (timer: unknown) => clearTimeout(timer as ReturnType<typeof setTimeout>),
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
      }),
      parseRefreshResponse,
      parseConfigIdentity,
      decodeAuthToken,
    },
  });

  const correlation = new CorrelationRegistry<InboundEnvelope>(() => now(), 30_000);
  const dispatcher = createDispatcher<InboundEnvelope, ServerEventUnion_Event>({
    readEnvelope: createEnvelopeReader(payload),
    readUpdate,
    correlator: correlation,
    emit: (event) => {
      try {
        options.onEvent?.(event);
      } catch {
        // See `onEvent`. One listener's failure must not stop the stream.
      }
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
    onDead: (reason) => settle(reason),
    ...(options.onRotation ? { onRotation: options.onRotation } : {}),
  });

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
  // A failure is swallowed: the session, the poll and the framing are all still working, and tearing them
  // down would destroy the evidence that says so.
  const sessionId = newId();
  try {
    const subscribeAuth = createAuthHeader({
      requestId: newId(),
      tachyonAuthToken: decodeAuthToken(await session.ensureFreshToken()),
    });
    const pairing2 = store.state.pairing;
    await adapter.httpTransport.callUnary({
      url: sendMessageUrl,
      kind: "relay",
      body: buildSubscribeRequest({
        auth: subscribeAuth,
        sessionId,
        ...(pairing2?.device ? { device: pairing2.device } : {}),
      }),
    });
  } catch {
    // Left to the caller to notice through `finished()` or an absence of pushes.
  }

  const auth = async () =>
    createAuthHeader({
      requestId: newId(),
      tachyonAuthToken: decodeAuthToken(await session.ensureFreshToken()),
    });

  const operations = new OperationDispatcher({
    auth,
    sessionId,
    newRequestId: newId,
    encrypt: (plaintext) => payload.encrypt(plaintext),
    register: async (requestId) => (await correlation.register(requestId)).payload,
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
          auth,
          device: () => store.state.pairing?.device,
          fetchImpl: options.fetchImpl,
        };

  const stop = async (): Promise<void> => {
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
    finished: () => finished,
    stop,
  };
}
