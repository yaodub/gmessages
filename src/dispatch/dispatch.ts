import {
  BLOCK_BATCH_CLOSE,
  BLOCK_BATCH_OPEN,
  BLOCK_DATA,
  BLOCK_HEARTBEAT,
  classifyBlock,
  type BlockCase,
  type RawFrame,
  type StreamBlock,
} from "../codec/framing.js";

/** The one push action. Every other action on the stream is a response to a request this client sent. */
export const PUSH_ACTION = 16;

/**
 * What the dispatcher needs off an inbound envelope, and no more. Reading it is protocol and
 * crypto — the pblite envelope, its inner `RPCMessageData`, and the plaintext-versus-decrypt
 * choice — so it is supplied, never done here. A reader may return a wider object; it travels
 * through to the correlator and the event untouched.
 */
/**
 * The relay's inbound envelope, decrypted: routing id, action, and the payload bytes a `ClientEvent`
 * carries, plus the outer-envelope and `RPCMessageData` fields the ack, resume and multi-block paths
 * read. Every optional field is populated by the reader when the wire carries it; a reader that does
 * not know them leaves them absent and the envelope still dispatches.
 */
export interface InboundEnvelope {
  /** Routing id: the originating request id on a response, the session id on a push. */
  readonly requestId: string;
  readonly action: number;
  /** The decoded payload bytes, already decrypted if they arrived encrypted. */
  readonly payload: Uint8Array;
  /** Outer pblite envelope field 1: the relay's message id — what an ack names. */
  readonly messageId?: string;
  /** Outer field 2: the bugle route. 19 = data event, 14 = pair event. */
  readonly route?: number;
  /** Outer field 3, int64 microseconds: the resume-cursor source. */
  readonly timestampMicros?: bigint;
  /** Outer field 5: the ack class. 2 and 5 are never acked. */
  readonly ackClass?: number;
  /** RPCMessageData field 6: this is the final block of a multi-block reply. */
  readonly finalBlock?: boolean;
  /** RPCMessageData field 7: 1-based block index. */
  readonly blockIndex?: number;
  /** RPCMessageData field 9: the relay says this client is not the active one. */
  readonly preempted?: boolean;
}

/** A decoded `UpdateEvents` oneof. `case: undefined` means no member was set. */
export interface UpdateOneof {
  readonly case: string | undefined;
  readonly value?: unknown;
}

/** Where a frame stopped being readable. */
export type DecodeStage = "block" | "envelope" | "update";

/**
 * A decoded event off the read stream: a server push, a correlated response, or a frame that would not
 * decode. `ClientEvent` is this specialized to the concrete envelope and update types; it is what
 * `onEvent` receives.
 */
export type InboundEvent<Env extends InboundEnvelope, Update extends UpdateOneof> =
  /** A server push. `update.case` may be undefined: an undeclared case reads as an empty update. */
  | { readonly kind: "push"; readonly envelope: Env; readonly update: Update }
  /**
   * A response block for one of the requests. `matched` true means a pending request accepted it — whether
   * or not it was the block that completed the reply. False means nothing was waiting for it: an id this
   * client never sent, or one already completed. The relay redelivers, so that is expected traffic.
   */
  | { readonly kind: "response"; readonly envelope: Env; readonly matched: boolean }
  /** The SUBSCRIBE (action 16) request the connect layer issues failed; pushes will not arrive. */
  | { readonly kind: "subscribe-failed"; readonly cause: Error }
  /**
   * `RPCMessageData` field 11: a separately encrypted account-switch / migration notice carrying an
   * email and a flag, as Google's client read it until September 2026. Its current client no longer
   * reads the field. The connect layer still decrypts and emits it; nothing is dispatched beyond the
   * event.
   */
  | { readonly kind: "account-notice"; readonly email: string; readonly flag: boolean }
  | { readonly kind: "heartbeat" }
  | { readonly kind: "batch-open" }
  | { readonly kind: "batch-close" }
  /** Block case 6 or 7. No payload type for them survives compilation; the slot is passed as-is. */
  | { readonly kind: "unhandled"; readonly blockCase: BlockCase; readonly raw: string }
  /** The gRPC-web trailer, unparsed. Reconnect policy owns what its code means. */
  | { readonly kind: "status"; readonly raw: string }
  | {
      readonly kind: "undecodable";
      readonly stage: DecodeStage;
      readonly frame: RawFrame;
      readonly cause: Error;
    };

/**
 * The settle half of the registry. `CorrelationRegistry` satisfies it structurally. `settle` returns true
 * when a pending request accepted the block, complete or not — a multi-block reply settles once per block.
 */
export interface ResponseCorrelator<Env> {
  settle(requestId: string, value: Env): boolean;
}

export interface DispatchDeps<Env extends InboundEnvelope, Update extends UpdateOneof> {
  /** Block case 2's raw payload to an envelope. Async because decryption is. */
  readonly readEnvelope: (raw: string) => Env | Promise<Env>;
  /** A push payload to its `UpdateEvents` oneof. */
  readonly readUpdate: (payload: Uint8Array) => Update | Promise<Update>;
  readonly correlator: ResponseCorrelator<Env>;
  /** Receives every event, failures included. Must not throw: a rejection here would stop the stream. */
  readonly emit: (event: InboundEvent<Env, Update>) => void;
}

export interface EventDispatcher {
  /** Assignable straight to the `onFrame`. Returns immediately and never throws. */
  readonly onFrame: (frame: RawFrame) => void;
  /** Resolves once every frame handed over so far has been dispatched. */
  idle(): Promise<void>;
}

function asError(cause: unknown): Error {
  return cause instanceof Error ? cause : new Error(String(cause));
}

/**
 * Closes the loop from a framed block to a typed event: classify, decode, correlate by request id,
 * emit. Decode failures arrive as events rather than exceptions, so one malformed payload cannot
 * take the long poll down with it.
 */
export function createDispatcher<Env extends InboundEnvelope, Update extends UpdateOneof>(
  deps: DispatchDeps<Env, Update>,
): EventDispatcher {
  async function handle(frame: RawFrame): Promise<void> {
    if (frame.kind === "status") {
      deps.emit({ kind: "status", raw: frame.raw });
      return;
    }

    let block: StreamBlock;
    try {
      block = classifyBlock(frame.raw);
    } catch (cause) {
      deps.emit({ kind: "undecodable", stage: "block", frame, cause: asError(cause) });
      return;
    }

    switch (block.blockCase) {
      case BLOCK_DATA:
        break;
      case BLOCK_HEARTBEAT:
        deps.emit({ kind: "heartbeat" });
        return;
      case BLOCK_BATCH_OPEN:
        deps.emit({ kind: "batch-open" });
        return;
      case BLOCK_BATCH_CLOSE:
        deps.emit({ kind: "batch-close" });
        return;
      default:
        // Cases 4 and 5 above carry payloads Google never reads; 6 and 7 have no recoverable type
        // at all. Decoding anything here would be invention, not recovery.
        deps.emit({ kind: "unhandled", blockCase: block.blockCase, raw: block.raw });
        return;
    }

    let envelope: Env;
    try {
      envelope = await deps.readEnvelope(block.raw);
    } catch (cause) {
      deps.emit({ kind: "undecodable", stage: "envelope", frame, cause: asError(cause) });
      return;
    }

    if (envelope.action !== PUSH_ACTION) {
      const matched = deps.correlator.settle(envelope.requestId, envelope);
      deps.emit({ kind: "response", envelope, matched });
      return;
    }

    // Pushes are never correlated. Their routing id is the session id, which is also the request id
    // SUBSCRIBE goes out under, so settling here would hand a push to that caller.
    let update: Update;
    try {
      update = await deps.readUpdate(envelope.payload);
    } catch (cause) {
      deps.emit({ kind: "undecodable", stage: "update", frame, cause: asError(cause) });
      return;
    }

    deps.emit({ kind: "push", envelope, update });
  }

  let tail: Promise<void> = Promise.resolve();

  return {
    onFrame(frame: RawFrame): void {
      // One chain, not one promise per frame: the sink is synchronous and decoding is not, and
      // frames whose payloads decrypt at different speeds must still be emitted in arrival order.
      // The catch keeps the chain from being left rejected, which would silence every later frame;
      // `handle` itself never rejects, so it can only fire for a sink that threw.
      tail = tail.then(() => handle(frame)).catch(() => {});
    },
    idle(): Promise<void> {
      return tail;
    },
  };
}
