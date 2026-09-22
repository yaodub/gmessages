import { GmessagesError } from "../errors.js";

export type Clock = () => number;

export class CorrelationTimeoutError extends GmessagesError {
  constructor(
    readonly requestId: string,
    timeoutMs: number,
  ) {
    super(`request ${requestId} unanswered after ${timeoutMs}ms`);
    this.name = "CorrelationTimeoutError";
  }
}

/** Per-request switches for `register`. Absent means the registry's defaults. */
export interface RegisterOptions {
  /** Overrides the registry-wide deadline for this one request. */
  readonly timeoutMs?: number;
  /**
   * Order the blocks by `blockIndex` before resolving, rather than by arrival. Google does this for
   * actions 6, 21, 49 and 53 only (`Gx: !0`, `the bundle, L58224`, `58427`, `58264`, `58339`).
   */
  readonly resequence?: boolean;
}

/**
 * The two `RPCMessageData` fields the registry reads off a settled value to decide whether the reply is
 * complete. Their meaning is INFERRED from two confirmed uses in Google's client
 * (`the bundle, L57559`, `57543`): the correlator sets its stop count from field 7 only when field 6 is set,
 * and the resequencer emits blocks keyed by field 7 in ascending order starting at 1. Only one reading
 * satisfies both — field 6 = "this is the final block", field 7 = 1-based index.
 */
export interface ReplyBlockFields {
  readonly finalBlock?: boolean;
  readonly blockIndex?: number;
}

interface Pending<T> {
  readonly resolve: (value: T[]) => void;
  readonly reject: (reason: Error) => void;
  readonly deadline: number;
  readonly timeoutMs: number;
  readonly resequence: boolean;
  readonly blocks: T[];
}

/**
 * Read the block fields off whatever the correlator was handed. `T` is deliberately unconstrained — the
 * registry is also driven with plain strings in tests and by the pairing flow — so a value carrying no
 * block fields is a single-block reply, which is also the safety net that keeps an unexpected shape
 * from hanging a request.
 */
function blockFields(value: unknown): ReplyBlockFields {
  if (typeof value !== "object" || value === null) return {};
  const { finalBlock, blockIndex } = value as ReplyBlockFields;
  return {
    ...(typeof finalBlock === "boolean" ? { finalBlock } : {}),
    ...(typeof blockIndex === "number" ? { blockIndex } : {}),
  };
}

/**
 * Matches responses arriving on the shared long-poll stream to the requests that went out on
 * separate HTTP calls, by request id. Every entry leaves the map on exactly one terminal outcome:
 * completion, timeout, or stream death.
 *
 * A reply can span several blocks (confirmed in the bundle): each block is a complete
 * response message on its own, and the caller merges them. So `register` resolves with EVERY block of
 * the reply, in arrival order — or by `blockIndex` when `resequence` is set — once the block flagged
 * `finalBlock` has arrived.
 */
export class CorrelationRegistry<T> {
  private readonly pending = new Map<string, Pending<T>>();

  /**
   * `timeoutMs` is the per-request default. Google's is 600 000 ms (`XY` default `6E5`,
   * `the bundle, L57572`), which is what the connect layer passes; the constructor takes it as a parameter
   * so a test can drive the deadline without waiting ten minutes.
   */
  constructor(
    private readonly clock: Clock,
    private readonly timeoutMs: number = 600_000,
  ) {}

  /** In-flight count. Zero after every terminal outcome is the invariant the tests hold. */
  get size(): number {
    return this.pending.size;
  }

  /** Park a request until every block of its reply has arrived. */
  register(requestId: string, options: RegisterOptions = {}): Promise<T[]> {
    if (this.pending.has(requestId)) {
      throw new Error(`request id ${requestId} is already in flight`);
    }
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    return new Promise<T[]>((resolve, reject) => {
      this.pending.set(requestId, {
        resolve,
        reject,
        deadline: this.clock() + timeoutMs,
        timeoutMs,
        resequence: options.resequence ?? false,
        blocks: [],
      });
    });
  }

  /**
   * Hand an inbound block to its waiting request. True means a pending request accepted it, whether or
   * not it completed the reply. False means no such request is pending: an id this never sent, or one
   * already completed. The relay redelivers unacknowledged events, so both are expected traffic, never
   * an error.
   *
   * Completion: the block carries `finalBlock`, or it carries no positive `blockIndex` — a reply that
   * never says it is multi-block is taken as single-block on the spot rather than waited on until the
   * deadline. "Unset" is tested as "not positive" because proto3 cannot tell an absent field from a
   * false/zero one, and a reader that copies field 6/7 defaults must not hang an ordinary reply.
   */
  settle(requestId: string, value: T): boolean {
    const entry = this.pending.get(requestId);
    if (!entry) return false;
    entry.blocks.push(value);
    const { finalBlock, blockIndex } = blockFields(value);
    const complete = finalBlock === true || (blockIndex ?? 0) <= 0;
    if (!complete) return true;
    this.pending.delete(requestId);
    entry.resolve(entry.resequence ? resequenced(entry.blocks) : entry.blocks);
    return true;
  }

  /** Reject every request whose deadline has passed. Returns the expired ids. */
  expireOverdue(): string[] {
    const now = this.clock();
    const expired: string[] = [];
    for (const [id, entry] of this.pending) {
      if (now >= entry.deadline) {
        this.pending.delete(id);
        entry.reject(new CorrelationTimeoutError(id, entry.timeoutMs));
        expired.push(id);
      }
    }
    return expired;
  }

  /** The stream died: reject everything in flight with the caller's reason. Returns the count. */
  failAll(reason: Error): number {
    const entries = [...this.pending.values()];
    this.pending.clear();
    for (const entry of entries) entry.reject(reason);
    return entries.length;
  }
}

/**
 * Google's `Q5a` (`the bundle, L57543`): blocks keyed by their 1-based index, emitted in ascending order. A
 * stable sort by index does the same for a complete set; a block with no index sorts first, as 0.
 */
function resequenced<T>(blocks: readonly T[]): T[] {
  return blocks
    .map((block, arrival) => ({ block, arrival, index: blockFields(block).blockIndex ?? 0 }))
    .sort((a, b) => a.index - b.index || a.arrival - b.arrival)
    .map((entry) => entry.block);
}
