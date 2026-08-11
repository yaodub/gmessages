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

interface Pending<T> {
  readonly resolve: (value: T) => void;
  readonly reject: (reason: Error) => void;
  readonly deadline: number;
}

/**
 * Matches responses arriving on the shared long-poll stream to the requests that went out on
 * separate HTTP calls, by request id. Every entry leaves the map on exactly one terminal outcome:
 * settle, timeout, or stream death.
 */
export class CorrelationRegistry<T> {
  private readonly pending = new Map<string, Pending<T>>();

  constructor(
    private readonly clock: Clock,
    private readonly timeoutMs: number,
  ) {}

  /** In-flight count. Zero after every terminal outcome is the invariant the tests hold. */
  get size(): number {
    return this.pending.size;
  }

  /** Park a request until its response block arrives. */
  register(requestId: string): Promise<T> {
    if (this.pending.has(requestId)) {
      throw new Error(`request id ${requestId} is already in flight`);
    }
    return new Promise<T>((resolve, reject) => {
      this.pending.set(requestId, { resolve, reject, deadline: this.clock() + this.timeoutMs });
    });
  }

  /**
   * Match an inbound block to its waiting request. False means no such request is pending: an id
   * this never sent, or one already settled. The relay redelivers unacknowledged events, so both are
   * expected traffic, never an error.
   */
  settle(requestId: string, value: T): boolean {
    const entry = this.pending.get(requestId);
    if (!entry) return false;
    this.pending.delete(requestId);
    entry.resolve(value);
    return true;
  }

  /** Reject every request whose deadline has passed. Returns the expired ids. */
  expireOverdue(): string[] {
    const now = this.clock();
    const expired: string[] = [];
    for (const [id, entry] of this.pending) {
      if (now >= entry.deadline) {
        this.pending.delete(id);
        entry.reject(new CorrelationTimeoutError(id, this.timeoutMs));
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
