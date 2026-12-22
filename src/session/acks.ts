// Delivery acks: the relay redelivers every block a client has not acknowledged, so a client that never
// acks sees the same events again on each reconnect. Acks are transport receipts to Google's relay and
// nothing more — no sender is notified and nothing is marked read — which is why they are ungated and on
// by default.
//
// The cadence is Google's own (`the bundle, L40527`, `40817-40826`, `40587-40602`): every
// inbound data envelope's field-1 message id is queued unless its field 5 is an unacked class; the first
// id to land in an EMPTY set arms a 500 ms timer; the flush sends at most 50 ids per POST with 100 ms
// between batches until the set is empty. The timer re-arms only once the set has emptied.

/** `setTimeout(() => { OVa(this) }, 500)` in `Nc` (`the bundle, L40822`). */
export const ACK_FLUSH_DELAY_MS = 500;
/** `b.slice(0, 50)` in `OVa` (`the bundle, L40591`). */
export const ACK_BATCH_SIZE = 50;
/** `setTimeout(e, 100)` between batches in `OVa` (`the bundle, L40600`). */
export const ACK_BATCH_GAP_MS = 100;

/**
 * Outer envelope field-5 values that are never acked: `Fh` returns false for 2 and 5 (`the bundle, L40818-40819`).
 * Google's client writes 0 everywhere and 2 for typing (`the bundle, L61346`, `60849`); 5 appears in no write
 * site, so the class is an ephemeral / no-ack marker rather than a message type.
 */
export const UNACKED_CLASSES: ReadonlySet<number> = new Set([2, 5]);

/** Whether an envelope with this outer field 5 is queued for an ack. Absent reads as 0, which is acked. */
export function isAckable(ackClass: number | undefined): boolean {
  return !UNACKED_CLASSES.has(ackClass ?? 0);
}

export interface AckQueueDeps {
  /** One `AckMessages` POST for one batch. A rejection drops that batch and reaches `onError`. */
  readonly send: (messageIds: readonly string[]) => Promise<void>;
  readonly setTimeout: (fn: () => void, ms: number) => unknown;
  readonly clearTimeout: (timer: unknown) => void;
  /** The gap between batches. Injected so a test pins the cadence without real time. */
  readonly sleep: (ms: number) => Promise<void>;
  /** A failed batch. Never thrown: the stream must not stop over a lost receipt. */
  readonly onError?: (error: unknown) => void;
}

/** The pending-id set with Google's flush cadence over it. One per connection. */
export interface AckQueue {
  /**
   * Queue a message id. Ids of an unacked class are dropped here, so a caller passes every envelope
   * through and the filter lives in one place. Ignored after `stop()`.
   */
  enqueue(messageId: string, ackClass?: number): void;
  /** Ids queued and not yet handed to a POST. */
  readonly size: number;
  /** Resolves when no flush is running. A test's synchronisation point; `stop()` does not wait on it. */
  idle(): Promise<void>;
  /**
   * Disarm the timer and drop what is pending; nothing is sent after this. A flush already in flight
   * finishes its current POST and stops — it is not awaited, because a hung POST must not hold a
   * shutdown open, and its failure still reaches `onError` rather than going unhandled.
   */
  stop(): void;
}

export function createAckQueue(deps: AckQueueDeps): AckQueue {
  let pending = new Set<string>();
  let timer: unknown = null;
  let stopped = false;
  let running: Promise<void> = Promise.resolve();

  const flush = async (): Promise<void> => {
    // `OVa` (`the bundle, L40587-40602`) verbatim in shape: take a batch, replace the set with the remainder,
    // send, pause, and loop while a remainder was left. A batch that fails is dropped rather than
    // retried here — the transport retries a 5xx on its own — and the loop goes on to the rest, where
    // Google's would leave them parked with no timer to drain them.
    let remaining: number;
    do {
      if (stopped) return;
      const all = Array.from(pending);
      const batch = all.slice(0, ACK_BATCH_SIZE);
      pending = new Set(all.slice(ACK_BATCH_SIZE));
      remaining = pending.size;
      if (batch.length > 0) {
        try {
          await deps.send(batch);
        } catch (error) {
          deps.onError?.(error);
        }
      }
      if (remaining > 0) await deps.sleep(ACK_BATCH_GAP_MS);
    } while (remaining > 0);
  };

  return {
    enqueue(messageId: string, ackClass?: number): void {
      if (stopped || !isAckable(ackClass) || messageId === "") return;
      // Armed only when the set is EMPTY (`Nc`, `the bundle, L40821-40825`): a burst is coalesced into the one
      // flush 500 ms after its first id, and a steady drip never starves it.
      if (pending.size === 0 && timer === null) {
        timer = deps.setTimeout(() => {
          timer = null;
          running = flush();
        }, ACK_FLUSH_DELAY_MS);
      }
      pending.add(messageId);
    },
    get size(): number {
      return pending.size;
    },
    idle(): Promise<void> {
      return running;
    },
    stop(): void {
      stopped = true;
      if (timer !== null) {
        deps.clearTimeout(timer);
        timer = null;
      }
      pending = new Set();
    },
  };
}
