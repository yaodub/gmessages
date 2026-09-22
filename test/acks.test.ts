// The delivery-ack queue, offline: an injected timer, an injected sleep and a recording `send`. The
// cadence under test is Google's own and the assertions are on the SEQUENCE —
// which ids went in which POST, and what the clock had to do between them — because a queue that
// flushes everything at once, or one id at a time, passes any weaker check.

import { describe, expect, test } from "vitest";
import {
  ACK_BATCH_GAP_MS,
  ACK_BATCH_SIZE,
  ACK_FLUSH_DELAY_MS,
  createAckQueue,
  isAckable,
  UNACKED_CLASSES,
} from "../src/session/acks.js";

class FakeTimers {
  private nextId = 1;
  private readonly timers = new Map<number, { readonly ms: number; readonly fn: () => void }>();
  readonly armed: number[] = [];

  setTimeout = (fn: () => void, ms: number): unknown => {
    const id = this.nextId++;
    this.timers.set(id, { ms, fn });
    this.armed.push(ms);
    return id;
  };
  clearTimeout = (timer: unknown): void => {
    this.timers.delete(timer as number);
  };
  get pending(): number {
    return this.timers.size;
  }
  /** Fire every armed timer once, in order. */
  fire(): void {
    const due = [...this.timers.entries()];
    this.timers.clear();
    for (const [, { fn }] of due) fn();
  }
}

/** Lets the flush's awaits drain between steps. */
const settle = async (): Promise<void> => {
  for (let i = 0; i < 8; i += 1) await Promise.resolve();
};

function harness(over: { failOn?: readonly string[][] } = {}) {
  const timers = new FakeTimers();
  const sent: string[][] = [];
  const sleeps: number[] = [];
  const errors: unknown[] = [];
  const queue = createAckQueue({
    send: async (ids) => {
      const batch = [...ids];
      if (over.failOn?.some((f) => f.join(",") === batch.join(","))) throw new Error("relay refused");
      sent.push(batch);
    },
    setTimeout: timers.setTimeout,
    clearTimeout: timers.clearTimeout,
    sleep: async (ms) => {
      sleeps.push(ms);
    },
    onError: (error) => errors.push(error),
  });
  return { queue, timers, sent, sleeps, errors };
}

const ids = (n: number, prefix = "m"): string[] => Array.from({ length: n }, (_, i) => `${prefix}${i + 1}`);

describe("the ack filter", () => {
  test("classes 2 and 5 are never acked; absent and 0 are", () => {
    expect([...UNACKED_CLASSES].sort()).toEqual([2, 5]);
    expect(isAckable(undefined)).toBe(true);
    expect(isAckable(0)).toBe(true);
    expect(isAckable(1)).toBe(true);
    expect(isAckable(2)).toBe(false);
    expect(isAckable(5)).toBe(false);
  });

  test("an unacked-class id never enters the set, so it never arms the timer either", () => {
    const h = harness();
    h.queue.enqueue("typing-1", 2);
    h.queue.enqueue("ephemeral-1", 5);
    h.queue.enqueue("", 0);
    expect(h.queue.size).toBe(0);
    expect(h.timers.pending).toBe(0);
  });
});

describe("the flush cadence", () => {
  test("the first id into an empty set arms ONE 500 ms timer; later ids do not re-arm it", async () => {
    const h = harness();
    h.queue.enqueue("a");
    h.queue.enqueue("b");
    h.queue.enqueue("c");
    expect(h.timers.armed).toEqual([ACK_FLUSH_DELAY_MS]);
    expect(h.queue.size).toBe(3);
    expect(h.sent).toEqual([]);

    h.timers.fire();
    await settle();
    expect(h.sent).toEqual([["a", "b", "c"]]);
    expect(h.sleeps).toEqual([]); // one batch, no inter-batch gap
    expect(h.queue.size).toBe(0);
  });

  test("a set of 120 goes out as 50, 50, 20 with a 100 ms gap between batches", async () => {
    const h = harness();
    for (const id of ids(120)) h.queue.enqueue(id);
    h.timers.fire();
    await settle();
    expect(h.sent.map((b) => b.length)).toEqual([ACK_BATCH_SIZE, ACK_BATCH_SIZE, 20]);
    expect(h.sent.flat()).toEqual(ids(120));
    expect(h.sleeps).toEqual([ACK_BATCH_GAP_MS, ACK_BATCH_GAP_MS]);
    expect(h.queue.size).toBe(0);
  });

  test("an id is acked once: a duplicate enqueue coalesces, and a flushed id is not re-sent", async () => {
    const h = harness();
    h.queue.enqueue("a");
    h.queue.enqueue("a");
    h.timers.fire();
    await settle();
    expect(h.sent).toEqual([["a"]]);

    h.queue.enqueue("b");
    h.timers.fire();
    await settle();
    expect(h.sent).toEqual([["a"], ["b"]]);
  });

  test("the timer re-arms only once the set has emptied", async () => {
    const h = harness();
    h.queue.enqueue("a");
    expect(h.timers.armed).toEqual([ACK_FLUSH_DELAY_MS]);
    h.queue.enqueue("b");
    expect(h.timers.armed).toEqual([ACK_FLUSH_DELAY_MS]);
    h.timers.fire();
    await settle();
    // Emptied by the flush: the next id starts a new 500 ms window.
    h.queue.enqueue("c");
    expect(h.timers.armed).toEqual([ACK_FLUSH_DELAY_MS, ACK_FLUSH_DELAY_MS]);
  });

  test("ids arriving during the inter-batch gap join the next batch of the same flush", async () => {
    let release: () => void = () => {};
    const gap = new Promise<void>((resolve) => {
      release = resolve;
    });
    const timers = new FakeTimers();
    const sent: string[][] = [];
    const queue = createAckQueue({
      send: async (batch) => {
        sent.push([...batch]);
      },
      setTimeout: timers.setTimeout,
      clearTimeout: timers.clearTimeout,
      sleep: () => gap,
    });
    for (const id of ids(51)) queue.enqueue(id);
    timers.fire();
    await settle();
    expect(sent).toHaveLength(1);
    // The set is now [m51]; a new id lands while the flush sleeps and rides out with it.
    queue.enqueue("late");
    release();
    await settle();
    expect(sent[1]).toEqual(["m51", "late"]);
  });
});

describe("failure and shutdown", () => {
  test("a failed batch is dropped and reported; the remaining batches still go out", async () => {
    const h = harness({ failOn: [ids(50)] });
    for (const id of ids(60)) h.queue.enqueue(id);
    h.timers.fire();
    await settle();
    expect(h.errors).toHaveLength(1);
    expect(h.sent).toEqual([ids(60).slice(50)]);
    expect(h.queue.size).toBe(0);
  });

  test("stop disarms the timer, drops the pending set and ignores every later enqueue", async () => {
    const h = harness();
    h.queue.enqueue("a");
    expect(h.timers.pending).toBe(1);
    h.queue.stop();
    expect(h.timers.pending).toBe(0);
    expect(h.queue.size).toBe(0);
    h.queue.enqueue("b");
    expect(h.queue.size).toBe(0);
    expect(h.timers.pending).toBe(0);
    h.timers.fire();
    await settle();
    expect(h.sent).toEqual([]);
  });

  test("a stop during the inter-batch gap ends the flush without sending the rest", async () => {
    let release: () => void = () => {};
    const gap = new Promise<void>((resolve) => {
      release = resolve;
    });
    const timers = new FakeTimers();
    const sent: string[][] = [];
    const queue = createAckQueue({
      send: async (batch) => {
        sent.push([...batch]);
      },
      setTimeout: timers.setTimeout,
      clearTimeout: timers.clearTimeout,
      sleep: () => gap,
    });
    for (const id of ids(60)) queue.enqueue(id);
    timers.fire();
    await settle();
    expect(sent).toHaveLength(1);
    queue.stop();
    release();
    await queue.idle();
    expect(sent).toHaveLength(1);
  });
});
