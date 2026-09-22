// Verifies. The assertion that matters most is the last one in every suite: the
// pending map is EMPTY after each terminal outcome, because a leak here is one entry per lost
// response, forever, and size-zero is the cheap check that catches it.
//
// A reply can span several blocks (confirmed in the bundle), so `register` resolves with the
// LIST of blocks and `settle` accepts a block without necessarily completing the reply. The single-block
// suites assert the list form; the multi-block suites assert accumulation, order and the safety net.

import { describe, expect, test } from "vitest";
import { CorrelationRegistry, CorrelationTimeoutError } from "../src/dispatch/correlation.js";

const TIMEOUT_MS = 30_000;

function makeRegistry() {
  let now = 0;
  const registry = new CorrelationRegistry<string>(() => now, TIMEOUT_MS);
  return { registry, advance: (ms: number) => (now += ms) };
}

describe("settling", () => {
  test("resolves responses in send order", async () => {
    const { registry } = makeRegistry();
    const a = registry.register("a");
    const b = registry.register("b");
    expect(registry.settle("a", "first")).toBe(true);
    expect(registry.settle("b", "second")).toBe(true);
    await expect(a).resolves.toEqual(["first"]);
    await expect(b).resolves.toEqual(["second"]);
    expect(registry.size).toBe(0);
  });

  test("resolves responses out of order", async () => {
    const { registry } = makeRegistry();
    const a = registry.register("a");
    const b = registry.register("b");
    expect(registry.settle("b", "second")).toBe(true);
    expect(registry.settle("a", "first")).toBe(true);
    await expect(a).resolves.toEqual(["first"]);
    await expect(b).resolves.toEqual(["second"]);
    expect(registry.size).toBe(0);
  });

  test("ignores a response for an id we never sent, without throwing", () => {
    const { registry } = makeRegistry();
    void registry.register("a").then(() => {});
    expect(registry.settle("never-sent", "stray")).toBe(false);
    expect(registry.size).toBe(1);
  });

  test("a duplicate response is a no-op: first value wins, second is reported unmatched", async () => {
    // The relay redelivers unacknowledged events, so a second copy is expected traffic.
    const { registry } = makeRegistry();
    const a = registry.register("a");
    expect(registry.settle("a", "first")).toBe(true);
    expect(registry.settle("a", "redelivered")).toBe(false);
    await expect(a).resolves.toEqual(["first"]);
    expect(registry.size).toBe(0);
  });

  test("registering an id already in flight throws instead of orphaning the first waiter", () => {
    const { registry } = makeRegistry();
    const a = registry.register("a");
    expect(() => registry.register("a")).toThrow(/already in flight/);
    expect(registry.settle("a", "still-reachable")).toBe(true);
    return expect(a).resolves.toEqual(["still-reachable"]);
  });
});

describe("timeouts", () => {
  test("an overdue request rejects exactly once and leaves the map", async () => {
    const { registry, advance } = makeRegistry();
    const a = registry.register("a");
    advance(TIMEOUT_MS);
    expect(registry.expireOverdue()).toEqual(["a"]);
    await expect(a).rejects.toBeInstanceOf(CorrelationTimeoutError);
    expect(registry.size).toBe(0);
    // Exactly once: a second sweep finds nothing, and a late response is unmatched.
    expect(registry.expireOverdue()).toEqual([]);
    expect(registry.settle("a", "too-late")).toBe(false);
    await expect(a).rejects.toBeInstanceOf(CorrelationTimeoutError);
  });

  test("a sweep expires only the overdue entries", async () => {
    const { registry, advance } = makeRegistry();
    const old = registry.register("old");
    advance(TIMEOUT_MS / 2);
    const fresh = registry.register("fresh");
    advance(TIMEOUT_MS / 2);
    expect(registry.expireOverdue()).toEqual(["old"]);
    await expect(old).rejects.toBeInstanceOf(CorrelationTimeoutError);
    expect(registry.size).toBe(1);
    expect(registry.settle("fresh", "answered")).toBe(true);
    await expect(fresh).resolves.toEqual(["answered"]);
    expect(registry.size).toBe(0);
  });

  test("the timeout error names the request and the policy", async () => {
    const { registry, advance } = makeRegistry();
    const a = registry.register("a");
    advance(TIMEOUT_MS + 1);
    registry.expireOverdue();
    await expect(a).rejects.toThrow(`request a unanswered after ${TIMEOUT_MS}ms`);
  });

  test("a per-request timeout overrides the registry's, and the error names the one that applied", async () => {
    // UPDATE_CONVERSATION waits 15 s in Google's client where everything else waits 600 s
    // (`rW: 15E3`, mw_b:62223); the override is what carries that difference.
    const { registry, advance } = makeRegistry();
    const short = registry.register("short", { timeoutMs: 1_000 });
    const long = registry.register("long");
    advance(1_000);
    expect(registry.expireOverdue()).toEqual(["short"]);
    await expect(short).rejects.toThrow("request short unanswered after 1000ms");
    expect(registry.size).toBe(1);
    expect(registry.settle("long", "answered")).toBe(true);
    await expect(long).resolves.toEqual(["answered"]);
    expect(registry.size).toBe(0);
  });

  test("the constructor default is Google's 600 000 ms", async () => {
    let now = 0;
    const registry = new CorrelationRegistry<string>(() => now);
    const a = registry.register("a");
    now = 599_999;
    expect(registry.expireOverdue()).toEqual([]);
    now = 600_000;
    expect(registry.expireOverdue()).toEqual(["a"]);
    await expect(a).rejects.toThrow("after 600000ms");
  });
});

describe("stream death", () => {
  test("rejects ALL pending requests with the caller's reason and empties the map", async () => {
    const { registry } = makeRegistry();
    const a = registry.register("a");
    const b = registry.register("b");
    const c = registry.register("c");
    const reason = new Error("long poll closed");
    expect(registry.failAll(reason)).toBe(3);
    await expect(a).rejects.toBe(reason);
    await expect(b).rejects.toBe(reason);
    await expect(c).rejects.toBe(reason);
    expect(registry.size).toBe(0);
  });

  test("is a no-op on an empty registry", () => {
    const { registry } = makeRegistry();
    expect(registry.failAll(new Error("long poll closed"))).toBe(0);
    expect(registry.size).toBe(0);
  });
});

/** A block as the connect layer's reader shapes it: the two RPCMessageData fields plus a tag to track. */
interface Block {
  readonly tag: string;
  readonly finalBlock?: boolean;
  readonly blockIndex?: number;
}

function makeBlockRegistry() {
  let now = 0;
  const registry = new CorrelationRegistry<Block>(() => now, TIMEOUT_MS);
  return { registry, advance: (ms: number) => (now += ms) };
}

describe("multi-block replies", () => {
  test("accumulates until the block flagged final, then resolves with every block in arrival order", async () => {
    const { registry } = makeBlockRegistry();
    const a = registry.register("a");
    expect(registry.settle("a", { tag: "one", blockIndex: 1, finalBlock: false })).toBe(true);
    expect(registry.size).toBe(1); // accepted, not complete
    expect(registry.settle("a", { tag: "two", blockIndex: 2, finalBlock: false })).toBe(true);
    expect(registry.settle("a", { tag: "three", blockIndex: 3, finalBlock: true })).toBe(true);
    const blocks = await a;
    expect(blocks.map((b) => b.tag)).toEqual(["one", "two", "three"]);
    expect(registry.size).toBe(0);
    // Once complete, a redelivered block is unmatched, as for any settled id.
    expect(registry.settle("a", { tag: "late", blockIndex: 3, finalBlock: true })).toBe(false);
  });

  test("a single-block reply flagged final with index 1 resolves at once", async () => {
    // The corollary in §4.2: ordinary replies carry field 6 set and field 7 = 1.
    const { registry } = makeBlockRegistry();
    const a = registry.register("a");
    expect(registry.settle("a", { tag: "only", blockIndex: 1, finalBlock: true })).toBe(true);
    await expect(a).resolves.toEqual([{ tag: "only", blockIndex: 1, finalBlock: true }]);
    expect(registry.size).toBe(0);
  });

  test("safety net: a block with neither field, or proto3 defaults for both, is a single-block reply", async () => {
    // A reader that copies field 6/7 off the wire sees false/0 on a reply that never set them, and that
    // must not park the request until the deadline.
    const { registry } = makeBlockRegistry();
    const bare = registry.register("bare");
    const defaults = registry.register("defaults");
    expect(registry.settle("bare", { tag: "x" })).toBe(true);
    expect(registry.settle("defaults", { tag: "y", finalBlock: false, blockIndex: 0 })).toBe(true);
    await expect(bare).resolves.toHaveLength(1);
    await expect(defaults).resolves.toHaveLength(1);
    expect(registry.size).toBe(0);
  });

  test("without `resequence`, blocks resolve in ARRIVAL order even when indices say otherwise", async () => {
    const { registry } = makeBlockRegistry();
    const a = registry.register("a");
    registry.settle("a", { tag: "second", blockIndex: 2, finalBlock: false });
    registry.settle("a", { tag: "first", blockIndex: 1, finalBlock: false });
    registry.settle("a", { tag: "third", blockIndex: 3, finalBlock: true });
    expect((await a).map((b) => b.tag)).toEqual(["second", "first", "third"]);
  });

  test("with `resequence`, blocks resolve by index — Google's `Ydb`, mw_b:60772", async () => {
    const { registry } = makeBlockRegistry();
    const a = registry.register("a", { resequence: true });
    registry.settle("a", { tag: "second", blockIndex: 2, finalBlock: false });
    registry.settle("a", { tag: "third", blockIndex: 3, finalBlock: true });
    // The final block arriving before an earlier index is still awaited? No: `final` completes the
    // reply. Google's `takeWhile` stops at the block count too; what resequencing buys is ORDER.
    expect((await a).map((b) => b.tag)).toEqual(["second", "third"]);
    expect(registry.size).toBe(0);

    const b = registry.register("b", { resequence: true });
    registry.settle("b", { tag: "two", blockIndex: 2, finalBlock: false });
    registry.settle("b", { tag: "one", blockIndex: 1, finalBlock: false });
    registry.settle("b", { tag: "three", blockIndex: 3, finalBlock: true });
    expect((await b).map((x) => x.tag)).toEqual(["one", "two", "three"]);
  });

  test("a multi-block reply that never finishes times out like any other, and leaves the map", async () => {
    const { registry, advance } = makeBlockRegistry();
    const a = registry.register("a");
    registry.settle("a", { tag: "one", blockIndex: 1, finalBlock: false });
    advance(TIMEOUT_MS);
    expect(registry.expireOverdue()).toEqual(["a"]);
    await expect(a).rejects.toBeInstanceOf(CorrelationTimeoutError);
    expect(registry.size).toBe(0);
  });
});

describe("the invariant: the map is empty after every terminal outcome", () => {
  test("resolve, timeout, and stream death each leave size zero, in sequence on one registry", async () => {
    const { registry, advance } = makeRegistry();

    const resolved = registry.register("resolved");
    registry.settle("resolved", "ok");
    await expect(resolved).resolves.toEqual(["ok"]);
    expect(registry.size).toBe(0);

    const timedOut = registry.register("timed-out");
    advance(TIMEOUT_MS);
    registry.expireOverdue();
    await expect(timedOut).rejects.toBeInstanceOf(CorrelationTimeoutError);
    expect(registry.size).toBe(0);

    const died = registry.register("died");
    registry.failAll(new Error("long poll closed"));
    await expect(died).rejects.toThrow("long poll closed");
    expect(registry.size).toBe(0);
  });
});
