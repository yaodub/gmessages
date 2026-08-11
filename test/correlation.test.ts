// Verifies. The assertion that matters most is the last one in every suite: the
// pending map is EMPTY after each terminal outcome, because a leak here is one entry per lost
// response, forever, and size-zero is the cheap check that catches it.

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
    await expect(a).resolves.toBe("first");
    await expect(b).resolves.toBe("second");
    expect(registry.size).toBe(0);
  });

  test("resolves responses out of order", async () => {
    const { registry } = makeRegistry();
    const a = registry.register("a");
    const b = registry.register("b");
    expect(registry.settle("b", "second")).toBe(true);
    expect(registry.settle("a", "first")).toBe(true);
    await expect(a).resolves.toBe("first");
    await expect(b).resolves.toBe("second");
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
    await expect(a).resolves.toBe("first");
    expect(registry.size).toBe(0);
  });

  test("registering an id already in flight throws instead of orphaning the first waiter", () => {
    const { registry } = makeRegistry();
    const a = registry.register("a");
    expect(() => registry.register("a")).toThrow(/already in flight/);
    expect(registry.settle("a", "still-reachable")).toBe(true);
    return expect(a).resolves.toBe("still-reachable");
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
    await expect(fresh).resolves.toBe("answered");
    expect(registry.size).toBe(0);
  });

  test("the timeout error names the request and the policy", async () => {
    const { registry, advance } = makeRegistry();
    const a = registry.register("a");
    advance(TIMEOUT_MS + 1);
    registry.expireOverdue();
    await expect(a).rejects.toThrow(`request a unanswered after ${TIMEOUT_MS}ms`);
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

describe("the invariant: the map is empty after every terminal outcome", () => {
  test("resolve, timeout, and stream death each leave size zero, in sequence on one registry", async () => {
    const { registry, advance } = makeRegistry();

    const resolved = registry.register("resolved");
    registry.settle("resolved", "ok");
    await expect(resolved).resolves.toBe("ok");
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
