// Verifies  offline, with an injected fetch and an injected sleep. The suite that
// matters most is the delay ladder: it asserts the SEQUENCE of sleeps, not that a sleep happened,
// because a "backoff" that always sleeps the base interval passes the weaker test and is not
// backoff. The injected rng is pinned to 1 (the jitter ceiling), where the documented doubling
// sequence appears exactly.

import { describe, expect, test, vi } from "vitest";
import type { RawFrame } from "../src/codec/framing.js";
import { CorrelationRegistry } from "../src/dispatch/correlation.js";
import {
  RECONNECT_CAP_MS,
  RECONNECT_CLEAN_FLOOR_MS,
  runReceiveLoop,
  type ReceiveLoopDeps,
} from "../src/session/reconnect.js";

const DATA_BLOCK = '[null,[["msg-payload"],42]]';
const OK_STATUS = '[0,"OK",[]]';
const CLEAN_BODY = "[null,null]"; // no frames, ends cleanly

const streamOf = (chunks: readonly string[]): ReadableStream<Uint8Array> =>
  new ReadableStream<Uint8Array>({
    start(controller) {
      const encoder = new TextEncoder();
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });

type ScriptedReply =
  | { readonly kind: "clean" }
  | { readonly kind: "chunks"; readonly chunks: readonly string[] }
  | { readonly kind: "truncated" }
  | { readonly kind: "network" }
  | { readonly kind: "http"; readonly status: number };

/**
 * Scripted fetch plus recording sleep. When the script runs out the harness aborts the loop the
 * way a caller would, so a test's exit is `aborted` unless the script itself ends the loop.
 */
function harness(replies: readonly ScriptedReply[], overrides: Partial<ReceiveLoopDeps> = {}) {
  const controller = new AbortController();
  const script = [...replies];
  const sleeps: number[] = [];
  const frames: RawFrame[] = [];
  const fetchCalls: Array<{ url: string; signal: AbortSignal | undefined }> = [];
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    fetchCalls.push({ url: String(url), signal: init?.signal ?? undefined });
    const reply = script.shift();
    if (!reply) {
      controller.abort();
      throw new Error("script exhausted");
    }
    switch (reply.kind) {
      case "network":
        throw new TypeError("fetch failed");
      case "http":
        return new Response("", { status: reply.status });
      case "clean":
        return new Response(CLEAN_BODY, { status: 200 });
      case "truncated":
        return new Response("[[", { status: 200 });
      case "chunks":
        return new Response(streamOf(reply.chunks), { status: 200 });
    }
  }) as unknown as typeof fetch;
  const deps: ReceiveLoopDeps = {
    fetchImpl,
    sleep: async (ms) => {
      sleeps.push(ms);
    },
    buildRequest: () => ({ url: "https://receive.test/stream" }),
    onFrame: (frame) => frames.push(frame),
    random: () => 1, // jitter ceiling: the deterministic doubling sequence
    signal: controller.signal,
    ...overrides,
  };
  return { deps, sleeps, frames, fetchCalls, controller };
}

describe("clean stream ends", () => {
  test("a clean end reconnects after the flat floor delay — never the backoff ladder", async () => {
    // This test once pinned "no sleep at all, ever". Deliberately reversed: `failures`
    // resets on every clean end, so a relay ending polls immediately turned the instant reconnect into
    // an unbounded hammer loop against the account. The floor is FLAT — three clean ends must produce
    // three identical floors, not a doubling sequence, or a healthy client reads as broken.
    const h = harness([{ kind: "clean" }, { kind: "clean" }, { kind: "clean" }]);
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "aborted" });
    expect(h.fetchCalls).toHaveLength(4); // three streams plus the exhausting attempt
    expect(h.sleeps).toEqual([
      RECONNECT_CLEAN_FLOOR_MS,
      RECONNECT_CLEAN_FLOOR_MS,
      RECONNECT_CLEAN_FLOOR_MS,
    ]);
  });

  test("frames are delivered to the sink, data and status alike, across chunk boundaries", async () => {
    const h = harness([{ kind: "chunks", chunks: ["[[", DATA_BLOCK, `],${OK_STATUS}]`] }]);
    await runReceiveLoop(h.deps);
    expect(h.frames).toEqual([
      { kind: "data", raw: DATA_BLOCK },
      { kind: "status", raw: OK_STATUS },
    ]);
  });
});

describe("the backoff ladder", () => {
  test("repeated failures produce the documented doubling sequence, exactly, capped at 60s", async () => {
    const h = harness(Array.from({ length: 8 }, () => ({ kind: "network" }) as const));
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000]);
  });

  test("the jitter floor is half the backoff, never zero", async () => {
    // rng pinned to 0: equal jitter bottoms out at backoff/2. Full jitter would sleep 0 here
    // and recreate the tight loop this module exists to prevent.
    const h = harness(
      [{ kind: "network" }, { kind: "network" }, { kind: "network" }],
      { random: () => 0 },
    );
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([500, 1000, 2000]);
  });

  test("a success between failures resets the sequence", async () => {
    const h = harness([
      { kind: "network" },
      { kind: "network" },
      { kind: "clean" },
      { kind: "network" },
    ]);
    await runReceiveLoop(h.deps);
    // 1000, 2000: the ladder. Then the clean end's flat floor, then the ladder restarts at base —
    // the final 1000 being base (not 4000) is what "resets" means.
    expect(h.sleeps).toEqual([1000, 2000, RECONNECT_CLEAN_FLOOR_MS, 1000]);
  });

  test("a 200 whose body is truncated is a failure and compounds — it does not reset", async () => {
    const h = harness([{ kind: "truncated" }, { kind: "truncated" }]);
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([1000, 2000]);
    expect(h.frames).toEqual([]);
  });

  test("5xx is retryable and rides the same ladder", async () => {
    const h = harness([
      { kind: "http", status: 500 },
      { kind: "http", status: 503 },
    ]);
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "aborted" });
    expect(h.sleeps).toEqual([1000, 2000]);
  });

  test("429 skips the ramp and goes straight to the cap", async () => {
    const h = harness([{ kind: "http", status: 429 }]);
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([RECONNECT_CAP_MS]);
  });
});

describe("auth and other 4xx", () => {
  // An in-loop 401 recovery hook existed, was never wired by the shipped client, and was deleted
  //. A v1 session does not recover in place: 401 ends the loop and the caller starts a
  // fresh session.
  test("401 is fatal: exactly one attempt, no sleep", async () => {
    const h = harness([{ kind: "http", status: 401 }]);
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "fatal", status: 401 });
    expect(h.fetchCalls).toHaveLength(1);
    expect(h.sleeps).toEqual([]);
  });

  test("other 4xx is fatal too, carrying its own status", async () => {
    const h = harness([{ kind: "http", status: 403 }]);
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "fatal", status: 403 });
    expect(h.fetchCalls).toHaveLength(1);
  });
});

describe("abort", () => {
  test("an already-aborted signal stops the loop before any attempt", async () => {
    const h = harness([{ kind: "clean" }]);
    h.controller.abort();
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "aborted" });
    expect(h.fetchCalls).toHaveLength(0);
  });

  test("abort interrupts a backoff sleep instead of waiting it out", async () => {
    const h = harness([{ kind: "network" }], { sleep: () => new Promise<void>(() => {}) });
    const exit = runReceiveLoop(h.deps);
    await new Promise((resolve) => setTimeout(resolve, 0));
    h.controller.abort();
    await expect(exit).resolves.toEqual({ kind: "aborted" });
  });

  test("the signal is passed to fetch so an in-flight poll aborts too", async () => {
    const h = harness([{ kind: "clean" }]);
    await runReceiveLoop(h.deps);
    expect(h.fetchCalls[0]?.signal).toBe(h.controller.signal);
  });
});

describe("hooks", () => {
  test("refresh runs before each attempt, including retries", async () => {
    const order: string[] = [];
    const h = harness([{ kind: "clean" }, { kind: "network" }], {
      refresh: () => {
        order.push("refresh");
      },
      buildRequest: () => {
        order.push("attempt");
        return { url: "https://receive.test/stream" };
      },
    });
    await runReceiveLoop(h.deps);
    expect(order).toEqual(["refresh", "attempt", "refresh", "attempt", "refresh", "attempt"]);
  });

  test("the sweep runs at every iteration top and after every chunk", async () => {
    const sweep = vi.fn();
    const h = harness(
      [{ kind: "chunks", chunks: ["[[", DATA_BLOCK, `],${OK_STATUS}]`] }],
      { sweep },
    );
    await runReceiveLoop(h.deps);
    // iteration top (1) + three chunks (3) + exhausting iteration top (1)
    expect(sweep).toHaveBeenCalledTimes(5);
  });

  test("an overdue correlation entry is expired by this loop's sweep", async () => {
    let now = 0;
    const registry = new CorrelationRegistry<string>(() => now, 30_000);
    const outcome = registry.register("req-1").then(
      () => "resolved",
      (err: Error) => err.name,
    );
    now = 30_000; // the deadline passes while the loop is between streams
    const h = harness([{ kind: "clean" }], { sweep: () => void registry.expireOverdue() });
    await runReceiveLoop(h.deps);
    expect(await outcome).toBe("CorrelationTimeoutError");
    expect(registry.size).toBe(0);
  });
});
