// Verifies  offline, with an injected fetch and an injected sleep. The suite that
// matters most is the delay ladder: it asserts the SEQUENCE of sleeps, not that a sleep happened,
// because a "backoff" that always sleeps the base interval passes the weaker test and is not
// backoff. The injected rng is pinned to 1 (the jitter ceiling), where the documented doubling
// sequence appears exactly.
//
// The policy under test is Google's own: any received frame resets the
// ladder and the next rebind is a short jitter; only attempts that deliver nothing climb it; and the
// gRPC code — from the HTTP status or the in-band trailer — decides the exceptions.

import { describe, expect, test, vi } from "vitest";
import type { RawFrame } from "../src/codec/framing.js";
import { CorrelationRegistry } from "../src/dispatch/correlation.js";
import {
  RECONNECT_CAP_MS,
  RECONNECT_REBIND_FLOOR_MS,
  RECONNECT_REBIND_JITTER_MS,
  grpcCodeOfHttpStatus,
  runReceiveLoop,
  type LoopTimers,
  type ReceiveLoopDeps,
  type RefreshCause,
} from "../src/session/reconnect.js";

const DATA_BLOCK = '[null,[["msg-payload"],42]]';
const HEARTBEAT_BLOCK = "[null,null,[]]"; // oneof case 3, which Google counts like any other frame
const OK_STATUS = '[0,"OK",[]]';
const CLEAN_BODY = "[null,null]"; // no frames, ends cleanly

/** A whole body: the given blocks, then the given trailer. */
const bodyOf = (blocks: readonly string[], status: string): string =>
  `[[${blocks.join(",")}],${status}]`;

const streamOf = (chunks: readonly string[]): ReadableStream<Uint8Array> =>
  new ReadableStream<Uint8Array>({
    start(controller) {
      const encoder = new TextEncoder();
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });

/** A body that delivers its chunks and then never closes, until the request's signal aborts it. */
const hangingStreamOf = (
  chunks: readonly string[],
  signal: AbortSignal | undefined,
): ReadableStream<Uint8Array> =>
  new ReadableStream<Uint8Array>({
    start(controller) {
      const encoder = new TextEncoder();
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      signal?.addEventListener(
        "abort",
        () => {
          try {
            controller.error(new Error("aborted"));
          } catch {
            // already closed or errored
          }
        },
        { once: true },
      );
    },
  });

type ScriptedReply =
  | { readonly kind: "clean" }
  | { readonly kind: "chunks"; readonly chunks: readonly string[] }
  | { readonly kind: "hanging"; readonly chunks: readonly string[] }
  | { readonly kind: "truncated" }
  | { readonly kind: "network" }
  | { readonly kind: "http"; readonly status: number };

/** Records every arm and lets a test fire the most recent one, as the watchdog would. */
class FakeTimers implements LoopTimers {
  readonly armed: number[] = [];
  private readonly pending = new Map<number, () => void>();
  private nextId = 1;

  setTimeout(fn: () => void, ms: number): unknown {
    const id = this.nextId++;
    this.armed.push(ms);
    this.pending.set(id, fn);
    return id;
  }

  clearTimeout(timer: unknown): void {
    this.pending.delete(timer as number);
  }

  get live(): number {
    return this.pending.size;
  }

  fire(): void {
    const latest = [...this.pending.entries()].at(-1);
    if (!latest) throw new Error("no timer armed");
    this.pending.delete(latest[0]);
    latest[1]();
  }
}

/**
 * Scripted fetch plus recording sleep. When the script runs out the harness aborts the loop the
 * way a caller would, so a test's exit is `aborted` unless the script itself ends the loop.
 */
function harness(replies: readonly ScriptedReply[], overrides: Partial<ReceiveLoopDeps> = {}) {
  const controller = new AbortController();
  const script = [...replies];
  const sleeps: number[] = [];
  const frames: RawFrame[] = [];
  const timers = new FakeTimers();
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
      case "hanging":
        return new Response(hangingStreamOf(reply.chunks, init?.signal ?? undefined), { status: 200 });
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
    timers,
    ...overrides,
  };
  return { deps, sleeps, frames, fetchCalls, controller, timers };
}

/** Yields to the event loop until `predicate` holds, or gives up after a bounded number of turns. */
async function until(predicate: () => boolean): Promise<void> {
  for (let i = 0; i < 100 && !predicate(); i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  if (!predicate()) throw new Error("condition never held");
}

const productive: ScriptedReply = { kind: "chunks", chunks: [bodyOf([DATA_BLOCK], OK_STATUS)] };

describe("rebinding after a stream that delivered frames", () => {
  test("rebinds inside the jitter window, never on the ladder — three in a row are three identical waits", async () => {
    // A poll that delivers and then ends is the steady state. Google sleeps `random() * 1000` for it
    // (mw_b:38766-38769); the ladder is for attempts that deliver nothing. Three productive streams must
    // produce three identical waits, not a doubling sequence, or a healthy client reads as broken.
    const h = harness([productive, productive, productive]);
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "aborted" });
    expect(h.fetchCalls).toHaveLength(4); // three streams plus the exhausting attempt
    expect(h.sleeps).toEqual([
      RECONNECT_REBIND_JITTER_MS,
      RECONNECT_REBIND_JITTER_MS,
      RECONNECT_REBIND_JITTER_MS,
    ]);
  });

  test("the window has a floor, and it is not zero — the hammer-loop reversal", async () => {
    // rng pinned to 0: Google would sleep 0 ms here. This tree does not, deliberately: a relay that ends
    // every poll one frame in turned an instant reconnect into an unbounded hammer loop against the
    // account (reversal record on RECONNECT_REBIND_FLOOR_MS).
    const h = harness([productive, productive], { random: () => 0 });
    await runReceiveLoop(h.deps);
    expect(RECONNECT_REBIND_FLOOR_MS).toBeGreaterThan(0);
    expect(h.sleeps).toEqual([RECONNECT_REBIND_FLOOR_MS, RECONNECT_REBIND_FLOOR_MS]);
  });

  test("a heartbeat is a frame: it resets the ladder like any other block", async () => {
    // Google sets `d = Date.now()` and `b = 1` before it even looks at the oneof case (mw_b:38799-38801).
    const h = harness([
      { kind: "network" },
      { kind: "network" },
      { kind: "chunks", chunks: [bodyOf([HEARTBEAT_BLOCK], OK_STATUS)] },
      { kind: "network" },
    ]);
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([1000, 2000, RECONNECT_REBIND_JITTER_MS, 1000]);
  });

  test("a body truncated AFTER a frame still rebinds on the window: any frame resets", async () => {
    const h = harness([{ kind: "chunks", chunks: ["[[", DATA_BLOCK] }, { kind: "truncated" }]);
    await runReceiveLoop(h.deps);
    // First: one frame, then the body dies — jitter window. Second: no frame at all — ladder rung 1.
    expect(h.sleeps).toEqual([RECONNECT_REBIND_JITTER_MS, 1000]);
    expect(h.frames).toEqual([{ kind: "data", raw: DATA_BLOCK }]);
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

describe("the backoff ladder: attempts that deliver nothing", () => {
  test("repeated failures produce the documented doubling sequence, exactly, capped at 30s", async () => {
    // `NSa = {base: 2, Lq: 1E3, Wt: 3E4}` (mw_b:38514). The cap is Google's; 60 s was ours and is gone.
    const h = harness(Array.from({ length: 8 }, () => ({ kind: "network" }) as const));
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000]);
    expect(RECONNECT_CAP_MS).toBe(30_000);
  });

  test("a clean end that delivered NO frame is a frameless attempt and climbs the ladder", async () => {
    // The old rule reset on any clean end. Google's counter resets only on a received frame
    // (mw_b:38799), so a relay that keeps closing empty polls is backed off, not re-polled every second.
    const h = harness([{ kind: "clean" }, { kind: "clean" }, { kind: "clean" }]);
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([1000, 2000, 4000]);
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

  test("a frame between failures resets the sequence", async () => {
    const h = harness([{ kind: "network" }, { kind: "network" }, productive, { kind: "network" }]);
    await runReceiveLoop(h.deps);
    // 1000, 2000: the ladder. Then the productive stream's jitter window, then the ladder restarts at
    // base — the final 1000 being base (not 4000) is what "resets" means.
    expect(h.sleeps).toEqual([1000, 2000, RECONNECT_REBIND_JITTER_MS, 1000]);
  });

  test("a 200 whose body is truncated before any frame is a failure and compounds", async () => {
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

  test("403 backs off instead of dying: PERMISSION_DENIED is not on Google's terminal list", async () => {
    // `m` (mw_b:38808-38818) names 14, 2, 16 and 5; everything else rebinds with backoff. 403 used to be
    // fatal here on the "any other 4xx is our bug" theory, which killed a session over a transient
    // frontend refusal.
    const h = harness([{ kind: "http", status: 403 }]);
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "aborted" });
    expect(h.fetchCalls).toHaveLength(2);
    expect(h.sleeps).toEqual([1000]);
  });

  test("an unmapped status is UNKNOWN and backs off too", async () => {
    const h = harness([{ kind: "http", status: 408 }]);
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([1000]);
  });
});

describe("gRPC codes: from the HTTP status and from the in-band trailer", () => {
  test("the HTTP status map is Google's, unmapped statuses included", () => {
    // `jua` (mw_b:12044-12073).
    expect(grpcCodeOfHttpStatus(200)).toBe(0);
    expect(grpcCodeOfHttpStatus(401)).toBe(16);
    expect(grpcCodeOfHttpStatus(403)).toBe(7);
    expect(grpcCodeOfHttpStatus(404)).toBe(5);
    expect(grpcCodeOfHttpStatus(429)).toBe(8);
    expect(grpcCodeOfHttpStatus(500)).toBe(2);
    expect(grpcCodeOfHttpStatus(503)).toBe(14);
    expect(grpcCodeOfHttpStatus(504)).toBe(4);
    expect(grpcCodeOfHttpStatus(418)).toBe(2);
  });

  test("404 is NOT_FOUND: terminal, the registration is gone", async () => {
    const h = harness([{ kind: "http", status: 404 }]);
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "fatal", status: 404 });
    expect(h.fetchCalls).toHaveLength(1);
    expect(h.sleeps).toEqual([]);
  });

  test("an in-band NOT_FOUND trailer is the same verdict as an HTTP 404", async () => {
    // The trailer is `RpcStatus` in pblite, `[code, message, details]` (mw_b:37541-37557); the loop
    // used to throw it away and treat every clean end alike.
    const h = harness([{ kind: "chunks", chunks: [bodyOf([], '[5,"NOT_FOUND",[]]')] }]);
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "fatal", status: 404 });
    expect(h.frames).toEqual([{ kind: "status", raw: '[5,"NOT_FOUND",[]]' }]);
  });

  test("an in-band UNAVAILABLE trailer backs off on the ladder", async () => {
    const unavailable: ScriptedReply = {
      kind: "chunks",
      chunks: [bodyOf([], '[14,"UNAVAILABLE",[]]')],
    };
    const h = harness([unavailable, unavailable]);
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([1000, 2000]);
  });

  test("a non-zero trailer after frames backs off from the first rung, every time", async () => {
    // The frames reset the counter, the code then climbs one rung: base, not the jitter window, and
    // never compounding while frames keep arriving.
    const unavailable: ScriptedReply = {
      kind: "chunks",
      chunks: [bodyOf([DATA_BLOCK], '[14,"UNAVAILABLE",[]]')],
    };
    const h = harness([unavailable, unavailable]);
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([1000, 1000]);
  });

  test("an unreadable trailer is no verdict: the attempt ends like a plain close", async () => {
    const h = harness([{ kind: "chunks", chunks: [bodyOf([DATA_BLOCK], '["not-a-code"]')] }]);
    await runReceiveLoop(h.deps);
    expect(h.sleeps).toEqual([RECONNECT_REBIND_JITTER_MS]);
  });
});

describe("UNAUTHENTICATED: refresh once, rebind, then the verdict", () => {
  const recordingRefresh = () => {
    const causes: Array<RefreshCause | undefined> = [];
    const refresh = async (cause?: RefreshCause): Promise<void> => {
      causes.push(cause);
    };
    return { causes, refresh };
  };

  test("with no refresh hook a 401 is fatal on the first attempt: nothing to recover with", async () => {
    const h = harness([{ kind: "http", status: 401 }]);
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "fatal", status: 401 });
    expect(h.fetchCalls).toHaveLength(1);
    expect(h.sleeps).toEqual([]);
  });

  test("with a refresh hook a 401 forces one refresh and rebinds after the jitter window", async () => {
    // Google: code 16 → `RegisterRefresh` → rebind with no ladder (mw_b:38813-38814). The forced call is
    // distinguishable from the routine pre-attempt gate by its argument.
    const { causes, refresh } = recordingRefresh();
    const h = harness([{ kind: "http", status: 401 }, productive], { refresh });
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "aborted" });
    expect(causes).toEqual([undefined, "unauthorized", undefined, undefined]);
    expect(h.sleeps).toEqual([RECONNECT_REBIND_JITTER_MS, RECONNECT_REBIND_JITTER_MS]);
  });

  test("a second 401 in the same frameless run is the verdict: fatal 401", async () => {
    // One refresh per run. Without the budget a refresh that succeeds against a relay that keeps
    // refusing is an infinite hammer on both endpoints — the loop this tree forbids.
    const { causes, refresh } = recordingRefresh();
    const h = harness([{ kind: "http", status: 401 }, { kind: "http", status: 401 }], { refresh });
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "fatal", status: 401 });
    expect(causes).toEqual([undefined, "unauthorized", undefined]);
    expect(h.fetchCalls).toHaveLength(2);
  });

  test("a frame in between restores the budget", async () => {
    const { causes, refresh } = recordingRefresh();
    const h = harness(
      [{ kind: "http", status: 401 }, productive, { kind: "http", status: 401 }, productive],
      { refresh },
    );
    const exit = await runReceiveLoop(h.deps);
    expect(exit).toEqual({ kind: "aborted" });
    expect(causes.filter((c) => c === "unauthorized")).toHaveLength(2);
  });

  test("an in-band UNAUTHENTICATED trailer takes the same path", async () => {
    const { causes, refresh } = recordingRefresh();
    const h = harness(
      [{ kind: "chunks", chunks: [bodyOf([DATA_BLOCK], '[16,"UNAUTHENTICATED",[]]')] }],
      { refresh },
    );
    await runReceiveLoop(h.deps);
    expect(causes).toEqual([undefined, "unauthorized", undefined]);
  });

  test("a forced refresh that throws propagates: that is the provider's verdict, not weather", async () => {
    const dead = Object.assign(new Error("transport: HTTP 401"), { kind: "unauthorized", status: 401 });
    const h = harness([{ kind: "http", status: 401 }], {
      refresh: async (cause) => {
        if (cause === "unauthorized") throw dead;
      },
    });
    await expect(runReceiveLoop(h.deps)).rejects.toBe(dead);
    expect(h.fetchCalls).toHaveLength(1);
  });
});

describe("the silence watchdog", () => {
  test("off by default: no timer is ever armed", async () => {
    const h = harness([productive]);
    await runReceiveLoop(h.deps);
    expect(h.timers.armed).toEqual([]);
  });

  test("armed at the request and re-armed per frame; firing cuts the poll and rebinds on the window", async () => {
    // Google arms a per-frame timer at `xd.value` and polls every second for `now - lastData >= xd.value`
    // (mw_b:38770-38778, mw_b:38793-38796). The frame delivered before the silence resets the ladder, so
    // the rebind is the jitter window, not a rung.
    const h = harness([{ kind: "hanging", chunks: ["[[", DATA_BLOCK] }], { silenceTimeoutMs: 5000 });
    const exit = runReceiveLoop(h.deps);
    await until(() => h.frames.length === 1);
    expect(h.timers.armed).toEqual([5000, 5000]); // the request, then the frame
    expect(h.timers.live).toBe(1); // the earlier arm was cleared, not left to fire twice

    h.timers.fire();
    await expect(exit).resolves.toEqual({ kind: "aborted" });
    expect(h.fetchCalls[0]?.signal?.aborted).toBe(true);
    expect(h.sleeps).toEqual([RECONNECT_REBIND_JITTER_MS]);
    expect(h.timers.live).toBe(0);
  });

  test("a poll that never delivers a first frame is cut too, and climbs the ladder", async () => {
    const h = harness([{ kind: "hanging", chunks: [] }], { silenceTimeoutMs: 5000 });
    const exit = runReceiveLoop(h.deps);
    await until(() => h.timers.armed.length === 1);
    h.timers.fire();
    await expect(exit).resolves.toEqual({ kind: "aborted" });
    expect(h.sleeps).toEqual([1000]);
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

  test("aborting the caller's signal aborts the in-flight poll's own signal too", async () => {
    // The fetch gets a per-attempt signal (so the watchdog can end one poll without ending the loop);
    // the caller's abort has to reach it or `stop()` waits for the relay to close the poll.
    const h = harness([{ kind: "hanging", chunks: ["[["] }]);
    const exit = runReceiveLoop(h.deps);
    await until(() => h.fetchCalls.length === 1);
    expect(h.fetchCalls[0]?.signal?.aborted).toBe(false);
    h.controller.abort();
    await expect(exit).resolves.toEqual({ kind: "aborted" });
    expect(h.fetchCalls[0]?.signal?.aborted).toBe(true);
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
