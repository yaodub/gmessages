import { StreamFramer, type RawFrame } from "../codec/framing.js";

export const RECONNECT_BASE_MS = 1000;
export const RECONNECT_CAP_MS = 60_000;

/**
 * Floor on the delay after a CLEAN stream end, before the next attempt.
 *
 * A clean end is the steady state of a long poll, so the original design reconnected instantly — and a
 * test pinned "no sleep at all, ever". Deliberately reversed 2026-08-07: `failures` resets
 * on every clean exit, so a relay that starts ending polls immediately (superseded session, maintenance)
 * turned that instant reconnect into an unbounded hammer loop against the account — which is how an
 * account gets flagged, a harm the backoff floors elsewhere in this tree exist to prevent. One second is
 * invisible against a poll that normally lives for minutes and caps the pathological case at ~1 req/s.
 */
export const RECONNECT_CLEAN_FLOOR_MS = 1_000;

export interface StreamRequest {
  readonly url: string;
  readonly init?: RequestInit;
}

export interface ReceiveLoopDeps {
  /** Required, no global default: the receive call must go through the one chokepoint. */
  readonly fetchImpl: typeof fetch;
  readonly sleep: (ms: number) => Promise<void>;
  /** Builds the receive request per attempt. Injected so this module imports no envelope types. */
  readonly buildRequest: () => StreamRequest;
  /** Receives every frame the framer emits, data and status alike. Dispatch is /009. */
  readonly onFrame: (frame: RawFrame) => void;
  /** The correlation timeout sweep (the `expireOverdue`). Called per chunk and per iteration. */
  readonly sweep?: () => void;
  /** Runs before each attempt, e.g. to re-sign authorization against the current jar. */
  readonly refresh?: () => void | Promise<void>;
  /** Jitter source in [0, 1). Injected so tests pin the delay sequence. Defaults to Math.random. */
  readonly random?: () => number;
  readonly signal?: AbortSignal;
  readonly baseMs?: number;
  readonly capMs?: number;
}

export type LoopExit =
  | { readonly kind: "aborted" }
  | { readonly kind: "fatal"; readonly status: number };

type AttemptOutcome =
  | { readonly kind: "clean" }
  | { readonly kind: "retryable" }
  | { readonly kind: "slow" }
  | { readonly kind: "unauthorized" }
  | { readonly kind: "fatal"; readonly status: number };

async function attempt(deps: ReceiveLoopDeps): Promise<AttemptOutcome> {
  const request = deps.buildRequest();
  let res: Response;
  try {
    // A conditional spread, not `signal: deps.signal`: an explicit `undefined` and an absent key are
    // different things to `RequestInit`, and only the absent one means "no signal".
    res = await deps.fetchImpl(request.url, {
      ...request.init,
      ...(deps.signal ? { signal: deps.signal } : {}),
    });
  } catch {
    return { kind: "retryable" }; // network failure; an abort lands here too and the loop re-checks the signal
  }
  if (!res.ok) {
    void res.body?.cancel().catch(() => {});
    if (res.status === 401) return { kind: "unauthorized" };
    if (res.status === 429) return { kind: "slow" };
    if (res.status === 408) return { kind: "retryable" };
    if (res.status >= 400 && res.status < 500) return { kind: "fatal", status: res.status };
    return { kind: "retryable" };
  }
  const reader = res.body?.getReader();
  try {
    const framer = new StreamFramer(deps.onFrame);
    if (reader) {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        framer.push(value);
        deps.sweep?.();
      }
    }
    // end throws on truncation. Reader-done alone is NOT a clean end: a 200 whose body dies
    // mid-stream is a failure and must reach the backoff path, not the reset path.
    framer.end();
    return { kind: "clean" };
  } catch {
    // Release the connection, as the non-ok path above does. A framer throw mid-body otherwise leaves
    // the reader locked and the body unconsumed — one leaked socket per malformed stream, accumulating
    // across reconnects.
    void reader?.cancel().catch(() => {});
    return { kind: "retryable" };
  }
}

/**
 * The long-poll loop: open the stream, feed the framer, reopen when it ends, back off when it
 * fails. Runs until aborted or a fatal classification; never rejects for network weather. The delay
 * policy lives in the constants above — flat floor on clean ends, jittered doubling on failures —
 * each with its reasoning attached.
 */
export async function runReceiveLoop(deps: ReceiveLoopDeps): Promise<LoopExit> {
  const base = deps.baseMs ?? RECONNECT_BASE_MS;
  const cap = deps.capMs ?? RECONNECT_CAP_MS;
  const random = deps.random ?? Math.random;
  const signal = deps.signal;
  const abortWait: Promise<void> = signal
    ? new Promise((resolve) => {
        if (signal.aborted) resolve();
        else signal.addEventListener("abort", () => resolve(), { once: true });
      })
    : new Promise(() => {});

  let failures = 0;

  while (true) {
    if (signal?.aborted) return { kind: "aborted" };
    deps.sweep?.();
    // NOT wrapped here, deliberately. Whether a refresh failure is transient or terminal is a judgement
    // only the provider can make — the error classes live in `session.ts`, which this module cannot
    // import without a cycle — so `refresh` swallows what it considers weather and rethrows what it
    // considers a verdict. A blanket catch here once swallowed both, converting a nameable
    // `MissingTokenDataError` into an unexplained 401 three steps later.
    await deps.refresh?.();
    const outcome = await attempt(deps);
    if (signal?.aborted) return { kind: "aborted" };
    switch (outcome.kind) {
      case "clean": {
        failures = 0;
        // A floor, not a backoff: a clean end is the steady state, not a failure, so the delay does not
        // grow — but it is no longer zero either. See RECONNECT_CLEAN_FLOOR_MS for the reversal record.
        // Raced against abort like the backoff below, so `stop()` is not held behind the floor.
        await Promise.race([deps.sleep(RECONNECT_CLEAN_FLOOR_MS), abortWait]);
        break;
      }
      case "unauthorized": {
        // Fatal on the first 401. An in-loop recovery hook existed, was never wired by the shipped
        // client, and was deleted 2026-08-07: a v1 session does not recover in place, it
        // dies with `status: 401` and the caller starts a fresh one.
        return { kind: "fatal", status: 401 };
      }
      case "fatal": {
        return { kind: "fatal", status: outcome.status };
      }
      case "slow":
      case "retryable": {
        failures += 1;
        const doubled = Math.min(cap, base * 2 ** (failures - 1));
        const backoff = outcome.kind === "slow" ? cap : doubled;
        // Equal jitter, uniform in [backoff/2, backoff] — not full jitter [0, backoff]: the
        // floor preserves real spacing while the spread decorrelates a fleet.
        const delay = backoff / 2 + (backoff / 2) * random();
        await Promise.race([deps.sleep(delay), abortWait]);
        break;
      }
    }
  }
}
