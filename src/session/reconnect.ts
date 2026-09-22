import { StreamFramer, type RawFrame } from "../codec/framing.js";
import { parseLossless } from "../codec/json.js";

/**
 * The rebind ladder: exponential, base 2, from 1 s, capped at 30 s — `BLa = new _.AC({base: 2, kv: 1E3,
 * gC: 3E4})` (the bundle, L37139) with `_.nKa(l, a) = min(base^(a-1) * kv, gC)` (the bundle, L36139-36143). One ladder serves
 * both the stream rebind (the bundle, L37395) and the unary relay retry (the bundle, L37149).
 */
export const RECONNECT_BASE_MS = 1000;
/** See {@link RECONNECT_BASE_MS}. 30 s, not 60: the cap is Google's `gC` (the bundle, L37139). */
export const RECONNECT_CAP_MS = 30_000;

/**
 * Rebind window after an attempt that DELIVERED frames. Google sleeps `Math.random() * 1E3` — 0 to
 * 1000 ms, no ladder — whenever its attempt counter reads 1, and any received data frame resets it to 1
 * (the bundle, L37395-37399, the bundle, L37428). Only attempts that deliver nothing climb the ladder.
 */
export const RECONNECT_REBIND_JITTER_MS = 1000;

/**
 * Floor inside that window. Google's floor is zero; ours is not, and the reversal record is why. The
 * original design reconnected instantly after a clean end — a test pinned "no sleep at all, ever" — and
 * 2026-08-07 that was reversed: a relay that ends every poll immediately turned the instant reconnect into
 * an unbounded hammer loop against the account, which is how an account gets flagged. A poll that delivers
 * one frame and ends is exactly the case this window now covers, so the floor stays. 250 ms is invisible
 * against a poll that normally lives for minutes and caps the pathological case at four requests a second.
 */
export const RECONNECT_REBIND_FLOOR_MS = 250;

/** The ladder's delay after `failure` consecutive failures (1-based), `_.nKa` above. */
export function ladderDelayMs(
  failure: number,
  base = RECONNECT_BASE_MS,
  cap = RECONNECT_CAP_MS,
): number {
  return Math.min(cap, base * 2 ** (failure - 1));
}

// The gRPC codes the rebind policy branches on (`m`, the bundle, L37437-37447). 14 and 2 send Google to a
// connectivity probe; here they back off with everything else, so only these three are named.
const GRPC_NOT_FOUND = 5;
const GRPC_RESOURCE_EXHAUSTED = 8;
const GRPC_UNAUTHENTICATED = 16;

/**
 * HTTP status to gRPC code, as Google's transport classifies a failed XHR (`xpa`, the bundle, L11748-11777).
 * Anything unlisted is 2 (UNKNOWN), including 408.
 */
export function grpcCodeOfHttpStatus(status: number): number {
  switch (status) {
    case 200:
      return 0;
    case 400:
      return 3;
    case 401:
      return 16;
    case 403:
      return 7;
    case 404:
      return 5;
    case 409:
      return 10;
    case 412:
      return 9;
    case 429:
      return 8;
    case 499:
      return 1;
    case 500:
      return 2;
    case 501:
      return 12;
    case 503:
      return 14;
    case 504:
      return 4;
    default:
      return 2;
  }
}

export interface StreamRequest {
  readonly url: string;
  readonly init?: RequestInit;
}

/** Why the loop is asking for a refresh. Absent means the routine pre-attempt gate. */
export type RefreshCause = "unauthorized";

/** The silence watchdog's timer pair. Defaults to the globals; injected so tests drive it. */
export interface LoopTimers {
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(timer: unknown): void;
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
  /**
   * With no argument: runs before each attempt, e.g. to re-sign authorization against the current jar.
   * With `"unauthorized"`: the relay just answered UNAUTHENTICATED, so force a fresh token — Google runs
   * `RegisterRefresh` and rebinds (the bundle, L37443). A throw propagates out of the loop as the provider's
   * verdict.
   */
  readonly refresh?: (cause?: RefreshCause) => void | Promise<void>;
  /** Jitter source in [0, 1). Injected so tests pin the delay sequence. Defaults to Math.random. */
  readonly random?: () => number;
  readonly signal?: AbortSignal;
  readonly baseMs?: number;
  readonly capMs?: number;
  /**
   * Silence watchdog: abort the poll and rebind when no data frame (heartbeats count) has arrived for
   * this long, measured from the request going out and from every frame (the bundle, L37400-37408,
   * the bundle, L37422-37425). OFF when undefined. Google's threshold is the page-injected `B0j7sf` and is not
   * in the bundle, so there is no value to copy: set one from measurement of the heartbeat cadence.
   */
  readonly silenceTimeoutMs?: number;
  readonly timers?: LoopTimers;
}

export type LoopExit =
  | { readonly kind: "aborted" }
  | { readonly kind: "fatal"; readonly status: number };

interface AttemptResult {
  /** Data frames delivered, heartbeats included. Any at all resets the ladder (the bundle, L37428). */
  readonly frames: number;
  /** The gRPC code the attempt ended with: from the HTTP status, or the trailer; 0 for a plain end. */
  readonly code: number;
}

/** The gRPC code in the status trailer — `RpcStatus` field 1 (`vKa`, the bundle, L36374-36390). 0 when unreadable. */
function trailerCode(raw: string | null): number {
  if (raw === null) return 0;
  try {
    const parsed = parseLossless(raw);
    const code = Array.isArray(parsed) ? parsed[0] : undefined;
    return typeof code === "number" && Number.isInteger(code) ? code : 0;
  } catch {
    return 0;
  }
}

async function attempt(deps: ReceiveLoopDeps, timers: LoopTimers): Promise<AttemptResult> {
  const request = deps.buildRequest();
  // The fetch gets its own controller so the watchdog can end one poll without ending the loop; the
  // caller's signal is relayed onto it, and the listener removed after, so attempts do not accumulate.
  const controller = new AbortController();
  const outer = deps.signal;
  const relayAbort = (): void => controller.abort();
  if (outer?.aborted) controller.abort();
  else outer?.addEventListener("abort", relayAbort, { once: true });

  let frames = 0;
  let watchdog: unknown = null;
  const arm = (): void => {
    if (deps.silenceTimeoutMs === undefined) return;
    if (watchdog !== null) timers.clearTimeout(watchdog);
    watchdog = timers.setTimeout(() => controller.abort(), deps.silenceTimeoutMs);
  };

  try {
    arm();
    let res: Response;
    try {
      res = await deps.fetchImpl(request.url, { ...request.init, signal: controller.signal });
    } catch {
      return { frames, code: 0 }; // network failure; an abort lands here too and the loop re-checks the signal
    }
    if (!res.ok) {
      void res.body?.cancel().catch(() => {});
      return { frames, code: grpcCodeOfHttpStatus(res.status) };
    }
    const reader = res.body?.getReader();
    let statusRaw: string | null = null;
    const framer = new StreamFramer((frame) => {
      if (frame.kind === "data") {
        frames += 1;
        arm();
      } else statusRaw = frame.raw;
      deps.onFrame(frame);
    });
    try {
      if (reader) {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          framer.push(value);
          deps.sweep?.();
        }
      }
      // end throws on truncation. Reader-done alone is NOT a clean end: a 200 whose body dies
      // mid-stream is a failure and must not read as a verdict from the relay.
      framer.end();
      return { frames, code: trailerCode(statusRaw) };
    } catch {
      // Release the connection, as the non-ok path above does. A framer throw mid-body otherwise leaves
      // the reader locked and the body unconsumed — one leaked socket per malformed stream, accumulating
      // across reconnects.
      void reader?.cancel().catch(() => {});
      return { frames, code: 0 };
    }
  } finally {
    if (watchdog !== null) timers.clearTimeout(watchdog);
    outer?.removeEventListener("abort", relayAbort);
  }
}

/**
 * The long-poll loop: open the stream, feed the framer, reopen when it ends, back off when it fails.
 * Runs until aborted or a fatal classification; never rejects for network weather.
 *
 * The policy is Google's (`er`, the bundle, L37380-37456): an attempt that delivered any frame rebinds inside a
 * short jitter window; one that delivered none climbs the ladder; the gRPC code — from the HTTP status
 * or the in-band trailer — decides the exceptions. UNAUTHENTICATED forces one refresh and rebinds;
 * NOT_FOUND means the registration is gone and is terminal; RESOURCE_EXHAUSTED goes straight to the cap.
 */
export async function runReceiveLoop(deps: ReceiveLoopDeps): Promise<LoopExit> {
  const base = deps.baseMs ?? RECONNECT_BASE_MS;
  const cap = deps.capMs ?? RECONNECT_CAP_MS;
  const random = deps.random ?? Math.random;
  const timers: LoopTimers = deps.timers ?? {
    setTimeout: (fn, ms) => setTimeout(fn, ms),
    clearTimeout: (timer) => clearTimeout(timer as ReturnType<typeof setTimeout>),
  };
  const signal = deps.signal;
  const abortWait: Promise<void> = signal
    ? new Promise((resolve) => {
        if (signal.aborted) resolve();
        else signal.addEventListener("abort", () => resolve(), { once: true });
      })
    : new Promise(() => {});
  // Every delay is raced against abort, so `stop()` is never held behind a sleep.
  const pause = (ms: number): Promise<void> => Promise.race([deps.sleep(ms), abortWait]);
  const rebindJitterMs = (): number =>
    RECONNECT_REBIND_FLOOR_MS + (RECONNECT_REBIND_JITTER_MS - RECONNECT_REBIND_FLOOR_MS) * random();

  // Consecutive attempts without a data frame: the ladder rung. Any frame resets it (the bundle, L37428).
  let failures = 0;
  // Whether the one forced refresh has been spent since the last frame. Google grants a refresh on
  // every UNAUTHENTICATED (the bundle, L37443); a budget of one per frameless run is this tree's guard against
  // the refresh-succeeds-relay-still-refuses loop, which would otherwise hammer both endpoints forever.
  let recovered = false;

  while (true) {
    if (signal?.aborted) return { kind: "aborted" };
    deps.sweep?.();
    // NOT wrapped here, deliberately. Whether a refresh failure is transient or terminal is a judgement
    // only the provider can make — the error classes live in `session.ts`, which this module cannot
    // import without a cycle — so `refresh` swallows what it considers weather and rethrows what it
    // considers a verdict. A blanket catch here once swallowed both, converting a nameable
    // `MissingTokenDataError` into an unexplained 401 three steps later.
    await deps.refresh?.();
    const { frames, code } = await attempt(deps, timers);
    if (signal?.aborted) return { kind: "aborted" };
    if (frames > 0) {
      failures = 0;
      recovered = false;
    }

    if (code === GRPC_UNAUTHENTICATED) {
      // Refresh, then rebind after the same jitter Google applies (`g({q_: !1})`, the bundle, L37443-37444).
      // With no refresh hook there is nothing to recover with, and a second refusal in one frameless run
      // is the verdict: fatal 401, which the session reads as dead credentials.
      if (!deps.refresh || recovered) return { kind: "fatal", status: 401 };
      recovered = true;
      await deps.refresh("unauthorized");
      await pause(rebindJitterMs());
      continue;
    }
    if (code === GRPC_NOT_FOUND) {
      // "Re-registration needed" (`Zc.next()`, the bundle, L37445): the pairing is gone and no rebind fixes it.
      return { kind: "fatal", status: 404 };
    }
    if (code === 0 && frames > 0) {
      await pause(rebindJitterMs());
      continue;
    }

    failures += 1;
    const rung = ladderDelayMs(failures, base, cap);
    // 429: the server just asked for less, so ramping up to less is backwards — straight to the cap.
    const backoff = code === GRPC_RESOURCE_EXHAUSTED ? cap : rung;
    // Equal jitter, uniform in [backoff/2, backoff] — not full jitter [0, backoff]: the floor preserves
    // real spacing while the spread decorrelates a fleet. Google applies the ladder with no jitter at all.
    await pause(backoff / 2 + (backoff / 2) * random());
  }
}
