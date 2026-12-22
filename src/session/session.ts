import { GmessagesError } from "../errors.js";
import type { RawFrame } from "../codec/framing.js";
import { missingRequired, type CookieJar } from "./cookies.js";
import type { PairingState, SessionState } from "./persist.js";
import type { LoopExit, RefreshCause } from "./reconnect.js";
import { nextPollSeconds, rotationBackoffSeconds, type AdvanceOutcome } from "./rotation.js";

/** Google arms its proactive refresh at 90% of the token's own lifetime (`the bundle`). */
export const REFRESH_TIMER_FRACTION = 0.9;

/**...and gates every token-bearing request at 95% of it (`the bundle`). */
export const FRESHNESS_GATE_FRACTION = 0.95;

/** setTimeout's int32 ceiling. Google clamps to this value explicitly. */
export const MAX_TIMER_DELAY_MS = 2147483647;

/** Google's advertised `hfcr` cadence, used when an outcome carries no usable interval. */
export const DEFAULT_ROTATION_FALLBACK_SECONDS = 600;

/**
 * Cadence of the timer-driven correlation sweep. The loop also sweeps per received chunk, but a stalled
 * stream delivers no chunks, so without a clock of its own a pending request never times out. One second
 * is what Google's stream watchdog polls at (`_.ei(1E3)`, the bundle, L40747).
 */
export const CORRELATION_SWEEP_MS = 1000;

/**
 * Floor on the proactive refresh delay.
 *
 * A token already past its arm point computes a delay of zero, and a refresh that returns another such
 * token arms at zero again. With no floor that is a hot loop against the refresh endpoint, which earns a
 * rate limit and looks from the outside like this client attacking it. One second makes the worst case a
 * slow poll the caller can see in the rotation events.
 */
const MIN_REFRESH_DELAY_MS = 1_000;

/**
 * Floor on the rotation delay, for the same reason and against a wider set of inputs.
 *
 * The rotation cadence comes from the server's advertised interval or from a caller-supplied fallback,
 * so unlike the refresh delay it can be handed a zero, a negative or a NaN from outside. Any of those
 * schedule a 0 ms timer, and a rotation cycle issues two HTTP requests — a hot loop here is a fast
 * unauthenticated hammer on Google's rotation endpoint.
 */
const MIN_ROTATION_DELAY_MS = 1_000;

export interface SessionClock {
  now(): number;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(timer: unknown): void;
}

/** What `RegisterRefresh` can come back as. Each arm is a different obligation on the caller. */
export type RefreshResponse =
  /** TTL is MICROseconds, on field 2 of the token submessage. */
  | { readonly kind: "token"; readonly token: string; readonly ttlMicros: bigint }
  /** Response bool field 3: the signature timestamp was refused, field 4 carries Google's clock. */
  | { readonly kind: "clock-skew"; readonly serverTimeMicros: bigint }
  /** The token submessage is absent. Not a default, not a degraded mode. */
  | { readonly kind: "no-token-data" };

/** The policy hooks the session hands to the receive loop. Everything else is the loop's own. */
export interface ReceiveStreamOptions {
  readonly signal: AbortSignal;
  readonly onFrame: (frame: RawFrame) => void;
  /** The registry's `expireOverdue`, driven per chunk and per iteration by the loop. */
  readonly sweep: () => void;
  /**
   * Runs before every attempt: every attempt bears the token, so every attempt is gated. With
   * `"unauthorized"` the relay just refused the token, and the refresh is forced past the gate.
   */
  readonly refresh: (cause?: RefreshCause) => Promise<void>;
  /** The loop's silence watchdog, off when absent. See `SessionOptions.silenceTimeoutMs`. */
  readonly silenceTimeoutMs?: number;
}

export interface SessionTransport {
  /**
   * The `messages.google.com/web/config` identity probe. Names the account when the body carries an
   * address, and is NOT a liveness check: that endpoint answers 200 with a parseable body when sent no
   * cookies at all, so a non-null result proves nothing about the jar. `checkLiveness` asks an
   * authenticated call instead.
   */
  probeAccountEmail(): Promise<string | null>;
  /** `RegisterRefresh`, signed against `signedAtMicros`. Signing itself belongs to the pairing layer. */
  registerRefresh(signedAtMicros: bigint): Promise<RefreshResponse>;
  /** One run of the loop: opens the long poll and returns its classified exit. */
  runReceiveStream(options: ReceiveStreamOptions): Promise<LoopExit>;
}

export interface Rotator {
  /** One rotation cycle against the jar the session currently holds. */
  cycle(jar: CookieJar): Promise<AdvanceOutcome>;
}

/** The subset of the store the facade uses. `SessionStore` satisfies it structurally. */
export interface SessionStateStore {
  readonly state: SessionState;
  setJar(jar: CookieJar): void;
  setPairing(pairing: PairingState): void;
  flush(): Promise<void>;
  /** Ignore every later mutation. Called once, after the final flush, so nothing writes past shutdown. */
  close(): void;
}

/** The subset of the registry the facade drives. Response type stays the caller's business. */
export interface CorrelationSink {
  expireOverdue(): unknown;
  failAll(reason: Error): unknown;
}

/**
 * Why a session stopped being usable, from `finished()` or `onDead`. Safe to log — no arm carries a
 * credential. Two arms name a recovery: `jar-dead` means the cookies no longer authenticate and the
 * recovery is a fresh session import, not a retry; `unpaired` means the relay or the phone revoked the
 * pairing (gRPC NOT_FOUND, "re-registration needed", the bundle, L40794), so a fresh jar will not help and only
 * re-pairing will. `preempted` means another client took the active session; `source` says whether a
 * user-alert push or a response's not-active flag said so, and `alertType` carries the alert's type. Either
 * signal counts only for THIS session's id, so a restart that retires its predecessor does not report it.
 * `attestation-required` means the relay refused a token refresh until the client proves, through BotGuard,
 * that it is a real browser (gRPC PERMISSION_DENIED with TachyonError 49). On a running session this
 * library never answers that: there is no person to mint an attestation, so neither a retry nor a fresh
 * jar helps. Pairing is different, see `pairFromCookies`' `onAttestationRequired`.
 */
export type DeathReason =
  | { readonly kind: "jar-dead" }
  | { readonly kind: "stream-fatal"; readonly status: number }
  | { readonly kind: "stream-error"; readonly error: unknown }
  | { readonly kind: "refresh-failed"; readonly error: unknown }
  | { readonly kind: "unpaired" }
  | { readonly kind: "attestation-required" }
  | { readonly kind: "preempted"; readonly source: "alert" | "response"; readonly alertType?: number };

/**
 * `AdvanceOutcome` with the jar stripped, per arm. Rotation events are documented as safe to log
 * (SECURITY.md), and an `AdvanceOutcome` carries the whole cookie jar — logging one writes master
 * Google cookies to whatever sink the caller wired. Cookie NAMES (`advanced`, `touched`) may appear
 * in events; values never do.
 */
/** @internal */
type StripJar<T> = T extends { readonly jar: CookieJar } ? Omit<T, "jar"> : never;
/** A rotation outcome as it reaches a caller: every {@link RotationEvent} `cycle` arm, minus the jar. */
export type RotationOutcome = StripJar<AdvanceOutcome>;

/**
 * Redaction boundary between the rotator and the caller's event sink. An explicit per-arm rebuild
 * rather than rest-destructuring, so a field added to `AdvanceOutcome` later stays OUT of events
 * until someone decides it belongs there — a redaction boundary fails closed.
 */
function stripJar(outcome: AdvanceOutcome): RotationOutcome {
  switch (outcome.kind) {
    case "advanced":
      return {
        kind: "advanced",
        advanced: outcome.advanced,
        retryAfterSeconds: outcome.retryAfterSeconds,
      };
    case "not-due":
      return { kind: "not-due", retryAfterSeconds: outcome.retryAfterSeconds };
    case "no-effect":
      return {
        kind: "no-effect",
        touched: outcome.touched,
        retryAfterSeconds: outcome.retryAfterSeconds,
      };
    case "refused":
      return {
        kind: "refused",
        status: outcome.status,
        userAgentRejected: outcome.userAgentRejected,
        retryAfterSeconds: outcome.retryAfterSeconds,
      };
  }
}

/**
 * Cookie-rotation outcomes and stall verdicts, from `onRotation`. Safe to log: `cycle` carries a
 * {@link RotationOutcome}, which is redacted to cookie names at most — never values. A long-running
 * caller should log these; a dying session is invisible without them.
 */
export type RotationEvent =
  | { readonly kind: "cycle"; readonly outcome: RotationOutcome }
  | { readonly kind: "error"; readonly error: unknown }
  /**
   * The session is dying and polling will not recover it. Surfaced ONCE per stall, so an outage degrades
   * to a clear re-import prompt rather than silence.
   *
   * Two signatures, because a jar can fail to advance in two different ways and only one of them offers
   * tokens at all:
   *
   * - `no-effect`: tokens keep being offered and spent, and the freshness cookie will not move. A healthy
   *   session never does this; a short run is unambiguous and fires well before the ~2h death.
   * - `no-advance`: nothing has advanced for too long. This is the shape CONTENTION takes — a second
   *   rotator on the same account session wins the token and this one receives token-less stubs forever,
   *   which each look like an ordinary `not-due`. No single cycle is suspicious, so only elapsed time
   *   distinguishes it from a quiet period.
   *
   * Either way the fix is the same: re-import a fresh jar and be its only rotator.
   */
  | {
      readonly kind: "stalled";
      readonly reason: "no-effect";
      readonly noEffectCycles: number;
    }
  | {
      readonly kind: "stalled";
      readonly reason: "no-advance";
      readonly sinceLastAdvanceMs: number;
    };

/**
 * Consecutive no-effect rotations before the session counts as dying. Three: one no-effect is a
 * timing coincidence, but a superseded session was measured to no-effect on EVERY
 * offered token, so a short run is unambiguous and fires well before the ~2h death.
 */
const STALL_THRESHOLD = 3;

/**
 * How long without ANY advance before the session counts as dying.
 *
 * Sixty minutes, bounded on both sides by measurement. A healthy jar is offered a token roughly every 20
 * to 30 minutes, so a threshold at thirty fires on the quiet end of normal, which is what the previous
 * value did. The far bound is the ~105 minute mark where a scraped jar has been seen to die, after which
 * a warning describes a corpse. Sixty clears both, and the earlier justification for thirty rested on an
 * hour-long token when the measured lifetime is twenty-four hours.
 *
 * Cycles cannot be counted instead of time: the poll interval is whatever the server advertises, so the
 * same number of quiet cycles can span minutes or hours.
 */
export const NO_ADVANCE_STALL_MS = 60 * 60 * 1000;

/** The rotation endpoint's rate limit. Recoverable by waiting, so it is not a stall verdict. */
const HTTP_TOO_MANY_REQUESTS = 429;

export type SessionStatus = "live" | "dead" | "stopped";

export interface SessionOptions {
  readonly transport: SessionTransport;
  readonly store: SessionStateStore;
  readonly rotator: Rotator;
  readonly clock: SessionClock;
  readonly correlation: CorrelationSink;
  readonly onFrame: (frame: RawFrame) => void;
  /**
   * Fires once when the session stops being usable. There is no in-process recovery: the caller stops,
   * re-imports a fresh session file, and reconnects. (An in-place jar swap existed, was unreachable
   * through the public API, and was deleted 2026-08-07; re-adding it is a designed
   * feature for whenever something real needs unattended recovery.)
   */
  readonly onDead: (reason: DeathReason) => void;
  /** Rotation outcomes and stall verdicts. A dying session is invisible without this. */
  readonly onRotation?: (event: RotationEvent) => void;
  readonly rotationFallbackSeconds?: number;
  /**
   * Silence watchdog for the receive stream: rebind when no frame (heartbeats count) has arrived for
   * this long. OFF by default. Google's threshold is page-injected (`B0j7sf`, the bundle, L45828) and not in the
   * bundle, so there is no value to copy — set one from a measured heartbeat cadence, with margin.
   */
  readonly silenceTimeoutMs?: number;
}

export class MissingCookiesError extends GmessagesError {
  constructor(readonly missing: readonly string[]) {
    super(`jar is missing required cookies: ${missing.join(", ")}`);
    this.name = "MissingCookiesError";
  }
}

export class NotPairedError extends GmessagesError {
  constructor() {
    super("session state carries no pairing");
    this.name = "NotPairedError";
  }
}

/**
 * The relay demanded a client attestation (BotGuard) before it would issue a token, and none it accepts
 * was supplied.
 *
 * From `pairFromCookies`: no `onAttestationRequired` was given, it resolved with null, or the relay refused
 * the one retry that carried its result. From `connect()` and on a running session: always terminal,
 * because nothing there asks a person. This library does not run BotGuard. It carries an attestation a
 * person minted in their own browser, at pairing only: see docs/ATTESTATION.md.
 */
export class AttestationRequiredError extends GmessagesError {
  constructor() {
    super(
      "the relay requires a browser attestation (BotGuard) for this account and none it accepts was " +
        "supplied: gRPC PERMISSION_DENIED with TachyonError 49. At pairing, a person can mint one in their " +
        "own browser (see onAttestationRequired)",
    );
    this.name = "AttestationRequiredError";
  }
}

export class JarDeadError extends GmessagesError {
  constructor() {
    super("these cookies no longer authenticate: the relay refused them with HTTP 401");
    this.name = "JarDeadError";
  }
}

/**
 * Does this error say the credentials were refused, as opposed to anything else going wrong?
 *
 * Structural rather than an `instanceof`: the transport layer owns `TransportError` and importing it
 * here would point the session at the module that is meant to sit underneath it. The `kind` discriminant
 * is the transport's public contract, and a 401 status is checked too so a renamed kind cannot silently
 * turn every dead jar into a healthy one.
 */
function isUnauthorized(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const candidate = error as { kind?: unknown; status?: unknown };
  return candidate.kind === "unauthorized" || candidate.status === 401;
}

/**
 * Is this the relay's attestation challenge (PERMISSION_DENIED plus TachyonError 49)? Structural for the same
 * reason as {@link isUnauthorized}. The transport exports the same check as `isAttestationChallenge`, and the
 * code is `TACHYON_ERROR_ATTESTATION_REQUIRED` there.
 */
function isAttestationRequired(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const candidate = error as { tachyonErrorCode?: unknown; grpcStatus?: unknown; status?: unknown };
  return (
    candidate.tachyonErrorCode === 49 &&
    (candidate.grpcStatus === "PERMISSION_DENIED" || candidate.status === 403)
  );
}

/**
 * Does this error say the registration no longer exists? HTTP 404 is gRPC NOT_FOUND (`Pda`, the bundle, L2467),
 * which Google's client treats as "re-registration needed" (the bundle, L40794). Structural, as above.
 */
function isNotFound(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  return (error as { status?: unknown }).status === 404;
}

export class MissingTokenDataError extends GmessagesError {
  constructor() {
    super("RegisterRefresh returned no token data");
    this.name = "MissingTokenDataError";
  }
}

export class ClockSkewError extends GmessagesError {
  constructor(readonly serverTimeMicros: bigint) {
    super(`RegisterRefresh refused the server's own timestamp ${serverTimeMicros}`);
    this.name = "ClockSkewError";
  }
}

export class SessionDeadError extends GmessagesError {
  constructor(readonly reason: DeathReason) {
    super(`session is dead: ${reason.kind}`);
    this.name = "SessionDeadError";
  }
}

export class SessionStoppedError extends GmessagesError {
  constructor() {
    super("session is stopped");
    this.name = "SessionStoppedError";
  }
}

interface HeldToken {
  readonly value: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
}

/**
 * A live session: the facade over the store (jar and pairing), the transport, the receive loop and the
 * correlation registry. It owns the lifecycle — token refresh, cookie rotation, stall detection, death —
 * and nothing else; recovery from death is a fresh session, not a method here.
 */
export class Session {
  private readonly transport: SessionTransport;
  private readonly store: SessionStateStore;
  private readonly rotator: Rotator;
  private readonly clock: SessionClock;
  private readonly correlation: CorrelationSink;
  private readonly onFrame: (frame: RawFrame) => void;
  private readonly onDead: (reason: DeathReason) => void;
  private readonly onRotation: ((event: RotationEvent) => void) | undefined;
  private readonly rotationFallbackSeconds: number;
  /** The interval the last rotation cycle was scheduled on; what a failed cycle doubles from. */
  private rotationIntervalSeconds: number;
  private readonly silenceTimeoutMs: number | undefined;

  private currentStatus: SessionStatus = "live";
  private token: HeldToken | null = null;
  private refreshInFlight: Promise<void> | null = null;
  private rotationTimer: unknown = null;
  private refreshTimer: unknown = null;
  private sweepTimer: unknown = null;
  private streamAbort: AbortController | null = null;
  private streamRun: Promise<void> | null = null;
  // Identifies the current rotation loop. `startRotator` bumps it; each `rotationCycle` carries the
  // value it was launched with and bails when it no longer matches. With in-place revival deleted,
  // there is one loop per session lifetime, so the epoch is currently constant — it
  // stays because it is the guard revival would need back, and because it makes "this cycle still owns
  // the loop" checkable across every await regardless of how the session got here.
  private rotationEpoch = 0;
  // Consecutive no-effect rotations (token offered, SIDTS frozen). A run of them is a dying session's
  // signature, and `stalled` fires once when it crosses STALL_THRESHOLD.
  private noEffectStreak = 0;
  // One flag per reason. Sharing one made whichever fired first suppress the other permanently, so a
  // caller could be told the vaguer of two available diagnoses and never the sharper.
  private noEffectSignaled = false;
  private noAdvanceSignaled = false;
  /**
   * When the freshness cookie last moved, or when the session started.
   *
   * Seeded at start rather than left null so a session that never advances at all is caught by the same
   * clock as one that stops advancing — those are the same failure and should not need two code paths.
   */
  private lastAdvanceAtMs: number;

  private constructor(options: SessionOptions) {
    this.transport = options.transport;
    this.store = options.store;
    this.rotator = options.rotator;
    this.clock = options.clock;
    this.correlation = options.correlation;
    this.onFrame = options.onFrame;
    this.onDead = options.onDead;
    this.onRotation = options.onRotation;
    this.silenceTimeoutMs = options.silenceTimeoutMs;
    // Sanitised at the door rather than at each use. This is a public option, so a 0, a negative or a
    // NaN arrives from outside; every one of them becomes a 0 ms rotation timer, and a rotation cycle
    // issues two HTTP requests. Rejecting the bad value here means the loop downstream can trust it.
    const fallback = options.rotationFallbackSeconds;
    this.rotationFallbackSeconds =
      fallback !== undefined && Number.isFinite(fallback) && fallback > 0
        ? fallback
        : DEFAULT_ROTATION_FALLBACK_SECONDS;
    this.rotationIntervalSeconds = this.rotationFallbackSeconds;
    this.lastAdvanceAtMs = options.clock.now();
  }

  /**
   * Check the jar, prove it is alive, start the rotator, acquire a token, open the stream.
   * Resolves to a running session or rejects having left nothing behind.
   */
  static async connect(options: SessionOptions): Promise<Session> {
    const session = new Session(options);
    await session.start();
    return session;
  }

  get status(): SessionStatus {
    return this.currentStatus;
  }

  get state(): SessionState {
    return this.store.state;
  }

  /** Token timing without the token. Null until one is held. */
  get tokenLifetime(): { readonly issuedAtMs: number; readonly expiresAtMs: number } | null {
    if (!this.token) return null;
    return { issuedAtMs: this.token.issuedAtMs, expiresAtMs: this.token.expiresAtMs };
  }

  /**
   * The hard gate every token-bearing request passes through. Proportional to the token's own
   * lifetime, so a short token is refused early instead of at a fixed distance from expiry.
   */
  isTokenFresh(): boolean {
    const token = this.token;
    if (!token) return false;
    // Google rejects a non-positive lifetime outright, before computing any fraction.
    if (token.expiresAtMs < token.issuedAtMs) return false;
    const lifetimeMs = token.expiresAtMs - token.issuedAtMs;
    return this.clock.now() < token.issuedAtMs + lifetimeMs * FRESHNESS_GATE_FRACTION;
  }

  /** Return a token that passes the gate, refreshing first if the held one does not. */
  async ensureFreshToken(): Promise<string> {
    if (!this.isTokenFresh()) await this.refreshNow();
    const token = this.token;
    if (!token) throw new MissingTokenDataError();
    return token.value;
  }

  /**
   * Classify the jar by trying an AUTHENTICATED call. A dead verdict kills the session on the spot.
   *
   * This used to ask `/web/config` for an account identity, and that endpoint cannot answer the
   * question. Measured 2026-08-06: it returns HTTP 200 and a parseable body carrying a build label
   * when sent NO COOKIES AT ALL. So the old check could never report `jar-dead` — the fallback identity
   * was always there, every jar read as alive, and a dead one surfaced later as a bare `HTTP 401` from
   * the refresh with nothing naming the cause.
   *
   * Requiring an EMAIL instead would re-break what the build-label fallback was added to fix, because a
   * live config body need not carry one either. The endpoint is uninformative in both directions, so it
   * is no longer the oracle. `RegisterRefresh` is: it authenticates, and its 401 is unambiguous.
   */
  async checkLiveness(): Promise<"alive" | "dead"> {
    try {
      await this.refreshNow();
      return "alive";
    } catch (error) {
      // Only an authorization failure means the jar. A network blip or a clock skew is not a verdict
      // about credentials, and killing the session on one would turn weather into death.
      if (isAttestationRequired(error)) {
        this.die({ kind: "attestation-required" });
        return "dead";
      }
      if (!isUnauthorized(error)) throw error;
      this.die({ kind: "jar-dead" });
      return "dead";
    }
  }

  /**
   * Ask the relay whether the login still works, and nothing else. Three states because two are not
   * enough: a network failure or a 5xx says nothing about the login, and reporting `expired` for one
   * sends a caller to re-export cookies that were fine (measured live). `expired` kills the session with
   * `jar-dead`, as `checkLiveness` does; `unknown` leaves it exactly as it was.
   */
  async probeLiveness(): Promise<"alive" | "expired" | "unknown"> {
    try {
      await this.refreshNow();
      return "alive";
    } catch (error) {
      if (!isUnauthorized(error)) return "unknown";
      this.die({ kind: "jar-dead" });
      return "expired";
    }
  }

  /** Release the stream, both timers and every pending request, then write state out. */
  async stop(): Promise<void> {
    if (this.currentStatus === "stopped") return;
    this.currentStatus = "stopped";
    this.stopTimers();
    await this.abortStream();
    this.correlation.failAll(new SessionStoppedError());
    await this.flushAndSeal();
  }

  /**
   * Tear down exactly as `stop()` does — stream aborted and awaited, timers cleared, pending requests
   * failed, store flushed and sealed — but as a DEATH: `reason` reaches `onDead` and the status reads
   * `dead`. For verdicts that arrive on the stream itself rather than from the loop: the phone revoking
   * the pairing (`unpaired`), another client taking the active session (`preempted`). Idempotent, and a
   * no-op after `stop()` or after any death.
   */
  async terminate(reason: DeathReason): Promise<void> {
    if (this.currentStatus !== "live") return;
    this.die(reason);
    await this.abortStream();
    await this.flushAndSeal();
  }

  private async flushAndSeal(): Promise<void> {
    try {
      await this.store.flush();
    } finally {
      // Seal the store even if the final flush REJECTED. Sealing is what stops work still unwinding — a
      // rotation response absorbing cookies, a refresh resolving — from re-dirtying the store and arming
      // a debounce timer that keeps the process alive and rewrites the file after this returned. A disk
      // failure is exactly when that trailing work is most likely, so skipping the seal on rejection
      // left the hazard open in the one case it most needed closing. The flush error still propagates.
      this.store.close();
    }
  }

  private async start(): Promise<void> {
    const { jar, pairing } = this.store.state;
    const missing = missingRequired(jar);
    if (missing.length > 0) {
      this.currentStatus = "stopped";
      throw new MissingCookiesError(missing);
    }
    if (!pairing) {
      this.currentStatus = "stopped";
      throw new NotPairedError();
    }

    // No config probe here any more. It cannot tell a live jar from a dead one (see `checkLiveness`),
    // so gating on it only ever produced false confidence: connect proceeded regardless and the real
    // failure arrived from the refresh below as an unexplained 401. The refresh IS the check.

    // The rotator starts WITH the session, before anything slower. Rotation is a refresh, not a
    // resurrection: against a jar that has already died it returns 403, so a rotator started when
    // one is first needed can never catch up.
    this.startRotator();

    try {
      await this.ensureFreshToken();
    } catch (error) {
      this.currentStatus = "stopped";
      this.stopTimers();
      // Name the cause. A 401 from the first authenticated call means these credentials are finished,
      // and `JarDeadError` says so; re-throwing the raw transport error leaves a caller to guess
      // between dead cookies, a revoked pairing and a broken relay.
      if (isAttestationRequired(error)) throw new AttestationRequiredError();
      throw isUnauthorized(error) ? new JarDeadError() : error;
    }

    this.startStream();
  }

  private startRotator(): void {
    const epoch = ++this.rotationEpoch;
    void this.rotationCycle(epoch);
  }

  /** True while this cycle still owns the rotation loop: the session is live and no newer loop started. */
  private rotationCurrent(epoch: number): boolean {
    return this.currentStatus === "live" && epoch === this.rotationEpoch;
  }

  private async rotationCycle(epoch: number): Promise<void> {
    if (!this.rotationCurrent(epoch)) return;

    let outcome: AdvanceOutcome | null = null;
    let failure: unknown;
    let failed = false;
    try {
      outcome = await this.rotator.cycle(this.store.state.jar);
    } catch (error) {
      // Captured, not emitted yet: the ownership check below has to come FIRST. Emitting here would
      // report a failure of a jar the session may no longer be using to a caller already told the
      // session died.
      failure = error;
      failed = true;
    }
    // Re-check AFTER the await: the session may have died or been stopped, or a newer loop may
    // have started, while `rotator.cycle` was in flight. Any of those means this cycle no longer owns the loop.
    if (!this.rotationCurrent(epoch)) return;
    if (failed) this.emitRotation({ kind: "error", error: failure });

    // A cycle that THREW doubles the interval it was running on (Google's rotation bundle does the
    // same on error, floored at 60 s — `rotationBackoffSeconds`), so a broken endpoint is polled
    // ever more slowly instead of at the fallback cadence forever. A cycle that returned resets to
    // what the server named.
    let seconds = failed
      ? rotationBackoffSeconds(this.rotationIntervalSeconds)
      : this.rotationFallbackSeconds;
    if (outcome) {
      // outcome.jar is NOT persisted here: absorption happens at the transport
      // chokepoint, which already handed the rotated jar to the store through onJarUpdate. Writing
      // it again from the rotator's return value makes two writers over one rotation response.
      // They converge whenever a single request is in flight, which is why this looked correct,
      // but the silent-downgrade race the module describes stays reachable under concurrency.
      // Removing the write loses nothing: the sink has already persisted it.
      seconds = nextPollSeconds(outcome, this.rotationFallbackSeconds);
      this.emitRotation({ kind: "cycle", outcome: stripJar(outcome) });

      // Dying-session detection. `no-effect` = a token was spent and SIDTS
      // did not move; a healthy session never does this. A run of them means the jar is superseded
      // or the browser was device-bound mid-run, and polling cannot recover it — signal once so the
      // caller can prompt a re-import rather than poll a corpse forever. Any advance clears it.
      // Only an ADVANCE is evidence of health. `not-due` used to clear both counters, which made the
      // detector blind to the two failures it exists for: a contended jar receives nothing but `not-due`
      // forever, and a superseded one alternates `not-due` with `no-effect` so no streak ever accumulates.
      if (outcome.kind === "advanced") {
        this.noEffectStreak = 0;
        this.noEffectSignaled = false;
        this.noAdvanceSignaled = false;
        this.lastAdvanceAtMs = this.clock.now();
      } else if (outcome.kind === "no-effect") {
        this.noEffectStreak += 1;
        if (this.noEffectStreak >= STALL_THRESHOLD && !this.noEffectSignaled) {
          this.noEffectSignaled = true;
          this.emitRotation({
            kind: "stalled",
            reason: "no-effect",
            noEffectCycles: this.noEffectStreak,
          });
        }
      }
    }

    // Outside the outcome branch on purpose. A cycle that THROWS every time advances nothing either, and
    // a caller hearing only `error` events would never be told the session is finished.
    //
    // Backpressure is the one exception. A `refused` carrying 429 is the server asking for a slower poll
    // and the advertised interval is already honoured — measured 2026-08-07 by polling every four seconds
    // and being refused on every cycle after the first, which ADVANCED. Counting that would tell a caller
    // to re-import a jar that works.
    const rateLimited =
      outcome !== null && outcome.kind === "refused" && outcome.status === HTTP_TOO_MANY_REQUESTS;
    const sinceLastAdvanceMs = this.clock.now() - this.lastAdvanceAtMs;
    if (!rateLimited && sinceLastAdvanceMs >= NO_ADVANCE_STALL_MS && !this.noAdvanceSignaled) {
      this.noAdvanceSignaled = true;
      this.emitRotation({ kind: "stalled", reason: "no-advance", sinceLastAdvanceMs });
    }

    // Clamp both ends, as the refresh timer already does. Above: an interval beyond the int32 ceiling
    // wraps to ~1 ms and spins the loop hot. Below: a floor of ZERO *is* that hot loop, not a guard
    // against it — a rotation cycle is two HTTP requests, so a 0 ms timer hammers the relay as fast as
    // the network allows. `seconds` is finite and positive by the time it arrives: `nextPollSeconds`
    // rejects non-positive intervals and the constructor sanitizes the caller-supplied fallback.
    const delayMs = Math.min(Math.max(seconds * 1000, MIN_ROTATION_DELAY_MS), MAX_TIMER_DELAY_MS);
    this.rotationIntervalSeconds = seconds;
    this.rotationTimer = this.clock.setTimeout(() => {
      this.rotationTimer = null;
      void this.rotationCycle(epoch);
    }, delayMs);
  }

  /**
   * Deliver a rotation event, swallowing a throwing listener. Same contract as `onEvent`: a consumer's
   * bad handler must not become an unhandled rejection (this runs in a `void`-ed async cycle) or, worse,
   * abort the scheduling below it and stop rotation for the life of the session. The listener's failure
   * is its own; the loop keeps its footing.
   */
  private emitRotation(event: RotationEvent): void {
    if (!this.onRotation) return;
    try {
      this.onRotation(event);
    } catch {
      // Intentionally swallowed — see the method doc. A rotation listener is a notification sink, and a
      // sink that throws is a bug in the sink, not a reason to stop rotating a live session.
    }
  }

  private refreshNow(): Promise<void> {
    const run = (this.refreshInFlight ??= this.performRefresh());
    return run.finally(() => {
      if (this.refreshInFlight === run) this.refreshInFlight = null;
    });
  }

  private async performRefresh(): Promise<void> {
    let signedAtMicros = BigInt(Math.floor(this.clock.now())) * 1000n;
    let retried = false;
    for (;;) {
      const response = await this.transport.registerRefresh(signedAtMicros);
      if (response.kind === "token") {
        this.installToken(response.token, response.ttlMicros);
        return;
      }
      if (response.kind === "clock-skew") {
        // Exactly one re-sign, against the server's own clock. Google errors on a second skew;
        // looping would sign forever against a target that is allowed to keep moving.
        if (retried) throw new ClockSkewError(response.serverTimeMicros);
        retried = true;
        signedAtMicros = response.serverTimeMicros;
        continue;
      }
      // Absent token data is a hard error in Google's client, never a default. A substituted TTL
      // turns a failure this client could report now into a session that works and then 401s.
      throw new MissingTokenDataError();
    }
  }

  private installToken(value: string, ttlMicros: bigint): void {
    const issuedAtMs = this.clock.now();
    const expiresAtMs = issuedAtMs + Number(ttlMicros) / 1000; // TTL is microseconds
    this.token = { value, issuedAtMs, expiresAtMs };
    // The store write is UNCONDITIONAL, and that is load-bearing. This method is the only writer of
    // `pairing.tachyonToken`, and the store — not `this.token` — is what authenticates the receive
    // stream and signs every RegisterRefresh. Skipping the write for a non-live session (tried, wrong)
    // desynchronises the two: a refresh that resolves just after the stream died leaves the session
    // holding the new token and the store holding the old one, so the token never reaches disk and the
    // next process start fails against perfectly good cookies.
    //
    // Writing after `stop()` is prevented at the store instead (`SessionStore.close`), which is the
    // right altitude for it: one flag on the object being written, not a status check at each writer.
    const pairing = this.store.state.pairing;
    if (pairing) this.store.setPairing({ ...pairing, tachyonToken: value });
    this.armRefreshTimer();
  }

  private armRefreshTimer(): void {
    this.clearRefreshTimer();
    const token = this.token;
    if (!token || this.currentStatus !== "live") return;
    const lifetimeMs = token.expiresAtMs - token.issuedAtMs;
    // Proportional, not a fixed buffer: the arm point moves with the token's own lifetime, so a
    // short token is refreshed early rather than long after it went stale.
    const armAtMs = token.issuedAtMs + lifetimeMs * REFRESH_TIMER_FRACTION;
    const delayMs = Math.min(
      Math.max(armAtMs - this.clock.now(), MIN_REFRESH_DELAY_MS),
      MAX_TIMER_DELAY_MS,
    );
    this.refreshTimer = this.clock.setTimeout(() => {
      this.refreshTimer = null;
      // Unconditional: at 90% the gate still reads fresh, so going through it would do nothing.
      void this.refreshNow().catch((error: unknown) => this.onProactiveRefreshError(error));
    }, delayMs);
  }

  /**
   * A proactive refresh failed. It fired at REFRESH_TIMER_FRACTION of the token's life, so the CURRENT
   * token is still valid for the remainder — dying now throws that away (hours, for a long token) over
   * what is usually a transient hiccup. So: an auth failure means the credentials are finished and the
   * session dies; anything else is retried inside the window the token has left, and only a token that
   * actually runs out while retries keep failing ends the session.
   */
  private onProactiveRefreshError(error: unknown): void {
    if (this.currentStatus !== "live") return;
    const token = this.token;
    const remainingMs = token ? token.expiresAtMs - this.clock.now() : 0;
    if (isAttestationRequired(error)) {
      // Before the auth check, though a 403 is not a 401 anyway: retrying inside the token's remaining
      // life only re-asks a question whose answer is a BotGuard token this library cannot produce.
      this.die({ kind: "attestation-required" });
      return;
    }
    if (isUnauthorized(error)) {
      // Dead credentials, reported as `jar-dead` — the same verdict `checkLiveness`, `start` and the
      // stream handler give, and the one a consumer keys on to prompt the documented recovery: stop,
      // re-import a fresh session, reconnect. This is the path that essentially always fires first (the
      // proactive timer arms at 90% of the token's life, before the stream's own refresh), so `jar-dead`
      // must be reachable HERE or dead cookies — the single most common real failure — would never
      // surface it.
      this.die({ kind: "jar-dead" });
      return;
    }
    if (isNotFound(error)) {
      // NOT_FOUND from RegisterRefresh: the registration is gone (the bundle, L40794), so no later attempt can
      // mint a token. Retrying to expiry, as before, only postponed the verdict and hid its name.
      this.die({ kind: "unpaired" });
      return;
    }
    if (!token || remainingMs <= MIN_REFRESH_DELAY_MS) {
      // The token ran out of life while transient retries kept failing: now it is fatal.
      this.die({ kind: "refresh-failed", error });
      return;
    }
    // Retry within what life the token has left — never past its expiry, bounded against the int32
    // ceiling — accelerating as expiry nears because `remainingMs` shrinks with each failed attempt.
    const delayMs = Math.min(Math.max(remainingMs / 4, MIN_REFRESH_DELAY_MS), MAX_TIMER_DELAY_MS);
    this.clearRefreshTimer();
    this.refreshTimer = this.clock.setTimeout(() => {
      this.refreshTimer = null;
      void this.refreshNow().catch((err: unknown) => this.onProactiveRefreshError(err));
    }, delayMs);
  }

  private startStream(): void {
    const controller = new AbortController();
    this.streamAbort = controller;
    this.streamRun = this.transport
      .runReceiveStream({
        signal: controller.signal,
        onFrame: this.onFrame,
        sweep: () => {
          this.correlation.expireOverdue();
        },
        ...(this.silenceTimeoutMs !== undefined ? { silenceTimeoutMs: this.silenceTimeoutMs } : {}),
        refresh: async (cause) => {
          try {
            // Forced past the freshness gate on `"unauthorized"`: the relay has just refused a token the
            // gate still reads as fresh, and Google answers that with RegisterRefresh then a rebind
            // (the bundle, L40791-40792).
            if (cause === "unauthorized") await this.refreshNow();
            else await this.ensureFreshToken();
          } catch (error) {
            // Classify HERE, where the error types are defined. The loop calls this before every
            // attempt and outside its outcome switch, so an unfiltered throw kills an otherwise-healthy
            // session over one transient hiccup — while an unfiltered CATCH is just as wrong, letting
            // the attempt proceed on a stale token and surface as a bare 401 that names nothing.
            //
            // Terminal: dead credentials, a gone registration, absent token data (a hard error in
            // Google's client, never a default) and a clock skew that survived its one re-sign.
            // Everything else is weather: the held token is very likely still valid, and if it is not,
            // the attempt answers `unauthorized` and the loop's own recovery path handles it with the
            // cause intact.
            if (
              isAttestationRequired(error) ||
              isUnauthorized(error) ||
              isNotFound(error) ||
              error instanceof MissingTokenDataError ||
              error instanceof ClockSkewError
            ) {
              throw error;
            }
          }
        },
      })
      .then(
        (exit) => {
          this.handleStreamExit(exit);
        },
        (error: unknown) => {
          // Name the cause rather than reporting every loop rejection as an opaque `stream-error`. The
          // rejection this path sees is almost always the pre-attempt refresh rethrowing a verdict, and
          // expiring cookies mid-run — the single most common real failure — is exactly the case a
          // caller must be able to tell apart: `jar-dead` is what prompts the documented recovery, a
          // fresh session import. `checkLiveness` and `start` already classify this way, and the
          // proactive-refresh timer already reports `refresh-failed` for the identical failure, so
          // without this the DeathReason depended on which noticed first.
          if (isAttestationRequired(error)) this.die({ kind: "attestation-required" });
          else if (isUnauthorized(error)) this.die({ kind: "jar-dead" });
          else if (isNotFound(error)) this.die({ kind: "unpaired" });
          else if (error instanceof MissingTokenDataError || error instanceof ClockSkewError) {
            this.die({ kind: "refresh-failed", error });
          } else this.die({ kind: "stream-error", error });
        },
      );
    this.armSweepTimer();
  }

  private handleStreamExit(exit: LoopExit): void {
    // "aborted" only ever happens because this client asked.
    if (exit.kind !== "fatal") return;
    // The loop has already spent its one refresh-and-rebind on a 401, so a 401
    // that reaches here survived it: the credentials are finished, the verdict every other path gives.
    // A 404 is gRPC NOT_FOUND, "re-registration needed" (the bundle, L40794): the pairing is gone.
    if (exit.status === 401) this.die({ kind: "jar-dead" });
    else if (exit.status === 404) this.die({ kind: "unpaired" });
    else this.die({ kind: "stream-fatal", status: exit.status });
  }

  /**
   * The loop sweeps per received chunk; this sweeps on the clock, so a request pending against a
   * stalled stream still times out. Re-armed per tick rather than an interval: `SessionClock` has no
   * interval, and one timer at a time is one thing to clear.
   */
  private armSweepTimer(): void {
    if (this.currentStatus !== "live") return;
    this.sweepTimer = this.clock.setTimeout(() => {
      this.sweepTimer = null;
      this.correlation.expireOverdue();
      this.armSweepTimer();
    }, CORRELATION_SWEEP_MS);
  }

  private die(reason: DeathReason): void {
    if (this.currentStatus !== "live") return;
    this.currentStatus = "dead";
    // A dead session must not be hammered. The rotator stops with it and stays stopped; a dead
    // session does not revive — recovery is a fresh session, not this one resumed.
    this.stopTimers();
    this.streamAbort?.abort();
    this.correlation.failAll(new SessionDeadError(reason));
    try {
      this.onDead(reason);
    } catch {
      // Same contract as `emitRotation` and connect's `emit`: a notification sink that throws is a bug
      // in the sink. Unguarded, the throw rejects the `void`-ed refresh-timer chain or `streamRun` with
      // nothing attached — a process-killing unhandled rejection on Node >= 15 — as the last act of a
      // session that already died for a reason the caller was being told about.
    }
  }

  private async abortStream(): Promise<void> {
    this.streamAbort?.abort();
    this.streamAbort = null;
    const run = this.streamRun;
    this.streamRun = null;
    if (run) await run;
  }

  private stopTimers(): void {
    if (this.rotationTimer !== null) {
      this.clock.clearTimeout(this.rotationTimer);
      this.rotationTimer = null;
    }
    if (this.sweepTimer !== null) {
      this.clock.clearTimeout(this.sweepTimer);
      this.sweepTimer = null;
    }
    this.clearRefreshTimer();
  }

  private clearRefreshTimer(): void {
    if (this.refreshTimer !== null) {
      this.clock.clearTimeout(this.refreshTimer);
      this.refreshTimer = null;
    }
  }
}
