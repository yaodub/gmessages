// Offline: injected transport, clock, rotator and store, no real I/O and no
// real timers. Three suites exist to pin facts the earlier trees got wrong. The 90% arm point and
// the 95% gate are asserted at exact values and on both sides of the boundary, so a fixed buffer
// fails them; absent token data must reject and leave no lifetime behind, so a 24h default fails
// too; and the rotator must have cycled once by the time connect resolves.

import { describe, expect, test, vi } from "vitest";
import type { RawFrame } from "../src/codec/framing.js";
import { narrowJar, type CookieJar } from "../src/session/cookies.js";
import { CorrelationRegistry } from "../src/dispatch/correlation.js";
import { SessionStore, type PairingState, type SessionState } from "../src/session/persist.js";
import type { LoopExit } from "../src/session/reconnect.js";
import type { AdvanceOutcome } from "../src/session/rotation.js";
import {
  CORRELATION_SWEEP_MS,
  AttestationRequiredError,
  ClockSkewError,
  JarDeadError,
  MAX_TIMER_DELAY_MS,
  MissingCookiesError,
  MissingTokenDataError,
  NotPairedError,
  Session,
  NO_ADVANCE_STALL_MS,
  SessionDeadError,
  SessionStoppedError,
  type DeathReason,
  type ReceiveStreamOptions,
  type RefreshResponse,
  type RotationEvent,
  type SessionOptions,
  type SessionStateStore,
} from "../src/session/session.js";

const jar = (suffix: string): CookieJar => ({
  SID: `sid-${suffix}`,
  HSID: `hsid-${suffix}`,
  SSID: `ssid-${suffix}`,
  OSID: `osid-${suffix}`,
  "__Secure-OSID": `secure-osid-${suffix}`,
  APISID: `apisid-${suffix}`,
  SAPISID: `sapisid-${suffix}`,
  "__Secure-1PAPISID": `1papisid-${suffix}`,
  "__Secure-3PAPISID": `3papisid-${suffix}`,
  "__Secure-1PSID": `1psid-${suffix}`,
  "__Secure-1PSIDTS": `1psidts-${suffix}`,
  "__Secure-3PSID": `3psid-${suffix}`,
  "__Secure-3PSIDTS": `3psidts-${suffix}`,
});

const PAIRING: PairingState = {
  tachyonToken: "token-original",
  ecdsaRefreshKey: "refresh-key",
  aesKey: "aes-key",
  hmacKey: "hmac-key",
  pairingId: "9007199254740993",
};

const HOUR_MICROS = 3_600n * 1_000_000n;
const KILOSECOND_MICROS = 1_000n * 1_000_000n;
/** The token lifetime a live sign-in actually returns. */
const DAY_MICROS = 86_400n * 1_000_000n;

/** Lets the microtask queue and any already-resolved promises drain. */
const settle = async (): Promise<void> => {
  for (let i = 0; i < 8; i += 1) await Promise.resolve();
  await new Promise<void>((resolve) => setTimeout(resolve, 0));
};

class FakeClock {
  private current = 0;
  private nextId = 1;
  private readonly timers = new Map<number, { due: number; fn: () => void }>();
  /** Every delay ever handed to setTimeout, in order. The refresh arm point is asserted here. */
  readonly scheduled: number[] = [];

  now(): number {
    return this.current;
  }

  setTimeout(fn: () => void, ms: number): unknown {
    const id = this.nextId++;
    this.scheduled.push(ms);
    this.timers.set(id, { due: this.current + ms, fn });
    return id;
  }

  clearTimeout(timer: unknown): void {
    this.timers.delete(timer as number);
  }

  get pending(): number {
    return this.timers.size;
  }

  /**
   * Move time forward, firing everything that comes due, draining microtasks between each. Microtasks
   * only between fires — the session's timer work is promise chains, never a macrotask — because the
   * 1 s correlation sweep means an hour of fake time is 3600 fires, and a macrotask per fire turned a
   * sub-second suite into a half-minute one. The full settle runs once at the end.
   */
  async advance(ms: number): Promise<void> {
    const target = this.current + ms;
    for (;;) {
      let nextId: number | null = null;
      let nextDue = Infinity;
      for (const [id, entry] of this.timers) {
        if (entry.due <= target && entry.due < nextDue) {
          nextDue = entry.due;
          nextId = id;
        }
      }
      if (nextId === null) break;
      const entry = this.timers.get(nextId);
      this.timers.delete(nextId);
      this.current = nextDue;
      entry?.fn();
      for (let i = 0; i < 16; i += 1) await Promise.resolve();
    }
    this.current = target;
    await settle();
  }

  /** Move time without firing anything, to place a gate boundary exactly. */
  set(ms: number): void {
    this.current = ms;
  }
}

class MemoryFs {
  readonly files = new Map<string, string>();
  async readFile(path: string): Promise<string | null> {
    return this.files.get(path) ?? null;
  }
  async writeFile(path: string, data: string): Promise<void> {
    this.files.set(path, data);
  }
  async rename(from: string, to: string): Promise<void> {
    const data = this.files.get(from);
    if (data === undefined) throw new Error(`no such file: ${from}`);
    this.files.delete(from);
    this.files.set(to, data);
  }
}

/** A store with no filesystem at all. The jar-swap suite uses the real store instead. */
function fakeStore(initial: { jar: CookieJar; pairing: PairingState | null }): SessionStateStore {
  let state: SessionState = { jar: initial.jar, pairing: initial.pairing, lastSeen: null };
  return {
    get state() {
      return state;
    },
    setJar(next) {
      state = { ...state, jar: next };
    },
    setPairing(next) {
      state = { ...state, pairing: next };
    },
    async flush() {},
    close() {},
  };
}

interface ScriptedStream {
  readonly options: ReceiveStreamOptions;
  readonly settle: (exit: LoopExit) => void;
  readonly fail: (error: unknown) => void;
}

/**
 * A scripted refresh: a response, `{refused: true}` for the 401 a dead jar answers with, `{notFound:
 * true}` for the 404 a gone registration answers with, or `{fails: error}` for anything else.
 */
type ScriptedRefresh =
  | RefreshResponse
  | { readonly refused: true }
  | { readonly notFound: true }
  | { readonly fails: Error };

interface HarnessConfig {
  readonly jar?: CookieJar;
  readonly pairing?: PairingState | null;
  readonly email?: string | null;
  readonly refreshes?: readonly ScriptedRefresh[];
  readonly rotations?: readonly (AdvanceOutcome | Error)[];
  readonly store?: SessionStateStore;
}

const token = (value: string, ttlMicros: bigint): RefreshResponse => ({
  kind: "token",
  token: value,
  ttlMicros,
});

function harness(config: HarnessConfig = {}) {
  const clock = new FakeClock();
  const backing =
    config.store ??
    fakeStore({
      jar: config.jar ?? jar("a"),
      pairing: config.pairing === undefined ? PAIRING : config.pairing,
    });

  let flushes = 0;
  const store: SessionStateStore = {
    get state() {
      return backing.state;
    },
    setJar: (next) => backing.setJar(next),
    setPairing: (next) => backing.setPairing(next),
    flush: async () => {
      flushes += 1;
      await backing.flush();
    },
    close: () => backing.close(),
  };

  const correlation = new CorrelationRegistry<string>(() => clock.now(), 30_000);
  const refreshScript: ScriptedRefresh[] = [
    ...(config.refreshes ?? [token("token-fresh", HOUR_MICROS)]),
  ];
  const rotationScript = [...(config.rotations ?? [])];
  const refreshCalls: bigint[] = [];
  const probeCalls: number[] = [];
  const rotatorCalls: CookieJar[] = [];
  const streams: ScriptedStream[] = [];
  const deaths: DeathReason[] = [];
  const rotations: RotationEvent[] = [];
  const frames: RawFrame[] = [];
  let email: string | null = config.email === undefined ? "someone@example.com" : config.email;

  const options: SessionOptions = {
    transport: {
      async probeAccountEmail() {
        probeCalls.push(clock.now());
        return email;
      },
      async registerRefresh(signedAtMicros) {
        refreshCalls.push(signedAtMicros);
        const next = refreshScript.shift();
        if (!next) throw new Error("refresh script exhausted");
        // A 401 is now how a dead jar announces itself, so the script has to be able to produce one.
        // Shaped like the transport's error rather than thrown as a string: the session classifies on
        // `kind`, and a fake that skipped that would test nothing.
        if ("refused" in next) {
          throw Object.assign(new Error("transport: HTTP 401"), { kind: "unauthorized", status: 401 });
        }
        if ("notFound" in next) {
          throw Object.assign(new Error("transport: HTTP 404"), { kind: "http", status: 404 });
        }
        if ("fails" in next) throw next.fails;
        return next;
      },
      runReceiveStream(streamOptions) {
        return new Promise<LoopExit>((resolve, reject) => {
          // Honours the signal exactly as the loop does: an abort resolves `aborted`, it does
          // not hang. A fake that ignores it would let a leaked stream pass as a clean stop.
          streamOptions.signal.addEventListener("abort", () => resolve({ kind: "aborted" }), {
            once: true,
          });
          streams.push({ options: streamOptions, settle: resolve, fail: reject });
        });
      },
    },
    store,
    rotator: {
      async cycle(current) {
        rotatorCalls.push(current);
        const next = rotationScript.shift();
        if (next instanceof Error) throw next;
        return next ?? { kind: "not-due", jar: current, retryAfterSeconds: null };
      },
    },
    clock,
    correlation,
    onFrame: (frame) => frames.push(frame),
    onDead: (reason) => deaths.push(reason),
    onRotation: (event) => rotations.push(event),
  };

  return {
    options,
    clock,
    store,
    correlation,
    refreshCalls,
    probeCalls,
    rotatorCalls,
    streams,
    deaths,
    rotations,
    frames,
    flushes: () => flushes,
    setEmail: (next: string | null) => {
      email = next;
    },
  };
}

describe("connect", () => {
  test("wires every piece: rotator, token, stream", async () => {
    const h = harness();
    const session = await Session.connect(h.options);
    await settle();

    expect(session.status).toBe("live");
    // The config probe is deliberately NOT called: it cannot distinguish a live jar from a dead one,
    // so the refresh below is the only real check and gating on the probe was false confidence.
    expect(h.probeCalls).toHaveLength(0);
    expect(h.rotatorCalls).toHaveLength(1);
    expect(h.refreshCalls).toHaveLength(1);
    expect(h.streams).toHaveLength(1);
    expect(session.isTokenFresh()).toBe(true);
  });

  test("the stream is handed the correlation sweep and the freshness gate", async () => {
    const h = harness();
    await Session.connect(h.options);
    const stream = h.streams[0];

    const pending = h.correlation.register("req-1").then(
      () => "resolved",
      (error: Error) => error.name,
    );
    h.clock.set(30_000);
    stream?.options.sweep();
    expect(await pending).toBe("CorrelationTimeoutError");

    await stream?.options.refresh();
    expect(h.refreshCalls).toHaveLength(1); // still fresh, so the gate refreshed nothing
  });

  test("a jar missing a required cookie is refused before any network call", async () => {
    const incomplete = { ...jar("a") };
    delete (incomplete as Record<string, string>)["__Secure-1PSIDTS"];
    const h = harness({ jar: incomplete });

    await expect(Session.connect(h.options)).rejects.toBeInstanceOf(MissingCookiesError);
    expect(h.probeCalls).toHaveLength(0);
    expect(h.rotatorCalls).toHaveLength(0);
    expect(h.clock.pending).toBe(0);
  });

  test("state without pairing is refused: pairing is 007's to establish, not ours to invent", async () => {
    const h = harness({ pairing: null });
    await expect(Session.connect(h.options)).rejects.toBeInstanceOf(NotPairedError);
    expect(h.probeCalls).toHaveLength(0);
  });

  test("a dead jar is refused at connect and leaves no timers running", async () => {
    const h = harness({ refreshes: [{ refused: true }] });
    await expect(Session.connect(h.options)).rejects.toBeInstanceOf(JarDeadError);
    await settle();
    // One rotation attempt DOES go out now, and that is a real consequence of dropping the config
    // gate: the rotator starts before the first authenticated call, so a dead jar costs one cycle
    // against `accounts.google.com` before anything knows it is dead. Cheap, and the alternative was a
    // gate that could not detect death in either direction.
    expect(h.rotatorCalls).toHaveLength(1);
    // What still has to hold: no stream opened, and nothing left armed.
    expect(h.streams).toHaveLength(0);
    expect(h.clock.pending).toBe(0);
  });

  test("a failed token acquisition tears the rotator back down", async () => {
    const h = harness({ refreshes: [{ kind: "no-token-data" }] });
    await expect(Session.connect(h.options)).rejects.toBeInstanceOf(MissingTokenDataError);
    await settle();
    expect(h.rotatorCalls).toHaveLength(1); // it had already started, per the rule below
    expect(h.streams).toHaveLength(0);
    expect(h.clock.pending).toBe(0);
  });
});

describe("the rotator starts with the session", () => {
  test("the first cycle runs during connect, with no timer in between", async () => {
    const h = harness();
    await Session.connect(h.options);
    // The falsifier for lazy starting: a rotator armed on demand records zero cycles here, and a
    // session that idles two hours before its first use dies with the mechanism proven and unused.
    expect(h.rotatorCalls).toHaveLength(1);
    expect(h.rotatorCalls[0]).toEqual(jar("a"));
  });

  test("the next cycle is scheduled from the outcome's own advertised cadence", async () => {
    const h = harness({ rotations: [{ kind: "not-due", jar: jar("a"), retryAfterSeconds: 600 }] });
    await Session.connect(h.options);
    await settle();
    expect(h.clock.scheduled).toContain(600_000);

    await h.clock.advance(600_000);
    expect(h.rotatorCalls).toHaveLength(2);
  });

  test("an advanced outcome is REPORTED but not persisted here — the sink owns that", async () => {
    // Inverted deliberately. This test previously asserted the session writes outcome.jar, which
    // made the session a SECOND writer over one rotation response:  puts absorption
    // at the transport chokepoint, which already persists through onJarUpdate. The two converge
    // whenever one request is in flight, so the duplicate looked correct and hid a real race.
    const rotated = jar("rotated");
    const outcome: AdvanceOutcome = {
      kind: "advanced",
      jar: rotated,
      advanced: ["__Secure-1PSIDTS"],
      retryAfterSeconds: 600,
    };
    const h = harness({ rotations: [outcome] });
    const before = h.store.state.jar;
    await Session.connect(h.options);
    await settle();
    expect(h.store.state.jar).toEqual(before);
    // The REPORTED outcome is redacted: SECURITY.md documents `RotationEvent` as safe to log, so the
    // event must carry cookie NAMES at most, never the jar. `toEqual` is exact — a jar
    // smuggled back into the event under any key fails this, not just under `jar`.
    expect(h.rotations[0]).toEqual({
      kind: "cycle",
      outcome: { kind: "advanced", advanced: ["__Secure-1PSIDTS"], retryAfterSeconds: 600 },
    });
  });

  test("a not-due outcome leaves the jar alone: a stub is the normal case, not a failure", async () => {
    const h = harness({ rotations: [{ kind: "not-due", jar: jar("a"), retryAfterSeconds: 600 }] });
    await Session.connect(h.options);
    await settle();
    expect(h.store.state.jar).toEqual(jar("a"));
    expect(h.deaths).toEqual([]);
  });

  test("a run of no-effect cycles fires `stalled` once — the dying-session signal", async () => {
    // A token spent with no SIDTS advance is a dying session's signature. One is a coincidence; a run
    // means the jar is superseded or the browser went DBSC-enrolled mid-run, and polling cannot recover
    // it. The session has to SAY so, so the caller re-imports rather than polling a corpse.
    const noEffect: AdvanceOutcome = { kind: "no-effect", jar: jar("a"), touched: [], retryAfterSeconds: 600 };
    const h = harness({ rotations: [noEffect, noEffect, noEffect, noEffect] });
    await Session.connect(h.options);
    await settle();
    await h.clock.advance(600_000); // cycle 2
    await settle();
    await h.clock.advance(600_000); // cycle 3 — crosses the threshold
    await settle();
    const stalls = h.rotations.filter((e) => e.kind === "stalled");
    expect(stalls).toHaveLength(1);
    expect(stalls[0]).toEqual({ kind: "stalled", reason: "no-effect", noEffectCycles: 3 });

    await h.clock.advance(600_000); // cycle 4 is also no-effect
    await settle();
    expect(h.rotations.filter((e) => e.kind === "stalled")).toHaveLength(1); // still once, not per-cycle
  });

  test("nothing but `not-due` eventually fires `stalled` — the contention signature", async () => {
    // The failure this exists for. A second rotator on the same account session wins every token, so this
    // one receives token-less stubs forever. Each cycle looks like an ordinary quiet period, and under the
    // previous rule `not-due` also CLEARED the counter, so the session polled a corpse in silence until it
    // died. Only elapsed time without an advance separates contention from a genuinely quiet hour.
    const cycleMs = 600_000;
    const quietCycles = Math.ceil(NO_ADVANCE_STALL_MS / cycleMs);
    const notDue: AdvanceOutcome = { kind: "not-due", jar: jar("a"), retryAfterSeconds: 600 };
    // A day-long token, which is what a live sign-in returns. An hour-long one arms its refresh at 54
    // minutes and kills the session before the threshold is reached, which is a fact about the token
    // rather than about the detector.
    const h = harness({
      rotations: Array.from({ length: quietCycles + 2 }, () => notDue),
      refreshes: [token("token-fresh", DAY_MICROS)],
    });
    await Session.connect(h.options);
    await settle();

    // One cycle short of the threshold is not a verdict.
    for (let i = 0; i < quietCycles - 1; i += 1) {
      await h.clock.advance(cycleMs);
      await settle();
    }
    expect(h.rotations.filter((e) => e.kind === "stalled")).toHaveLength(0);

    // Crossing it is.
    await h.clock.advance(cycleMs);
    await settle();
    const stalls = h.rotations.filter((e) => e.kind === "stalled");
    expect(stalls).toHaveLength(1);
    expect(stalls[0]).toMatchObject({ kind: "stalled", reason: "no-advance" });
  });

  test("the no-advance threshold sits between the healthy gap and the death wall", () => {
    // Pins the constraint rather than the number, because the number is a judgement inside a measured
    // window: a healthy jar is offered a token every 20 to 30 minutes, and a scraped jar has been seen to
    // die by ~105. Below the window this accuses a working session; above it, the warning is posthumous.
    expect(NO_ADVANCE_STALL_MS).toBeGreaterThan(30 * 60 * 1000);
    expect(NO_ADVANCE_STALL_MS).toBeLessThan(105 * 60 * 1000);
  });

  test("a cycle that throws every time still reaches a no-advance verdict", async () => {
    // The detector used to sit inside the `if (outcome)` branch, so a rotator that threw forever advanced
    // nothing and reported nothing beyond a run of `error` events. That is the same dying session by a
    // different route, and it is the one a network fault produces.
    const cycleMs = 600_000;
    const quietCycles = Math.ceil(NO_ADVANCE_STALL_MS / cycleMs);
    const h = harness({
      rotations: Array.from({ length: quietCycles + 2 }, () => new Error("rotation endpoint unreachable")),
      refreshes: [token("token-fresh", DAY_MICROS)],
    });
    await Session.connect(h.options);
    await settle();
    for (let i = 0; i < quietCycles; i += 1) {
      await h.clock.advance(cycleMs);
      await settle();
    }
    expect(h.rotations.filter((e) => e.kind === "error").length).toBeGreaterThan(0);
    expect(h.rotations.filter((e) => e.kind === "stalled")).toMatchObject([
      { kind: "stalled", reason: "no-advance" },
    ]);
  });

  test("a run of 429s is backpressure, not a stall verdict", async () => {
    // Measured: polling faster than the advertised interval earns 429 on every cycle. That is the server
    // asking for patience, and telling a caller to re-import a working jar over it would be worse than
    // saying nothing.
    const limited: AdvanceOutcome = {
      kind: "refused", jar: jar("a"), status: 429, userAgentRejected: false, retryAfterSeconds: 600,
    };
    const h = harness({ rotations: Array.from({ length: 8 }, () => limited) });
    await Session.connect(h.options);
    await settle();
    for (let i = 0; i < 5; i += 1) {
      await h.clock.advance(600_000);
      await settle();
    }
    expect(h.rotations.filter((e) => e.kind === "stalled")).toHaveLength(0);
  });

  test("alternating not-due and no-effect still accumulates a stall", async () => {
    // The second hole in the old rule: a superseded jar offers a token only sometimes, so the streak was
    // reset between no-effects and never reached the threshold.
    const notDue: AdvanceOutcome = { kind: "not-due", jar: jar("a"), retryAfterSeconds: 600 };
    const noEffect: AdvanceOutcome = { kind: "no-effect", jar: jar("a"), touched: [], retryAfterSeconds: 600 };
    const h = harness({ rotations: [noEffect, notDue, noEffect, notDue, noEffect, notDue] });
    await Session.connect(h.options);
    await settle();
    for (let i = 0; i < 5; i += 1) {
      await h.clock.advance(600_000);
      await settle();
    }
    expect(h.rotations.filter((e) => e.kind === "stalled")).toHaveLength(1);
  });

  test("an advance after a no-effect run clears the stall latch", async () => {
    // Short poll (60s) so seven cycles span ~6 min — well under the ~54-min token-refresh arm, which
    // would otherwise fire an unscripted refresh, kill the session, and stop the cycles mid-test.
    const noEffect: AdvanceOutcome = { kind: "no-effect", jar: jar("a"), touched: [], retryAfterSeconds: 60 };
    const advanced: AdvanceOutcome = { kind: "advanced", jar: jar("b"), advanced: ["__Secure-1PSIDTS"], retryAfterSeconds: 60 };
    const h = harness({ rotations: [noEffect, noEffect, noEffect, advanced, noEffect, noEffect, noEffect] });
    await Session.connect(h.options);
    await settle();
    for (let i = 0; i < 6; i++) {
      await h.clock.advance(60_000);
      await settle();
    }
    // Two distinct stalls: the recovery in the middle resets the latch so a second run re-signals.
    expect(h.rotations.filter((e) => e.kind === "stalled")).toHaveLength(2);
  });

  test("a throwing rotator is reported but does not kill the session, and it keeps polling — slower", async () => {
    // A cycle that threw doubles the interval it ran on (Google's rotation bundle does the same on
    // error): 600 s → 1200 s → 2400 s, so a broken endpoint is not hammered at the fallback cadence.
    // The next cycle that RETURNS goes back to what the server named.
    // Kept under the ~54-min token-refresh arm (3 240 000 ms), which would otherwise fire an
    // unscripted refresh and end the session mid-test.
    const h = harness({
      rotations: [new Error("network down"), { kind: "not-due", jar: jar("a"), retryAfterSeconds: 600 }],
    });
    const session = await Session.connect(h.options);
    await settle();
    expect(session.status).toBe("live");
    expect(h.rotations[0]?.kind).toBe("error");
    expect(h.clock.scheduled).toContain(1_200_000);
    expect(h.clock.scheduled).not.toContain(600_000);

    await h.clock.advance(1_200_000);
    await settle();
    expect(h.rotatorCalls).toHaveLength(2);
    expect(h.clock.scheduled).toContain(600_000);
  });

  test("a refusal keeps the session alive; the int32-max reply is clamped to the fallback", async () => {
    const h = harness({
      rotations: [
        {
          kind: "refused",
          jar: jar("a"),
          status: 403,
          userAgentRejected: true,
          retryAfterSeconds: 2147483647,
        },
      ],
    });
    const session = await Session.connect(h.options);
    await settle();
    expect(session.status).toBe("live");
    expect(h.clock.scheduled).toContain(600_000);
  });
});

describe("token refresh is proportional, not absolute", () => {
  test("the proactive timer arms at exactly 90% of a one-hour token's lifetime", async () => {
    const h = harness({ refreshes: [token("t", HOUR_MICROS)] });
    await Session.connect(h.options);
    await settle();
    // 3_600_000 ms of lifetime, armed at 3_240_000. A fixed one-hour buffer would arm at 0.
    expect(h.clock.scheduled).toContain(3_240_000);
  });

  test("a sixty-second token arms at 54s, where an absolute buffer would never fire at all", async () => {
    const h = harness({ refreshes: [token("t", 60n * 1_000_000n)] });
    await Session.connect(h.options);
    await settle();
    expect(h.clock.scheduled).toContain(54_000);
  });

  test("the timer refreshes unconditionally: at 90% the 95% gate still reads fresh", async () => {
    const h = harness({ refreshes: [token("first", HOUR_MICROS), token("second", HOUR_MICROS)] });
    const session = await Session.connect(h.options);
    await settle();

    await h.clock.advance(3_240_000);
    expect(h.refreshCalls).toHaveLength(2);
    expect(session.tokenLifetime).toEqual({ issuedAtMs: 3_240_000, expiresAtMs: 6_840_000 });
  });

  test("an absurd lifetime clamps the timer to the int32 ceiling", async () => {
    const h = harness({ refreshes: [token("t", 40n * 365n * 24n * 3_600n * 1_000_000n)] });
    await Session.connect(h.options);
    await settle();
    expect(h.clock.scheduled).toContain(MAX_TIMER_DELAY_MS);
  });
});

describe("the 95% hard gate", () => {
  const LIFETIME_MS = 1_000_000; // a 1000-second token: the gate falls at 950_000 ms

  test("one millisecond inside the gate is fresh and refreshes nothing", async () => {
    const h = harness({ refreshes: [token("t", KILOSECOND_MICROS)] });
    const session = await Session.connect(h.options);
    await settle();

    h.clock.set(LIFETIME_MS * 0.95 - 1);
    expect(session.isTokenFresh()).toBe(true);
    await session.ensureFreshToken();
    expect(h.refreshCalls).toHaveLength(1);
  });

  test("exactly at the gate the token is stale and the next request refreshes", async () => {
    const h = harness({
      refreshes: [token("first", KILOSECOND_MICROS), token("second", KILOSECOND_MICROS)],
    });
    const session = await Session.connect(h.options);
    await settle();

    h.clock.set(LIFETIME_MS * 0.95);
    expect(session.isTokenFresh()).toBe(false);
    await expect(session.ensureFreshToken()).resolves.toBe("second");
    expect(h.refreshCalls).toHaveLength(2);
  });

  test("a non-positive lifetime is never fresh", async () => {
    const h = harness({ refreshes: [token("t", 0n)] });
    const session = await Session.connect(h.options);
    await settle();
    expect(session.isTokenFresh()).toBe(false);
  });

  test("concurrent gate calls coalesce into one RegisterRefresh", async () => {
    const h = harness({
      refreshes: [token("first", KILOSECOND_MICROS), token("second", KILOSECOND_MICROS)],
    });
    const session = await Session.connect(h.options);
    await settle();

    h.clock.set(LIFETIME_MS);
    const results = await Promise.all([
      session.ensureFreshToken(),
      session.ensureFreshToken(),
      session.ensureFreshToken(),
    ]);
    expect(results).toEqual(["second", "second", "second"]);
    expect(h.refreshCalls).toHaveLength(2); // the one at connect, plus exactly one here
  });
});

describe("absent token data", () => {
  test("throws rather than defaulting a lifetime", async () => {
    const h = harness({ refreshes: [{ kind: "no-token-data" }] });
    await expect(Session.connect(h.options)).rejects.toBeInstanceOf(MissingTokenDataError);
  });

  test("installs no expiry at all: there is no 24-hour fallback to fall back to", async () => {
    const h = harness({
      refreshes: [token("first", KILOSECOND_MICROS), { kind: "no-token-data" }],
    });
    const session = await Session.connect(h.options);
    await settle();
    const original = session.tokenLifetime;

    h.clock.set(1_000_000);
    await expect(session.ensureFreshToken()).rejects.toBeInstanceOf(MissingTokenDataError);
    // Unchanged, and still stale. A 24h substitute would read fresh for a day and then 401 with
    // nothing in the record explaining why.
    expect(session.tokenLifetime).toEqual(original);
    expect(session.isTokenFresh()).toBe(false);
    expect(h.store.state.pairing?.tachyonToken).toBe("first");
  });
});

describe("clock skew", () => {
  test("the first signature commits to our own clock, in microseconds", async () => {
    const h = harness();
    h.clock.set(1_700_000_000_000);
    await Session.connect(h.options);
    expect(h.refreshCalls[0]).toBe(1_700_000_000_000_000n);
  });

  test("a skew response re-signs once against the server's clock and succeeds", async () => {
    const serverTimeMicros = 1_800_000_000_000_000n;
    const h = harness({
      refreshes: [{ kind: "clock-skew", serverTimeMicros }, token("t", HOUR_MICROS)],
    });
    const session = await Session.connect(h.options);
    expect(h.refreshCalls).toHaveLength(2);
    expect(h.refreshCalls[1]).toBe(serverTimeMicros);
    expect(session.isTokenFresh()).toBe(true);
  });

  test("a second consecutive skew is fatal: exactly one retry, never a loop", async () => {
    const h = harness({
      refreshes: [
        { kind: "clock-skew", serverTimeMicros: 10n },
        { kind: "clock-skew", serverTimeMicros: 20n },
        token("never-reached", HOUR_MICROS),
      ],
    });
    await expect(Session.connect(h.options)).rejects.toBeInstanceOf(ClockSkewError);
    expect(h.refreshCalls).toEqual([0n, 10n]);
  });
});

describe("death detection", () => {
  test("a refresh that succeeds means the jar is alive", async () => {
    const h = harness({ refreshes: [token("first", HOUR_MICROS), token("second", HOUR_MICROS)] });
    const session = await Session.connect(h.options);
    await expect(session.checkLiveness()).resolves.toBe("alive");
    expect(session.status).toBe("live");
  });

  test("a refused refresh means the jar is dead, at a moment we chose", async () => {
    const h = harness({ refreshes: [token("first", HOUR_MICROS), { refused: true }] });
    const session = await Session.connect(h.options);
    await settle();

    await expect(session.checkLiveness()).resolves.toBe("dead");
    expect(session.status).toBe("dead");
    expect(h.deaths).toEqual([{ kind: "jar-dead" }]);
    expect(h.clock.pending).toBe(0);
  });

  test("a refusal at connect is reported as a dead jar, not as a bare transport error", async () => {
    // The whole point of the change. A 401 on the first authenticated call used to escape as
    // `HTTP 401`, leaving a caller to guess between dead cookies, a revoked pairing and a broken relay.
    const h = harness({ refreshes: [{ refused: true }] });
    await expect(Session.connect(h.options)).rejects.toBeInstanceOf(JarDeadError);
  });

  test("a failure that is NOT an authorization failure is no verdict about the jar", async () => {
    // Weather must not read as death. `no-token-data` is a real fault and it is not a 401.
    const h = harness({ refreshes: [token("first", HOUR_MICROS), { kind: "no-token-data" }] });
    const session = await Session.connect(h.options);
    await settle();
    await expect(session.checkLiveness()).rejects.toBeInstanceOf(MissingTokenDataError);
    expect(h.deaths).toEqual([]);
  });
});

describe("dying mid-stream", () => {
  test("a fatal poll kills the session, rejects pendings and stops the rotator", async () => {
    const h = harness();
    const session = await Session.connect(h.options);
    await settle();
    const pending = h.correlation.register("req-1").then(
      () => "resolved",
      (error: Error) => error,
    );

    h.streams[0]?.settle({ kind: "fatal", status: 500 });
    await settle();

    expect(session.status).toBe("dead");
    expect(h.deaths).toEqual([{ kind: "stream-fatal", status: 500 }]);
    const rejection = await pending;
    expect(rejection).toBeInstanceOf(SessionDeadError);
    expect((rejection as SessionDeadError).reason).toEqual({ kind: "stream-fatal", status: 500 });
    expect(h.correlation.size).toBe(0);
    expect(h.clock.pending).toBe(0);
  });

  test("a fatal 401 from the loop is `jar-dead`: it already survived the refresh-and-rebind", async () => {
    // The loop spends one forced refresh on UNAUTHENTICATED before it gives up , so a
    // 401 that still reaches here means the credentials are finished. Reporting it as `stream-fatal`
    // hid the one verdict a supervisor keys on to prompt a re-import.
    const h = harness();
    const session = await Session.connect(h.options);
    h.streams[0]?.settle({ kind: "fatal", status: 401 });
    await settle();
    expect(session.status).toBe("dead");
    expect(h.deaths).toEqual([{ kind: "jar-dead" }]);
  });

  test("a fatal 404 from the loop is `unpaired`: NOT_FOUND means the registration is gone", async () => {
    // gRPC 5, "re-registration needed" (mw_b:38817). A fresh jar does not fix it; only re-pairing does.
    const h = harness();
    const session = await Session.connect(h.options);
    h.streams[0]?.settle({ kind: "fatal", status: 404 });
    await settle();
    expect(session.status).toBe("dead");
    expect(h.deaths).toEqual([{ kind: "unpaired" }]);
  });

  test("a 404 rethrown by the stream's refresh hook is `unpaired` too", async () => {
    const h = harness();
    const session = await Session.connect(h.options);
    h.streams[0]?.fail(Object.assign(new Error("transport: HTTP 404"), { kind: "http", status: 404 }));
    await settle();
    expect(session.status).toBe("dead");
    expect(h.deaths).toEqual([{ kind: "unpaired" }]);
  });

  test("a mid-run refresh 404 is terminal `unpaired`, not retried to expiry", async () => {
    // Used to ride the transient-retry path until the token ran out and then die as `refresh-failed`,
    // which postponed the verdict by up to a day and hid its name.
    const h = harness({ refreshes: [token("first", 60n * 1_000_000n), { notFound: true }] });
    const session = await Session.connect(h.options);
    await settle();
    await h.clock.advance(54_000);
    expect(session.status).toBe("dead");
    expect(h.deaths).toEqual([{ kind: "unpaired" }]);
    expect(h.clock.pending).toBe(0);
  });

  test("a mid-run refresh answered with the attestation challenge is terminal, not retried", async () => {
    // gRPC PERMISSION_DENIED + TachyonError 49: Google's 20261201 client answers it with BotGuard. Retrying
    // inside the token's remaining life would only re-ask a question this library cannot answer.
    const h = harness({ refreshes: [token("first", 60n * 1_000_000n), { fails: attestationChallenge() }] });
    const session = await Session.connect(h.options);
    await settle();
    await h.clock.advance(54_000);
    expect(session.status).toBe("dead");
    expect(h.deaths).toEqual([{ kind: "attestation-required" }]);
    expect(h.clock.pending).toBe(0);
  });

  test("a plain 403 without TachyonError 49 is not the challenge: retried as before", async () => {
    const plain = Object.assign(new Error("transport: HTTP 403"), {
      kind: "http",
      status: 403,
      grpcStatus: "PERMISSION_DENIED",
      tachyonErrorCode: null,
    });
    const h = harness({ refreshes: [token("first", 60n * 1_000_000n), { fails: plain }] });
    const session = await Session.connect(h.options);
    await settle();
    await h.clock.advance(54_000);
    expect(session.status).toBe("live");
    expect(h.deaths).toEqual([]);
  });

  test("the challenge rethrown by the stream's refresh hook is `attestation-required`", async () => {
    const h = harness();
    const session = await Session.connect(h.options);
    h.streams[0]?.fail(attestationChallenge());
    await settle();
    expect(session.status).toBe("dead");
    expect(h.deaths).toEqual([{ kind: "attestation-required" }]);
  });

  test("the challenge on the first refresh fails startup with AttestationRequiredError", async () => {
    const h = harness({ refreshes: [{ fails: attestationChallenge() }] });
    const error = await Session.connect(h.options).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AttestationRequiredError);
    expect((error as AttestationRequiredError).code).toBe("AttestationRequiredError");
  });

  test("the rotator really does stop: no further cycles once the session is dead", async () => {
    const h = harness({ rotations: [{ kind: "not-due", jar: jar("a"), retryAfterSeconds: 600 }] });
    await Session.connect(h.options);
    await settle();
    h.streams[0]?.settle({ kind: "fatal", status: 401 });
    await settle();

    await h.clock.advance(10 * 600_000);
    expect(h.rotatorCalls).toHaveLength(1);
  });

  test("a stream that rejects becomes a stream-error death, not an unhandled rejection", async () => {
    const h = harness();
    const session = await Session.connect(h.options);
    h.streams[0]?.fail(new Error("transport exploded"));
    await settle();
    expect(session.status).toBe("dead");
    expect(h.deaths[0]?.kind).toBe("stream-error");
  });

  test("onDead fires exactly once", async () => {
    const h = harness({ refreshes: [token("first", HOUR_MICROS), { refused: true }] });
    const session = await Session.connect(h.options);
    h.streams[0]?.settle({ kind: "fatal", status: 401 });
    await settle();
    await session.checkLiveness();
    expect(h.deaths).toHaveLength(1);
  });

  test("a background refresh failure retries within the token's remaining life, then dies at expiry", async () => {
    const h = harness({
      refreshes: [token("first", 60n * 1_000_000n), { kind: "no-token-data" }],
    });
    const session = await Session.connect(h.options);
    await settle();
    // The proactive refresh fires at 90% (t=54s) and fails — but the token is valid until 60s, so the
    // session RETRIES rather than discarding six seconds of a working session over one failure. It stays
    // live across the failure; dying here was the bug (a long token would forfeit hours the same way).
    await h.clock.advance(54_000);
    expect(session.status).toBe("live");
    // Retries keep failing (the script is exhausted) and the token finally runs out. Only NOW, with no
    // valid token left, is it a death — reported with the cause named, not a silent stall.
    await h.clock.advance(6_000);
    expect(session.status).toBe("dead");
    expect(h.deaths[0]?.kind).toBe("refresh-failed");
  });

  test("a background refresh 401 dies immediately: dead credentials are not worth retrying", async () => {
    const h = harness({
      refreshes: [token("first", 60n * 1_000_000n), { refused: true }],
    });
    const session = await Session.connect(h.options);
    await settle();
    // An auth failure is a verdict on the credentials, not weather. There is nothing to retry, so the
    // session dies at the first proactive-refresh 401 rather than waiting out the token — and it reports
    // `jar-dead`, the signal a consumer keys on to prompt the documented recovery, a fresh session
    // import. This is the path that fires first for dead cookies (the proactive timer arms before the
    // stream's own refresh), so `jar-dead` has to be reachable here.
    await h.clock.advance(54_000);
    expect(session.status).toBe("dead");
    expect(h.deaths[0]?.kind).toBe("jar-dead");
  });
});

describe("the stream's refresh hook", () => {
  test("`unauthorized` forces a RegisterRefresh past the freshness gate; the routine call does not", async () => {
    // The relay has just refused a token the 95% gate still reads as fresh. Google answers code 16 with
    // RegisterRefresh and a rebind (mw_b:38813); a gated call here would refresh nothing and rebind
    // with the same refused token.
    const h = harness({ refreshes: [token("first", HOUR_MICROS), token("second", HOUR_MICROS)] });
    const session = await Session.connect(h.options);
    const stream = h.streams[0]!;

    await stream.options.refresh();
    expect(h.refreshCalls).toHaveLength(1);
    await stream.options.refresh("unauthorized");
    expect(h.refreshCalls).toHaveLength(2);
    await expect(session.ensureFreshToken()).resolves.toBe("second");
  });

  test("a 404 from the forced refresh is rethrown as a verdict, not swallowed as weather", async () => {
    const h = harness({ refreshes: [token("first", HOUR_MICROS), { notFound: true }] });
    await Session.connect(h.options);
    await expect(h.streams[0]!.options.refresh("unauthorized")).rejects.toMatchObject({ status: 404 });
  });

  test("`silenceTimeoutMs` reaches the stream when set, and is absent — not undefined — otherwise", async () => {
    const off = harness();
    await Session.connect(off.options);
    expect("silenceTimeoutMs" in off.streams[0]!.options).toBe(false);

    const on = harness();
    await Session.connect({ ...on.options, silenceTimeoutMs: 45_000 });
    expect(on.streams[0]!.options.silenceTimeoutMs).toBe(45_000);
  });
});

describe("the correlation sweep runs on the clock", () => {
  test("a request pending against a stalled stream still times out", async () => {
    // The loop sweeps per received chunk, and a stalled stream delivers none — so before this a pending
    // request against a dead connection waited forever. The tick is Google's watchdog cadence
    // (`_.lg(1E3)`, mw_b:38770).
    const h = harness({ refreshes: [token("t", DAY_MICROS)] });
    await Session.connect(h.options);
    await settle();
    expect(h.clock.scheduled).toContain(CORRELATION_SWEEP_MS);

    const pending = h.correlation.register("req-1").then(
      () => "resolved",
      (error: Error) => error.name,
    );
    await h.clock.advance(30_000); // no chunk arrives; nothing calls the loop's sweep
    expect(await pending).toBe("CorrelationTimeoutError");
    expect(h.correlation.size).toBe(0);
  });

  test("the sweep stops with the session", async () => {
    const h = harness();
    const session = await Session.connect(h.options);
    await settle();
    await session.stop();
    expect(h.clock.pending).toBe(0);
    await h.clock.advance(10_000);
    expect(h.clock.pending).toBe(0);
  });
});

describe("terminate", () => {
  test("tears down like stop, but as a death with the given reason", async () => {
    const h = harness();
    const session = await Session.connect(h.options);
    await settle();
    const pending = h.correlation.register("req-1").then(
      () => "resolved",
      (error: Error) => error,
    );

    await session.terminate({ kind: "unpaired" });

    expect(session.status).toBe("dead");
    expect(h.deaths).toEqual([{ kind: "unpaired" }]);
    expect(h.streams[0]?.options.signal.aborted).toBe(true);
    expect(h.clock.pending).toBe(0);
    const rejection = await pending;
    expect(rejection).toBeInstanceOf(SessionDeadError);
    expect((rejection as SessionDeadError).reason).toEqual({ kind: "unpaired" });
    expect(h.correlation.size).toBe(0);
    expect(h.flushes()).toBeGreaterThan(0);
  });

  test("carries the preempted arm through unchanged", async () => {
    const h = harness();
    const session = await Session.connect(h.options);
    const reason: DeathReason = { kind: "preempted", source: "alert", alertType: 1 };
    await session.terminate(reason);
    expect(h.deaths).toEqual([reason]);
  });

  test("is idempotent, and a no-op after stop or after any death", async () => {
    const twice = harness();
    const a = await Session.connect(twice.options);
    await a.terminate({ kind: "unpaired" });
    const flushes = twice.flushes();
    await a.terminate({ kind: "preempted", source: "response" });
    expect(twice.deaths).toHaveLength(1);
    expect(twice.flushes()).toBe(flushes);

    const stopped = harness();
    const b = await Session.connect(stopped.options);
    await b.stop();
    await b.terminate({ kind: "unpaired" });
    expect(b.status).toBe("stopped");
    expect(stopped.deaths).toEqual([]);

    const died = harness();
    const c = await Session.connect(died.options);
    died.streams[0]?.settle({ kind: "fatal", status: 500 });
    await settle();
    await c.terminate({ kind: "unpaired" });
    expect(died.deaths).toEqual([{ kind: "stream-fatal", status: 500 }]);
  });

  test("the rotator does not run again after terminate", async () => {
    const h = harness({ rotations: [{ kind: "not-due", jar: jar("a"), retryAfterSeconds: 600 }] });
    const session = await Session.connect(h.options);
    await settle();
    await session.terminate({ kind: "unpaired" });
    await h.clock.advance(10 * 600_000);
    expect(h.rotatorCalls).toHaveLength(1);
  });
});

describe("probeLiveness: three states, not two", () => {
  test("a refresh that succeeds is `alive`", async () => {
    const h = harness({ refreshes: [token("first", HOUR_MICROS), token("second", HOUR_MICROS)] });
    const session = await Session.connect(h.options);
    await expect(session.probeLiveness()).resolves.toBe("alive");
    expect(session.status).toBe("live");
  });

  test("a 401 is `expired`, and the session dies as jar-dead", async () => {
    const h = harness({ refreshes: [token("first", HOUR_MICROS), { refused: true }] });
    const session = await Session.connect(h.options);
    await settle();
    await expect(session.probeLiveness()).resolves.toBe("expired");
    expect(session.status).toBe("dead");
    expect(h.deaths).toEqual([{ kind: "jar-dead" }]);
  });

  test("a 5xx or a network failure is `unknown`, never `expired`, and the session lives on", async () => {
    // Telling someone their login died when the connection merely dropped sends them to re-export
    // cookies that were fine.
    const outage = Object.assign(new Error("transport: HTTP 503"), { kind: "http", status: 503 });
    const h = harness({
      refreshes: [token("first", HOUR_MICROS), { fails: outage }, { fails: new TypeError("fetch failed") }],
    });
    const session = await Session.connect(h.options);
    await settle();
    await expect(session.probeLiveness()).resolves.toBe("unknown");
    await expect(session.probeLiveness()).resolves.toBe("unknown");
    expect(session.status).toBe("live");
    expect(h.deaths).toEqual([]);
  });

  test("absent token data is `unknown` too: a real fault, but not a verdict on the login", async () => {
    const h = harness({ refreshes: [token("first", HOUR_MICROS), { kind: "no-token-data" }] });
    const session = await Session.connect(h.options);
    await settle();
    await expect(session.probeLiveness()).resolves.toBe("unknown");
    expect(h.deaths).toEqual([]);
  });
});

describe("stop", () => {
  test("releases the stream, both timers, the pendings and the store", async () => {
    const h = harness();
    const session = await Session.connect(h.options);
    await settle();
    const pending = h.correlation.register("req-1").then(
      () => "resolved",
      (error: Error) => error.name,
    );
    expect(h.clock.pending).toBeGreaterThan(0);

    await session.stop();

    expect(session.status).toBe("stopped");
    expect(h.streams[0]?.options.signal.aborted).toBe(true);
    expect(h.clock.pending).toBe(0);
    expect(await pending).toBe("SessionStoppedError");
    expect(h.flushes()).toBeGreaterThan(0);
  });

  test("stopping is idempotent", async () => {
    const h = harness();
    const session = await Session.connect(h.options);
    await session.stop();
    const flushes = h.flushes();
    await session.stop();
    expect(h.flushes()).toBe(flushes);
  });

  test("nothing keeps running after a stop", async () => {
    const h = harness({ rotations: [{ kind: "not-due", jar: jar("a"), retryAfterSeconds: 600 }] });
    const session = await Session.connect(h.options);
    await settle();
    await session.stop();
    await h.clock.advance(10 * 600_000);
    expect(h.rotatorCalls).toHaveLength(1);
    expect(h.streams).toHaveLength(1);
  });
});

/** The relay's attestation challenge, shaped like the transport's error: 403, PERMISSION_DENIED, TachyonError 49. */
function attestationChallenge(): Error {
  return Object.assign(new Error("transport: HTTP 403 PERMISSION_DENIED TachyonError 49"), {
    kind: "http",
    status: 403,
    grpcStatus: "PERMISSION_DENIED",
    tachyonErrorCode: 49,
  });
}
