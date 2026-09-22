// Offline: a scripted fetch, a fake store, injected codecs, no real I/O and no
// live account. The adapter is pure wiring, so the suite asserts the wiring's observable edges —
// which endpoint each method hits, that the auth header rides in the body and never a header, and
// that a Set-Cookie reaches the store through the one sink. The full-connect test drives the REAL
// Session over the adapter, so a regression in the join fails here rather than at connect time.

import { describe, expect, test, vi } from "vitest";
import type { CookieJar } from "../src/session/cookies.js";
import { CorrelationRegistry } from "../src/dispatch/correlation.js";
import type { PairingState, SessionState } from "../src/session/persist.js";
import {
  Session,
  type ReceiveStreamOptions,
  type RefreshResponse,
  type SessionClock,
  type SessionStateStore,
} from "../src/session/session.js";
import {
  createSessionAdapter,
  type AdapterCodecs,
  type AdapterEndpoints,
} from "../src/session/adapter.js";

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

const ENDPOINTS: AdapterEndpoints = {
  receiveUrl: "https://relay.test/v1.Messaging/ReceiveMessages",
  registerRefreshUrl: "https://relay.test/v1.Registration/RegisterRefresh",
  configUrl: "https://messages.test/web/config",
};

const enc = new TextEncoder();

/** Lets the microtask queue and any already-resolved promises drain. */
const settle = async (): Promise<void> => {
  for (let i = 0; i < 8; i += 1) await Promise.resolve();
  await new Promise<void>((resolve) => setTimeout(resolve, 0));
};

class FakeClock implements SessionClock {
  private current = 0;
  private nextId = 1;
  private readonly timers = new Map<number, { due: number; fn: () => void }>();

  now(): number {
    return this.current;
  }
  setTimeout(fn: () => void, _ms: number): unknown {
    const id = this.nextId++;
    this.timers.set(id, { due: this.current + _ms, fn });
    return id;
  }
  clearTimeout(timer: unknown): void {
    this.timers.delete(timer as number);
  }
  get pending(): number {
    return this.timers.size;
  }
}

/** A store with no filesystem: enough of the surface for the adapter and the facade. */
function makeStore(initial: {
  jar: CookieJar;
  pairing: PairingState | null;
  lastSeen?: string | null;
}): SessionStateStore & {
  setJarCalls: CookieJar[];
} {
  let state: SessionState = { jar: initial.jar, pairing: initial.pairing, lastSeen: initial.lastSeen ?? null };
  const setJarCalls: CookieJar[] = [];
  return {
    get state() {
      return state;
    },
    setJar(next) {
      setJarCalls.push(next);
      state = { ...state, jar: next };
    },
    setPairing(next) {
      state = { ...state, pairing: next };
    },
    async flush() {},
    close() {},
    setJarCalls,
  };
}

const okPblite = (text: string, setCookie?: readonly string[]): Response => {
  const headers = new Headers({ "content-type": "application/json+protobuf" });
  for (const c of setCookie ?? []) headers.append("set-cookie", c);
  return new Response(text, { status: 200, headers });
};

/** A 200 whose body never closes until the caller's signal aborts, modelling a long poll. */
const hangingStream = (signal?: AbortSignal): Response => {
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      const stop = () => {
        try {
          controller.error(new DOMException("aborted", "AbortError"));
        } catch {
          /* already closed */
        }
      };
      if (signal?.aborted) return stop();
      signal?.addEventListener("abort", stop, { once: true });
    },
  });
  return new Response(body, { status: 200 });
};

interface Recorded {
  readonly url: string;
  readonly method: string;
  readonly body: string | null;
  readonly headers: Headers;
}

interface HarnessConfig {
  readonly jar?: CookieJar;
  readonly pairing?: PairingState | null;
  /** Handler per matched route. `receive` may be a queue drained per call. */
  readonly configEmail?: string;
  readonly configStatus?: number;
  readonly rotationPage?: () => Response;
  readonly rotationPost?: () => Response;
  readonly refreshResponse?: () => Response;
  readonly refreshScript?: readonly RefreshResponse[];
  readonly receive?: (signal?: AbortSignal) => Response;
  readonly newRequestId?: () => string;
  /** The resume cursor the store holds at start; null is a fresh session. */
  readonly lastSeen?: string | null;
}

function harness(config: HarnessConfig = {}) {
  const store = makeStore({
    jar: config.jar ?? jar("a"),
    pairing: config.pairing === undefined ? PAIRING : config.pairing,
    lastSeen: config.lastSeen ?? null,
  });
  const clock = new FakeClock();
  const calls: Recorded[] = [];
  const receivedAuths: Array<{ requestId: string; token: Uint8Array }> = [];
  const receivedResumes: Array<{ lastSeenMicros?: bigint; nowMs: number }> = [];
  const signedAt: bigint[] = [];
  const refreshScript = [...(config.refreshScript ?? [{ kind: "token", token: "token-fresh", ttlMicros: 3_600_000_000n } as RefreshResponse])];

  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = typeof url === "string" ? url : url instanceof URL ? url.href : url.url;
    const headers = new Headers(init?.headers);
    const method = init?.method ?? (init?.body === undefined ? "GET" : "POST");
    calls.push({ url: u, method, body: typeof init?.body === "string" ? init.body : null, headers });
    if (u.includes("/web/config")) {
      return new Response(config.configEmail ?? "someone@example.com", {
        status: config.configStatus ?? 200,
      });
    }
    if (u.includes("RotateCookiesPage")) {
      return (config.rotationPage ?? (() => new Response("no token", { status: 200 })))();
    }
    if (u.includes("RotateCookies")) {
      return (config.rotationPost ?? (() => okPblite("[]")))();
    }
    if (u.includes("RegisterRefresh")) {
      return (config.refreshResponse ?? (() => okPblite('[["ok"]]')))();
    }
    if (u.includes("ReceiveMessages")) {
      return (config.receive ?? hangingStream)(init?.signal ?? undefined);
    }
    throw new Error(`unrouted fetch: ${u}`);
  }) as unknown as typeof fetch;

  const codecs: AdapterCodecs = {
    buildReceiveRequest: (auth, resume) => {
      receivedAuths.push({ requestId: auth.requestId, token: auth.tachyonAuthToken });
      receivedResumes.push(resume);
      return "RECEIVE_BODY";
    },
    buildRegisterRefresh: (micros) => {
      signedAt.push(micros);
      return "REFRESH_BODY";
    },
    parseRefreshResponse: () => refreshScript.shift() ?? { kind: "no-token-data" },
    parseConfigIdentity: (text) => (text === "" ? null : text),
    decodeAuthToken: (token) => enc.encode(token),
  };

  const adapter = createSessionAdapter({
    fetchImpl,
    now: () => clock.now(),
    sleep: async () => {},
    store,
    endpoints: ENDPOINTS,
    codecs,
    random: () => 1,
    ...(config.newRequestId ? { newRequestId: config.newRequestId } : {}),
  });

  return { adapter, store, clock, calls, receivedAuths, receivedResumes, signedAt };
}

const matched = (calls: readonly Recorded[]): string[] =>
  calls.map((c) => {
    if (c.url.includes("/web/config")) return "config";
    if (c.url.includes("RotateCookiesPage")) return "rotate-page";
    if (c.url.includes("RotateCookies")) return "rotate-post";
    if (c.url.includes("RegisterRefresh")) return "refresh";
    if (c.url.includes("ReceiveMessages")) return "receive";
    return "UNKNOWN";
  });

describe("probeAccountEmail", () => {
  test("a 200 config with an email means the jar is alive", async () => {
    const h = harness({ configEmail: "me@example.com" });
    await expect(h.adapter.transport.probeAccountEmail()).resolves.toBe("me@example.com");
    expect(matched(h.calls)).toEqual(["config"]);
  });

  test("a non-2xx config is a dead jar, reported as null and never parsed", async () => {
    const h = harness({ configStatus: 401 });
    await expect(h.adapter.transport.probeAccountEmail()).resolves.toBeNull();
  });

  test("an empty body identifies nobody: null, not an empty string", async () => {
    const h = harness({ configEmail: "" });
    await expect(h.adapter.transport.probeAccountEmail()).resolves.toBeNull();
  });
});

describe("registerRefresh", () => {
  test("maps a token response through the injected parser, signing the given timestamp", async () => {
    const h = harness({
      refreshScript: [{ kind: "token", token: "tok-1", ttlMicros: 60_000_000n }],
    });
    const out = await h.adapter.transport.registerRefresh(1_700_000_000_000_000n);
    expect(out).toEqual({ kind: "token", token: "tok-1", ttlMicros: 60_000_000n });
    expect(h.signedAt).toEqual([1_700_000_000_000_000n]);
    expect(matched(h.calls)).toEqual(["refresh"]);
  });

  test("clock-skew and no-token-data pass through as their own arms", async () => {
    const skew = harness({ refreshScript: [{ kind: "clock-skew", serverTimeMicros: 42n }] });
    await expect(skew.adapter.transport.registerRefresh(0n)).resolves.toEqual({
      kind: "clock-skew",
      serverTimeMicros: 42n,
    });

    const none = harness({ refreshScript: [{ kind: "no-token-data" }] });
    await expect(none.adapter.transport.registerRefresh(0n)).resolves.toEqual({
      kind: "no-token-data",
    });
  });

  test("a 401 on refresh surfaces as a typed TransportError, so 018 can call it a death", async () => {
    const h = harness({ refreshResponse: () => new Response("", { status: 401 }) });
    await expect(h.adapter.transport.registerRefresh(0n)).rejects.toMatchObject({
      name: "TransportError",
      kind: "unauthorized",
      status: 401,
    });
  });
});

describe("runReceiveStream — auth rides in the body (hazard 2)", () => {
  function streamOptions(signal: AbortSignal, over: Partial<ReceiveStreamOptions> = {}): ReceiveStreamOptions {
    return {
      signal,
      onFrame: () => {},
      sweep: () => {},
      refresh: async () => {},
      ...over,
    };
  }

  test("the minted header rides in the body, and no HTTP header carries the Tachyon token", async () => {
    const h = harness({ newRequestId: () => "req-fixed" });
    const controller = new AbortController();
    const run = h.adapter.transport.runReceiveStream(streamOptions(controller.signal));
    await settle();

    const receive = h.calls.find((c) => c.url.includes("ReceiveMessages"));
    expect(receive?.method).toBe("POST");
    expect(receive?.body).toBe("RECEIVE_BODY");
    // Hazard 2 is that the TACHYON auth header (the token) rides in the BODY, never an HTTP header,
    // and it still does: it reaches buildReceiveRequest below and no header carries the token. What
    // changed is that `authorization` is no longer null — the adapter now sends `sapisidHash: true`,
    // so this header carries the SAPISIDHASH, a cookie-derived credential and a DIFFERENT thing from
    // the Tachyon token. Deleting this check would stop
    // guarding hazard 2; re-expressing it keeps the real claim — the token is not in any header.
    const authorization = receive?.headers.get("authorization");
    expect(authorization).toMatch(/^SAPISIDHASH /);
    expect(authorization).not.toContain("token-original");
    expect(receive?.headers.get("cookie")).toContain("SAPISID=");
    expect(receive?.headers.get("content-type")).toBe("application/json+protobuf");

    expect(h.receivedAuths).toHaveLength(1);
    expect(h.receivedAuths[0]?.requestId).toBe("req-fixed");
    expect(h.receivedAuths[0]?.token).toEqual(enc.encode("token-original"));

    controller.abort();
    await expect(run).resolves.toEqual({ kind: "aborted" });
  });

  test("refresh runs before buildRequest, so the header carries the freshest token", async () => {
    const h = harness();
    const controller = new AbortController();
    const run = h.adapter.transport.runReceiveStream(
      streamOptions(controller.signal, {
        refresh: async () => {
          h.store.setPairing({ ...PAIRING, tachyonToken: "token-refreshed" });
        },
      }),
    );
    await settle();
    expect(h.receivedAuths[0]?.token).toEqual(enc.encode("token-refreshed"));
    controller.abort();
    await run;
  });
});

describe("runReceiveStream — the resume cursor rides in the request", () => {
  const streamOptions = (signal: AbortSignal): ReceiveStreamOptions => ({
    signal,
    onFrame: () => {},
    sweep: () => {},
    refresh: async () => {},
  });

  test("a held cursor reaches the codec as micros, with the host clock beside it", async () => {
    // Past 2^53, so a store that had narrowed it to a number would hand the codec a different value.
    const h = harness({ lastSeen: "9007199254740993" });
    const controller = new AbortController();
    const run = h.adapter.transport.runReceiveStream(streamOptions(controller.signal));
    await settle();
    expect(h.receivedResumes).toEqual([{ lastSeenMicros: 9_007_199_254_740_993n, nowMs: 0 }]);
    controller.abort();
    await run;
  });

  test("no cursor means the field is absent, not zero, so the codec falls back to now − 60 s", async () => {
    const h = harness();
    const controller = new AbortController();
    const run = h.adapter.transport.runReceiveStream(streamOptions(controller.signal));
    await settle();
    expect(h.receivedResumes).toEqual([{ nowMs: 0 }]);
    expect(h.receivedResumes[0]).not.toHaveProperty("lastSeenMicros");
    controller.abort();
    await run;
  });
});

describe("runReceiveStream — a 401 is fatal (the recovery hook was deleted)", () => {
  test("a 401 through the chokepoint ends the stream with its status", async () => {
    const h = harness({ receive: () => new Response("", { status: 401 }) });
    const controller = new AbortController();
    const exit = await h.adapter.transport.runReceiveStream({
      signal: controller.signal,
      onFrame: () => {},
      sweep: () => {},
      refresh: async () => {},
    });
    expect(exit).toEqual({ kind: "fatal", status: 401 });
  });
});

describe("the jar-persistence path (hazard 1): the sink is the only writer", () => {
  test("a Set-Cookie on a relay response is persisted through onJarUpdate into the store", async () => {
    const h = harness({
      refreshResponse: () => okPblite('[["ok"]]', ["__Secure-1PSIDTS=advanced-ts; Path=/"]),
    });
    expect(h.store.state.jar["__Secure-1PSIDTS"]).toBe("1psidts-a");
    await h.adapter.transport.registerRefresh(0n);
    // The only path from an absorbed Set-Cookie to the store is the transport's onJarUpdate sink.
    expect(h.store.setJarCalls).toHaveLength(1);
    expect(h.store.state.jar["__Secure-1PSIDTS"]).toBe("advanced-ts");
  });

  test("rotation routed through the transport advances the jar via the same sink", async () => {
    const h = harness({
      rotationPage: () => new Response("init('the-token', 504.0, 0.0, 0.0, 600.0)", { status: 200 }),
      rotationPost: () => okPblite("[]", ["__Secure-1PSIDTS=rotated-ts; Path=/"]),
    });
    const outcome = await h.adapter.rotator.cycle(h.store.state.jar);
    expect(outcome.kind).toBe("advanced");
    // advanceSession writes to nothing; the store moved only because the chokepoint sink wrote it.
    expect(h.store.state.jar["__Secure-1PSIDTS"]).toBe("rotated-ts");
    expect(h.store.setJarCalls.length).toBeGreaterThanOrEqual(1);
    // And the jar advanceSession returns matches what the sink persisted, so the redundant
    // store.setJar(outcome.jar) is a same-value re-write here — see 
    if (outcome.kind === "advanced") expect(outcome.jar["__Secure-1PSIDTS"]).toBe("rotated-ts");
  });

  test("a rotation that offers no token leaves the jar untouched", async () => {
    const h = harness();
    const outcome = await h.adapter.rotator.cycle(h.store.state.jar);
    expect(outcome.kind).toBe("not-due");
    expect(h.store.setJarCalls).toHaveLength(0);
    expect(h.store.state.jar["__Secure-1PSIDTS"]).toBe("1psidts-a");
  });
});

describe("a full simulated connect over the real 018 Session", () => {
  async function connect(over: HarnessConfig = {}) {
    const h = harness(over);
    const session = await Session.connect({
      transport: h.adapter.transport,
      store: h.store,
      rotator: h.adapter.rotator,
      clock: h.clock,
      correlation: new CorrelationRegistry<string>(() => h.clock.now(), 30_000),
      onFrame: () => {},
      onDead: () => {},
    });
    await settle();
    return { h, session };
  }

  test("wires every step in order: rotator → token → stream, stream POSTs with auth", async () => {
    const { h, session } = await connect();
    expect(session.status).toBe("live");

    // The connect ladder. `config` is deliberately absent: it was dropped once measured to return 200
    // and a parseable body with no cookies at all, which made it useless as a liveness gate.
    expect(matched(h.calls)).toEqual(["rotate-page", "refresh", "receive"]);

    const receive = h.calls.find((c) => c.url.includes("ReceiveMessages"));
    expect(receive?.method).toBe("POST");
    // The Tachyon auth header rides in the body, proven by `receivedAuths` below. The `authorization`
    // header now carries the SAPISIDHASH (`sapisidHash: true`), a
    // cookie credential distinct from the token — so this asserts the token is absent from it rather
    // than that no auth header exists.
    expect(receive?.headers.get("authorization")).toMatch(/^SAPISIDHASH /);
    expect(receive?.headers.get("authorization")).not.toContain("token-fresh");
    expect(h.receivedAuths[0]?.token).toEqual(enc.encode("token-fresh"));
    expect(session.isTokenFresh()).toBe(true);

    await session.stop();
    expect(h.clock.pending).toBe(0);
  });

  test("observe-only: a whole connect touches only read/refresh endpoints, no mutate path", async () => {
    const { h, session } = await connect();
    const kinds = new Set(matched(h.calls));
    expect([...kinds].sort()).toEqual(["receive", "refresh", "rotate-page"]);
    // No send / react / mark-read / typing / delete endpoint is constructible through the adapter.
    expect(h.calls.some((c) => /Send|React|Delete|Ack|Typing|MarkRead/i.test(c.url))).toBe(false);
    await session.stop();
  });

  test("a dead jar at connect is refused before the stream opens", async () => {
    // A 401 from the first authenticated call, which is now the only thing that means a dead jar.
    const h = harness({ refreshResponse: () => new Response("", { status: 401 }) });
    await expect(
      Session.connect({
        transport: h.adapter.transport,
        store: h.store,
        rotator: h.adapter.rotator,
        clock: h.clock,
        correlation: new CorrelationRegistry<string>(() => h.clock.now(), 30_000),
        onFrame: () => {},
        onDead: () => {},
      }),
    ).rejects.toMatchObject({ name: "JarDeadError" });
    // The rotator fires before the refusal is known; no stream is ever opened.
    expect(matched(h.calls)).toEqual(["rotate-page", "refresh"]);
  });
});

describe("the built chokepoint is exposed", () => {
  test("the adapter returns the underlying Transport for reuse and inspection", () => {
    const h = harness();
    expect(h.adapter.httpTransport).toBeDefined();
    expect(typeof h.adapter.httpTransport.asFetch).toBe("function");
    // Guards against the module smuggling in a second, differently-wired chokepoint.
    expect(h.adapter.httpTransport.constructor.name).toBe("Transport");
  });
});
