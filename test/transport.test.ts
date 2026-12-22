// Verified offline, with an injected fetch and an injected clock. Nothing here touches
// the network or the account.
//
// The suite that matters most is absorption. Folding Set-Cookie wherever a response happens
// to be handled produces a jar that is current in memory and stale on disk: every restart
// reloads a dead session and the cause reads as server-side expiry. So these tests count sink
// calls rather than checking that a rotation "arrived somewhere", and they fold a second response
// into a jar the first one already advanced, which is the shape that regressed.

import { describe, expect, test, vi } from "vitest";
import { pbliteEncode } from "../src/codec/pblite.js";
import { AuthHeaderSchema } from "../src/measured/gen/measured_pb.js";
import { runReceiveLoop } from "../src/session/reconnect.js";
import type { CookieJar } from "../src/session/cookies.js";
import {
  ERROR_BODY_EXCERPT_BYTES,
  PBLITE_CONTENT_TYPE,
  RELAY_NETWORK,
  RELAY_USER_AGENT,
  ROTATION_USER_AGENT,
  Transport,
  TransportError,
  isAttestationChallenge,
  UNARY_RELAY_ATTEMPTS,
  createAuthHeader,
  isPbliteContentType,
  sapisidHashHeader,
  userAgentFor,
  type JarUpdate,
  type TransportDeps,
} from "../src/session/transport.js";

const NOW = Date.UTC(2026, 7, 4, 12, 0, 0);
const RELAY_URL = "https://instantmessaging-pa.googleapis.com/$rpc/Messaging/ReceiveMessages";

/** A live-shaped jar plus the two classes of cookie the transport refuses to present. */
const fullJar: CookieJar = {
  SID: "sid-value",
  HSID: "hsid-value",
  SSID: "ssid-value",
  OSID: "osid-value",
  "__Secure-OSID": "secure-osid-value",
  APISID: "apisid-value",
  SAPISID: "sapisid-value",
  "__Secure-1PAPISID": "1papisid-value",
  "__Secure-3PAPISID": "3papisid-value",
  "__Secure-1PSID": "1psid-value",
  "__Secure-1PSIDTS": "sidts-original",
  "__Secure-3PSID": "3psid-value",
  "__Secure-3PSIDTS": "3psidts-original",
  SIDCC: "counter-value",
  "__Secure-1PSIDCC": "counter-1p-value",
  NID: "tracking-value",
};

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: string | undefined;
}

interface Reply {
  readonly status?: number;
  readonly body?: string;
  readonly contentType?: string | null;
  readonly setCookie?: readonly string[];
}

function toResponse(reply: Reply): Response {
  const headers = new Headers();
  if (reply.contentType !== null) headers.set("content-type", reply.contentType ?? PBLITE_CONTENT_TYPE);
  for (const sc of reply.setCookie ?? []) headers.append("set-cookie", sc);
  return new Response(reply.body ?? "[]", { status: reply.status ?? 200, headers });
}

type Responder = (call: Call) => Reply | Promise<Reply> | Response | Promise<Response>;

interface Harness {
  readonly transport: Transport;
  readonly calls: Call[];
  readonly updates: JarUpdate[];
  /** The caller-held jar. The transport borrows it; the sink is the only writer. */
  jar: CookieJar;
}

function harness(
  responder: Responder | readonly Reply[],
  overrides: Partial<TransportDeps> = {},
  initialJar: CookieJar = fullJar,
): Harness {
  const calls: Call[] = [];
  const updates: JarUpdate[] = [];
  const state: { jar: CookieJar } = { jar: initialJar };
  const queue = Array.isArray(responder) ? [...(responder as Reply[])] : null;

  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const call: Call = {
      url: String(url),
      method: init?.method ?? "GET",
      headers: Object.fromEntries(new Headers(init?.headers).entries()),
      body: typeof init?.body === "string" ? init.body : undefined,
    };
    calls.push(call);
    if (queue) {
      const reply = queue.shift();
      if (!reply) throw new Error("unexpected extra fetch");
      return toResponse(reply);
    }
    const result = await (responder as Responder)(call);
    return result instanceof Response ? result : toResponse(result);
  }) as unknown as typeof fetch;

  const transport = new Transport({
    fetchImpl,
    now: () => NOW,
    getJar: () => state.jar,
    onJarUpdate: (update) => {
      updates.push(update);
      state.jar = update.jar;
    },
    ...overrides,
  });

  return {
    transport,
    calls,
    updates,
    get jar() {
      return state.jar;
    },
  };
}

const cookiesOf = (call: Call): Record<string, string> =>
  Object.fromEntries(
    (call.headers["cookie"] ?? "")
      .split("; ")
      .filter(Boolean)
      .map((pair) => {
        const eq = pair.indexOf("=");
        return [pair.slice(0, eq), pair.slice(eq + 1)];
      }),
  );

describe("presenting the jar", () => {
  test("presents the narrowed set and no counters or tracking cookies", async () => {
    const h = harness([{}]);
    await h.transport.send({ url: RELAY_URL });

    const sent = cookiesOf(h.calls[0]!);
    expect(Object.keys(sent).sort()).toEqual(
      [
        "OSID",
        "SAPISID",
        "__Secure-1PSIDTS",
        "__Secure-3PAPISID",
        "__Secure-3PSID",
        "__Secure-3PSIDTS",
        "__Secure-OSID",
      ].sort(),
    );
    expect(sent["SIDCC"]).toBeUndefined();
    expect(sent["__Secure-1PSIDCC"]).toBeUndefined();
    expect(sent["NID"]).toBeUndefined();
  });

  test("both halves of the origin session are transmitted", async () => {
    // A drop-one measurement dropped these, and its config-floor result was then found void:
    // measurement void (an inverted liveness check). `/web/config` needs an OSID, so they are
    // presented again — and presented everywhere, because the jar is narrowed once, not per host.
    const h = harness([{}]);
    await h.transport.send({ url: RELAY_URL });
    const sent = cookiesOf(h.calls[0]!);
    expect(sent["OSID"]).toBe("osid-value");
    expect(sent["__Secure-OSID"]).toBe("secure-osid-value");
  });

  test("the jar is read per request, so a rotation reaches the next one", async () => {
    const h = harness([{ setCookie: ["__Secure-1PSIDTS=sidts-fresh; Path=/; Secure"] }, {}]);
    await h.transport.send({ url: RELAY_URL });
    await h.transport.send({ url: RELAY_URL });

    expect(cookiesOf(h.calls[0]!)["__Secure-1PSIDTS"]).toBe("sidts-original");
    expect(cookiesOf(h.calls[1]!)["__Secure-1PSIDTS"]).toBe("sidts-fresh");
  });
});

describe("two User-Agents, deliberately", () => {
  test("relay calls send the Android User-Agent", async () => {
    const h = harness([{}]);
    await h.transport.send({ url: RELAY_URL, kind: "relay" });
    expect(h.calls[0]!.headers["user-agent"]).toBe(RELAY_USER_AGENT);
    expect(RELAY_USER_AGENT).toContain("Android");
  });

  test("rotation calls send the desktop User-Agent, which the relay one is not", async () => {
    const h = harness([{}]);
    await h.transport.send({ url: "https://accounts.google.com/RotateCookiesPage", kind: "rotation" });
    expect(h.calls[0]!.headers["user-agent"]).toBe(ROTATION_USER_AGENT);
    expect(ROTATION_USER_AGENT).not.toContain("Android");
    expect(ROTATION_USER_AGENT).not.toBe(RELAY_USER_AGENT);
  });

  test("relay is the default kind", async () => {
    const h = harness([{}]);
    await h.transport.send({ url: RELAY_URL });
    expect(h.calls[0]!.headers["user-agent"]).toBe(userAgentFor("relay"));
  });
});

describe("absorbing Set-Cookie, exactly once", () => {
  test("a rotation on a unary response reaches the sink once", async () => {
    const h = harness([
      { setCookie: ["__Secure-1PSIDTS=sidts-fresh; Path=/; Secure; HttpOnly"] },
    ]);
    await h.transport.callUnary({ url: RELAY_URL });

    expect(h.updates).toHaveLength(1);
    expect(h.updates[0]!.advanced).toEqual(["__Secure-1PSIDTS"]);
    expect(h.jar["__Secure-1PSIDTS"]).toBe("sidts-fresh");
  });

  test("a rotation on a non-2xx response is still absorbed", async () => {
    const h = harness([
      { status: 401, setCookie: ["__Secure-1PSIDTS=sidts-fresh; Path=/; Secure"] },
    ]);
    await expect(h.transport.callUnary({ url: RELAY_URL })).rejects.toBeInstanceOf(TransportError);
    expect(h.updates).toHaveLength(1);
    expect(h.jar["__Secure-1PSIDTS"]).toBe("sidts-fresh");
  });

  test("the stream path absorbs from headers without consuming the body", async () => {
    const h = harness([
      { body: "[[1],[2]]", setCookie: ["__Secure-1PSIDTS=sidts-fresh; Path=/"] },
    ]);
    const res = await h.transport.asFetch("relay")(RELAY_URL);

    expect(h.updates).toHaveLength(1);
    expect(res.bodyUsed).toBe(false);
    await expect(res.text()).resolves.toBe("[[1],[2]]");
  });

  test("reading the body afterwards does not absorb a second time", async () => {
    const h = harness([{ setCookie: ["__Secure-1PSIDTS=sidts-fresh; Path=/"] }]);
    const res = await h.transport.send({ url: RELAY_URL });
    await res.text();
    expect(h.updates).toHaveLength(1);
  });

  test("a deletion removes the cookie rather than storing an empty string", async () => {
    const h = harness([{ setCookie: ["__Secure-3PSID=; Path=/; Max-Age=0"] }]);
    await h.transport.send({ url: RELAY_URL });

    expect(h.updates[0]!.removed).toEqual(["__Secure-3PSID"]);
    expect("__Secure-3PSID" in h.jar).toBe(false);
    expect(h.jar["__Secure-3PSID"]).not.toBe("");
  });

  test("an expired Expires is a deletion too", async () => {
    const h = harness([{ setCookie: ["__Secure-3PSID=stale; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"] }]);
    await h.transport.send({ url: RELAY_URL });
    expect(h.updates[0]!.removed).toEqual(["__Secure-3PSID"]);
  });

  test("a response that repeats the current values does not dirty the store", async () => {
    const h = harness([{ setCookie: ["__Secure-1PSIDTS=sidts-original; Path=/"] }]);
    await h.transport.send({ url: RELAY_URL });
    expect(h.updates).toHaveLength(0);
  });

  test("cookies outside the presented set never reach the sink", async () => {
    const h = harness([{ setCookie: ["NID=new-tracking; Path=/", "SIDCC=new-counter; Path=/"] }]);
    await h.transport.send({ url: RELAY_URL });
    expect(h.updates).toHaveLength(0);
    expect(h.jar["NID"]).toBe("tracking-value");
  });

  test("a response with no Set-Cookie at all does not call the sink", async () => {
    const h = harness([{}]);
    await h.transport.send({ url: RELAY_URL });
    expect(h.updates).toHaveLength(0);
  });

  test("the second of two in-flight requests folds into the current jar, not its own snapshot", async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });

    const h = harness(async (call) => {
      if (call.url.endsWith("/first")) {
        return { setCookie: ["__Secure-1PSIDTS=sidts-fresh; Path=/"] };
      }
      await gate;
      return { setCookie: ["__Secure-3PSID=3psid-rotated; Path=/"] };
    });

    const second = h.transport.send({ url: "https://relay/second" });
    await h.transport.send({ url: "https://relay/first" });
    expect(h.jar["__Secure-1PSIDTS"]).toBe("sidts-fresh");

    release();
    await second;

    // The rollback this guards: folding into the snapshot the second request was built from would
    // republish sidts-original and lose the rotation the first response carried.
    expect(h.jar["__Secure-1PSIDTS"]).toBe("sidts-fresh");
    expect(h.jar["__Secure-3PSID"]).toBe("3psid-rotated");
    expect(h.updates).toHaveLength(2);
  });

  test("the sink is optional, and its absence does not break the request", async () => {
    const h = harness([{ setCookie: ["__Secure-1PSIDTS=sidts-fresh; Path=/"] }], {
      // Deliberately absent, which is what "no listener" means; an explicit undefined is a different thing.
    });
    await expect(h.transport.send({ url: RELAY_URL })).resolves.toBeInstanceOf(Response);
  });
});

describe("content type", () => {
  test("application/json+protobuf parses as pblite", async () => {
    const h = harness([{ body: '[null,["a"]]', contentType: PBLITE_CONTENT_TYPE }]);
    const res = await h.transport.callUnary({ url: RELAY_URL });
    expect(res.body).toEqual([null, ["a"]]);
  });

  test("text/plain is an alias and parses the same way", async () => {
    const h = harness([{ body: '[null,["a"]]', contentType: "text/plain" }]);
    const res = await h.transport.callUnary({ url: RELAY_URL });
    expect(res.body).toEqual([null, ["a"]]);
  });

  test("parameters on the alias are ignored", async () => {
    const h = harness([{ body: "[1]", contentType: "text/plain; charset=UTF-8" }]);
    await expect(h.transport.callUnary({ url: RELAY_URL })).resolves.toMatchObject({ status: 200 });
    expect(isPbliteContentType("APPLICATION/JSON+PROTOBUF; charset=utf-8")).toBe(true);
  });

  test("an unrelated content type is refused", async () => {
    const h = harness([{ body: "<html/>", contentType: "text/html" }]);
    await expect(h.transport.callUnary({ url: RELAY_URL })).rejects.toMatchObject({
      kind: "content-type",
    });
  });

  test("64-bit integers survive the parse", async () => {
    const h = harness([{ body: "[9007199254740993]" }]);
    const res = await h.transport.callUnary({ url: RELAY_URL });
    expect(res.body[0]).toBe(9007199254740993n);
  });

  test("a body that is not a JSON array is malformed, not a pblite message", async () => {
    const h = harness([{ body: '{"a":1}' }]);
    await expect(h.transport.callUnary({ url: RELAY_URL })).rejects.toMatchObject({
      kind: "malformed",
    });
  });

  test("a parse failure does not quote the body it failed on", async () => {
    const secret = "sidts-secret-value";
    const h = harness([{ body: `[${secret}` }]);
    const error = await h.transport.callUnary({ url: RELAY_URL }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(TransportError);
    expect(String(error)).not.toContain(secret);
    expect((error as TransportError).cause).toBeUndefined();
  });
});

describe("failure surfaces", () => {
  test("a 401 on a unary call is a typed error carrying the status", async () => {
    const h = harness([{ status: 401, body: "" }]);
    const error = await h.transport.callUnary({ url: RELAY_URL }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(TransportError);
    expect(error).toMatchObject({ kind: "unauthorized", status: 401, url: RELAY_URL });
  });

  test("other HTTP failures are typed too, and keep their status", async () => {
    // Three 5xx replies: the relay path retries, and the LAST attempt's status is the one reported.
    const h = harness([{ status: 500, body: "" }, { status: 500, body: "" }, { status: 500, body: "" }], {
      sleep: async () => {},
    });
    await expect(h.transport.callUnary({ url: RELAY_URL })).rejects.toMatchObject({
      kind: "http",
      status: 500,
    });
  });

  test("the stream path returns the 401 rather than throwing, so the stream layer can classify it", async () => {
    const h = harness([{ status: 401, body: "" }]);
    const res = await h.transport.asFetch("relay")(RELAY_URL);
    expect(res.status).toBe(401);
  });

  test("a 401 raised through the chokepoint is fatal, and its Set-Cookie is still absorbed", async () => {
    const h = harness([{ status: 401, body: "", setCookie: ["__Secure-3PSID=; Max-Age=0"] }]);

    const exit = await runReceiveLoop({
      fetchImpl: h.transport.asFetch("relay"),
      sleep: async () => {},
      buildRequest: () => ({ url: RELAY_URL }),
      onFrame: () => {},
    });

    expect(exit).toEqual({ kind: "fatal", status: 401 });
    // The dying session's Set-Cookie still went through the one absorption path.
    expect(h.updates[0]!.removed).toEqual(["__Secure-3PSID"]);
  });

  test("a unary network failure is typed and keeps its cause", async () => {
    const boom = new Error("connection reset");
    const h = harness(
      () => {
        throw boom;
      },
      { sleep: async () => {} }, // the relay retry would otherwise wait out real seconds here
    );
    const error = await h.transport.callUnary({ url: RELAY_URL }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(TransportError);
    expect((error as TransportError).kind).toBe("network");
    expect((error as TransportError).cause).toBe(boom);
  });

  test("the fetch adapter propagates a network failure unwrapped", async () => {
    const boom = new Error("connection reset");
    const h = harness(() => {
      throw boom;
    });
    await expect(h.transport.asFetch("relay")(RELAY_URL)).rejects.toBe(boom);
  });
});

describe("unary relay retry", () => {
  // `_.qz` wraps every Tachyon RPC in `retry(…, {attempts: 3, fl: NSa})` (mw_b:38524-38528): three
  // attempts in all, each wait the ladder rung plus 250-499 ms of jitter (mw_b:37361-37378). The rng
  // is pinned to 0, the jitter's floor, so the sequence is exact.
  function retrying(replies: readonly Reply[] | Responder) {
    const sleeps: number[] = [];
    const h = harness(replies, {
      sleep: async (ms) => {
        sleeps.push(ms);
      },
      random: () => 0,
    });
    return { ...h, sleeps, get calls() { return h.calls; } };
  }

  test("a 5xx is retried three times in all, on the ladder, and the last status is the verdict", async () => {
    const h = retrying([{ status: 500, body: "" }, { status: 503, body: "" }, { status: 502, body: "" }]);
    await expect(h.transport.callUnary({ url: RELAY_URL })).rejects.toMatchObject({
      kind: "http",
      status: 502,
    });
    expect(h.calls).toHaveLength(UNARY_RELAY_ATTEMPTS);
    expect(h.sleeps).toEqual([1250, 2250]);
  });

  test("a 5xx that recovers returns the later success", async () => {
    const h = retrying([{ status: 500, body: "" }, { body: "[1]" }]);
    await expect(h.transport.callUnary({ url: RELAY_URL })).resolves.toMatchObject({ status: 200 });
    expect(h.calls).toHaveLength(2);
    expect(h.sleeps).toEqual([1250]);
  });

  test("a network failure is retried the same way, and keeps the last cause", async () => {
    let attempts = 0;
    const h = retrying(() => {
      attempts += 1;
      throw new Error(`connection reset ${attempts}`);
    });
    const error = await h.transport.callUnary({ url: RELAY_URL }).catch((e: unknown) => e);
    expect((error as TransportError).kind).toBe("network");
    expect(String((error as TransportError).cause)).toContain("connection reset 3");
    expect(h.sleeps).toEqual([1250, 2250]);
  });

  test("a 4xx is never retried: the request is wrong, not the weather", async () => {
    for (const status of [400, 401, 403, 404, 429]) {
      const h = retrying([{ status, body: "" }]);
      await expect(h.transport.callUnary({ url: RELAY_URL })).rejects.toMatchObject({ status });
      expect(h.calls).toHaveLength(1);
      expect(h.sleeps).toEqual([]);
    }
  });

  test("rotation calls are never retried: they have their own cadence and a 429 for hot retries", async () => {
    const h = retrying([{ status: 500, body: "" }]);
    await expect(
      h.transport.callUnary({ url: "https://accounts.google.com/RotateCookies", kind: "rotation" }),
    ).rejects.toMatchObject({ status: 500 });
    expect(h.calls).toHaveLength(1);
    expect(h.sleeps).toEqual([]);
  });

  test("an aborted request is not retried", async () => {
    const controller = new AbortController();
    const h = retrying(() => {
      controller.abort();
      throw new Error("aborted");
    });
    await expect(
      h.transport.callUnary({ url: RELAY_URL, signal: controller.signal }),
    ).rejects.toMatchObject({ kind: "network" });
    expect(h.calls).toHaveLength(1);
    expect(h.sleeps).toEqual([]);
  });
});

describe("what a failed body says", () => {
  test("a pblite RpcStatus 401 yields the status name and the ErrorInfo reason", async () => {
    // Under `application/json+protobuf` the body is `[code, message, details]` (mw_b:37541-37557);
    // measured 2026-08-03 as `[16, "Request had invalid authentication credentials …", …]` with a
    // `SESSION_COOKIE_INVALID` ErrorInfo among the details. That reason is what tells a dead jar from
    // any other 401, and it used to be thrown away with the body.
    const body =
      '[16,"Request had invalid authentication credentials.",' +
      '[["type.googleapis.com/google.rpc.ErrorInfo",["SESSION_COOKIE_INVALID","instantmessaging-pa.googleapis.com",[]]]]]';
    const h = harness([{ status: 401, body }]);
    const error = await h.transport.callUnary({ url: RELAY_URL }).catch((e: unknown) => e);
    expect(error).toMatchObject({
      kind: "unauthorized",
      status: 401,
      grpcStatus: "UNAUTHENTICATED",
      reason: "SESSION_COOKIE_INVALID",
      bodyExcerpt: body,
    });
    expect((error as TransportError).message).toBe(
      "transport: HTTP 401 UNAUTHENTICATED SESSION_COOKIE_INVALID",
    );
  });

  test("the attestation challenge: PERMISSION_DENIED with a TachyonError 49 detail", async () => {
    // Google's 20261201 client checks code 7 plus a TachyonError detail whose field 1 is 49 (`oxa`) and
    // answers with BotGuard. The detail is an Any, `[typeUrl, value]`, its value a nested pblite array.
    const body =
      '[7,"The caller does not have permission",' +
      '[["type.googleapis.com/google.internal.communications.instantmessaging.v1.TachyonError",[49]]]]';
    const h = harness([{ status: 403, body }]);
    const error = await h.transport.callUnary({ url: RELAY_URL }).catch((e: unknown) => e);
    expect(error).toMatchObject({ kind: "http", status: 403, grpcStatus: "PERMISSION_DENIED", tachyonErrorCode: 49 });
    expect(isAttestationChallenge(error)).toBe(true);
    expect((error as TransportError).message).toBe("transport: HTTP 403 PERMISSION_DENIED TachyonError 49");
    expect(h.calls).toHaveLength(1); // a 4xx is never retried
  });

  test("the TachyonError code is read from the bytes form too, and only 49 is the challenge", async () => {
    // base64 of {1: 49} is "CDE=". A relay sending the Any value as bytes must not read as "no code".
    const asBytes =
      '[7,"denied",[["type.googleapis.com/google.internal.communications.instantmessaging.v1.TachyonError","CDE="]]]';
    const bytesError = await harness([{ status: 403, body: asBytes }])
      .transport.callUnary({ url: RELAY_URL })
      .catch((e: unknown) => e);
    expect((bytesError as TransportError).tachyonErrorCode).toBe(49);
    expect(isAttestationChallenge(bytesError)).toBe(true);

    const other =
      '[7,"denied",[["type.googleapis.com/google.internal.communications.instantmessaging.v1.TachyonError",[48]]]]';
    const otherError = await harness([{ status: 403, body: other }])
      .transport.callUnary({ url: RELAY_URL })
      .catch((e: unknown) => e);
    expect((otherError as TransportError).tachyonErrorCode).toBe(48);
    expect(isAttestationChallenge(otherError)).toBe(false);

    const plain = await harness([{ status: 403, body: '[7,"denied",[]]' }])
      .transport.callUnary({ url: RELAY_URL })
      .catch((e: unknown) => e);
    expect((plain as TransportError).tachyonErrorCode).toBeNull();
    expect(isAttestationChallenge(plain)).toBe(false);
  });

  test("the JSON error shape yields the same facts", async () => {
    const body = JSON.stringify({
      error: {
        code: 401,
        message: "Request had invalid authentication credentials.",
        status: "UNAUTHENTICATED",
        details: [
          { "@type": "type.googleapis.com/google.rpc.ErrorInfo", reason: "SESSION_COOKIE_INVALID" },
        ],
      },
    });
    const h = harness([{ status: 401, body, contentType: "application/json" }]);
    await expect(h.transport.callUnary({ url: RELAY_URL })).rejects.toMatchObject({
      grpcStatus: "UNAUTHENTICATED",
      reason: "SESSION_COOKIE_INVALID",
    });
  });

  test("a body that says nothing leaves the fields null and the message bare", async () => {
    const h = harness([{ status: 400, body: "<html>nope</html>", contentType: "text/html" }]);
    const error = await h.transport.callUnary({ url: RELAY_URL }).catch((e: unknown) => e);
    expect(error).toMatchObject({ status: 400, grpcStatus: null, reason: null });
    expect((error as TransportError).message).toBe("transport: HTTP 400");
    expect((error as TransportError).bodyExcerpt).toBe("<html>nope</html>");
  });

  test("the excerpt is bounded and never reaches the message", async () => {
    const body = "x".repeat(ERROR_BODY_EXCERPT_BYTES * 4);
    const h = harness([{ status: 400, body }]);
    const error = await h.transport.callUnary({ url: RELAY_URL }).catch((e: unknown) => e);
    expect((error as TransportError).bodyExcerpt).toHaveLength(ERROR_BODY_EXCERPT_BYTES);
    expect(String(error)).not.toContain("xxxx");
  });
});

describe("request shaping", () => {
  test("a body implies POST and the pblite content type", async () => {
    const h = harness([{}]);
    await h.transport.send({ url: RELAY_URL, body: "[1,2]" });
    expect(h.calls[0]!.method).toBe("POST");
    expect(h.calls[0]!.headers["content-type"]).toBe(PBLITE_CONTENT_TYPE);
    expect(h.calls[0]!.body).toBe("[1,2]");
  });

  test("no body means GET and no content type", async () => {
    const h = harness([{}]);
    await h.transport.send({ url: RELAY_URL });
    expect(h.calls[0]!.method).toBe("GET");
    expect(h.calls[0]!.headers["content-type"]).toBeUndefined();
  });

  test("X-Goog-Api-Key rides along when the caller supplies one", async () => {
    const withKey = harness([{}], { apiKey: "AIza-test-key" });
    await withKey.transport.send({ url: RELAY_URL });
    expect(withKey.calls[0]!.headers["x-goog-api-key"]).toBe("AIza-test-key");

    const without = harness([{}]);
    await without.transport.send({ url: RELAY_URL });
    expect(without.calls[0]!.headers["x-goog-api-key"]).toBeUndefined();
  });

  test("relay API calls carry X-User-Agent grpc-web-javascript/0.1; a page fetch does not", async () => {
    // The one header Google's gRPC-web transport adds besides Content-Type (`V5a`, mw_b:49521-49524).
    const h = harness([{}, {}]);
    await h.transport.send({ url: RELAY_URL });
    await h.transport.send({ url: "https://messages.google.com/web/config" });
    expect(h.calls[0]!.headers["x-user-agent"]).toBe("grpc-web-javascript/0.1");
    expect(h.calls[1]!.headers["x-user-agent"]).toBeUndefined();
  });

  test("caller headers override the defaults", async () => {
    const h = harness([{}]);
    await h.transport.send({
      url: RELAY_URL,
      body: "[]",
      headers: { "content-type": "application/json", "x-user-agent": "grpc-web-javascript/0.1" },
    });
    expect(h.calls[0]!.headers["content-type"]).toBe("application/json");
    expect(h.calls[0]!.headers["x-user-agent"]).toBe("grpc-web-javascript/0.1");
  });
});

describe("SAPISIDHASH, built but off", () => {
  test("no Authorization header by default", async () => {
    const h = harness([{}]);
    await h.transport.send({ url: RELAY_URL });
    expect(h.calls[0]!.headers["authorization"]).toBeUndefined();
  });

  test("turning it on attaches the tokens the MINIMAL jar can build — two, not three", async () => {
    // CHANGED 2026-08-05, and it is a real consequence of the 13->5 pare-down worth stating rather
    // than quietly editing: SAPISID1PHASH is derived from `__Secure-1PAPISID`, which the drop-one
    // measured as droppable (relay and stream both returned HTTP 200 without it),
    // so it is no longer presented and that token can no longer be built. Google accepts the pair.
    // If a WRITE path ever needs the full triple, `__Secure-1PAPISID` comes back — re-run the
    // drop-one against that path before assuming it does not.
    const h = harness([{}], { sapisidHash: true });
    await h.transport.send({ url: RELAY_URL });
    const value = h.calls[0]!.headers["authorization"] ?? "";
    expect(value).toContain("SAPISIDHASH ");
    expect(value).toContain("SAPISID3PHASH ");
    expect(value).not.toContain("SAPISID1PHASH "); // not presented, so not buildable
  });

  test("the three tokens hash three different cookies", () => {
    // The falsifier for the correction. One digest relabelled three times passes every
    // test written against a jar whose 1P/3P cookies agree, and fails here.
    const value = sapisidHashHeader(
      {
        SAPISID: "aaa",
        "__Secure-1PAPISID": "bbb",
        "__Secure-3PAPISID": "ccc",
      },
      { origin: "https://messages.google.com", nowMs: NOW },
    );
    const digests = (value ?? "").split(" ").filter((_, i) => i % 2 === 1);
    expect(digests).toHaveLength(3);
    expect(new Set(digests).size).toBe(3);
  });

  test("identical cookies give identical digests, which is why the shortcut looks right", () => {
    const value = sapisidHashHeader(
      { SAPISID: "same", "__Secure-1PAPISID": "same", "__Secure-3PAPISID": "same" },
      { nowMs: NOW },
    );
    const digests = (value ?? "").split(" ").filter((_, i) => i % 2 === 1);
    expect(new Set(digests).size).toBe(1);
  });

  test("the timestamped branch is ts_<40 lowercase hex>", () => {
    const value = sapisidHashHeader({ SAPISID: "aaa" }, { nowMs: NOW });
    expect(value).toMatch(new RegExp(`^SAPISIDHASH ${Math.floor(NOW / 1000)}_[0-9a-f]{40}$`));
  });

  test("the plain branch has no timestamp and no prefix", () => {
    const value = sapisidHashHeader({ SAPISID: "aaa" }, { nowMs: NOW, timestamped: false });
    expect(value).toMatch(/^SAPISIDHASH [0-9a-f]{40}$/);
  });

  test("a non-secure origin falls back to APISIDHASH alone", () => {
    const value = sapisidHashHeader(
      { APISID: "apisid-value", SAPISID: "sapisid-value", "__Secure-1PAPISID": "x" },
      { origin: "http://localhost:8080", nowMs: NOW },
    );
    expect(value).toMatch(/^APISIDHASH /);
    expect(value).not.toContain("SAPISID1PHASH");
  });

  test("a jar with none of the cookies produces nothing to send", () => {
    expect(sapisidHashHeader({ SID: "sid" }, { nowMs: NOW })).toBeNull();
  });
});

describe("the relay auth header", () => {
  test("the token lands at field 6", () => {
    const header = createAuthHeader({
      requestId: "0f9a0b7e-0000-4000-8000-000000000000",
      tachyonAuthToken: new Uint8Array([1, 2, 3]),
    });
    const slots = pbliteEncode(header, AuthHeaderSchema);
    expect(slots[5]).toBe("AQID"); // field 6, base64 of the token bytes
    expect(slots[0]).toBe("0f9a0b7e-0000-4000-8000-000000000000");
  });

  test("an absent token fails here rather than at the relay", () => {
    expect(() =>
      createAuthHeader({ requestId: "r", tachyonAuthToken: new Uint8Array(0) }),
    ).toThrow(TransportError);
  });

  test("the network discriminator defaults to a measured-accepted value and is overridable", () => {
    const base = createAuthHeader({ requestId: "r", tachyonAuthToken: new Uint8Array([1]) });
    expect(base.network).toBe(RELAY_NETWORK);
    const other = createAuthHeader({
      requestId: "r",
      tachyonAuthToken: new Uint8Array([1]),
      network: "Bugle",
    });
    expect(other.network).toBe("Bugle");
  });
});
