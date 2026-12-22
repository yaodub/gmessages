// Verifies the rotation flow with an injected fetch. No network, no account.
//
// The suite that matters most is "a 200 is not success". Rotation returned 200 for a full day
// while advancing nothing, because the POST body was a placeholder, and every surface signal said
// it worked. These tests make that state a distinct, named outcome rather than a silent pass.

import { describe, expect, test } from "vitest";
import {
  MIN_ROTATION_INTERVAL_SECONDS,
  NEVER_AGAIN_SECONDS,
  ROTATION_USER_AGENT,
  advanceSession,
  nextPollSeconds,
  parseRetryInterval,
  parseRotationToken,
  rotationBackoffSeconds,
} from "../src/session/rotation.js";

const NOW = () => Date.UTC(2026, 7, 3, 12, 0, 0);

const jar = {
  SID: "sid-value",
  SAPISID: "sapisid-value",
  "__Secure-1PSID": "1psid-value",
  "__Secure-1PSIDTS": "sidts-original",
  "__Secure-3PSID": "3psid-value",
  "__Secure-3PSIDTS": "3psidts-original",
};

/** The real page, reduced to the part that carries meaning. */
const pageWithToken = (token = "5957327215258529345", ogPid = "504.0") =>
  `<!DOCTYPE html><html><body><script src='//gstatic/m=hfcr' nonce="x"></script>` +
  `<script>init('${token}', ${ogPid}, 0.0, 0.0, 600.0)</script></body></html>`;

/** The same page when no rotation is due. Normal, not an error. */
const pageWithoutToken =
  `<!DOCTYPE html><html><body><script src='//gstatic/m=hfcr' nonce="x"></script></body></html>`;

const rotateBody = (interval = 600) => `)]}'\n[["identity.hfcr",${interval}],["di",13]]`;

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: string | undefined;
}

/** Records what was sent, replies from a scripted list. */
function recordingFetch(replies: Array<{ status?: number; body: string; setCookie?: string[] }>) {
  const calls: Call[] = [];
  const impl = (async (url: string | URL | Request, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    calls.push({
      url: String(url),
      method: init?.method ?? "GET",
      headers: Object.fromEntries(headers.entries()),
      body: typeof init?.body === "string" ? init.body : undefined,
    });
    const reply = replies.shift();
    if (!reply) throw new Error("unexpected extra fetch");
    const responseHeaders = new Headers();
    for (const sc of reply.setCookie ?? []) responseHeaders.append("set-cookie", sc);
    return new Response(reply.body, { status: reply.status ?? 200, headers: responseHeaders });
  }) as unknown as typeof fetch;
  return { impl, calls };
}

describe("parsing the rotation page", () => {
  test("the first init() argument is the token and the second is og_pid", () => {
    expect(parseRotationToken(pageWithToken())).toEqual({
      token: "5957327215258529345",
      ogPid: 504,
    });
  });

  test("a page echoing a different og_pid is trusted over our default", () => {
    expect(parseRotationToken(pageWithToken("abc", "777.0"))?.ogPid).toBe(777);
  });

  test("a stub with no init() means no rotation is due, not a parse failure", () => {
    expect(parseRotationToken(pageWithoutToken)).toBeNull();
  });

  test("reads Google's advertised retry interval", () => {
    expect(parseRetryInterval(rotateBody(600))).toBe(600);
    expect(parseRetryInterval("nothing here")).toBeNull();
  });
});

describe("the two-step flow", () => {
  test("loads the page, then spends the token as [og_pid, token]", async () => {
    const { impl, calls } = recordingFetch([
      { body: pageWithToken() },
      { body: rotateBody(), setCookie: ["__Secure-1PSIDTS=sidts-fresh; Secure"] },
    ]);

    const outcome = await advanceSession(jar, { fetchImpl: impl, now: NOW });

    expect(calls).toHaveLength(2);
    expect(calls[0]?.url).toContain("/RotateCookiesPage?og_pid=504&rot=3");
    expect(calls[0]?.url).toContain("origin=https%3A%2F%2Fmessages.google.com");
    expect(calls[1]?.url).toBe("https://accounts.google.com/RotateCookies");
    expect(calls[1]?.method).toBe("POST");
    expect(calls[1]?.body).toBe(JSON.stringify([504, "5957327215258529345"]));
    expect(outcome.kind).toBe("advanced");
  });

  test("the POST carries the page as Referer, in the same cookie session", () => {
    // The POST is only recognised as continuing that page's flow if both hold.
    return (async () => {
      const { impl, calls } = recordingFetch([
        { body: pageWithToken() },
        { body: rotateBody(), setCookie: ["__Secure-1PSIDTS=sidts-fresh"] },
      ]);
      await advanceSession(jar, { fetchImpl: impl, now: NOW });
      expect(calls[1]?.headers["referer"]).toBe(calls[0]?.url);
      expect(calls[1]?.headers["cookie"]).toBe(calls[0]?.headers["cookie"]);
      expect(calls[1]?.headers["cookie"]).toContain("__Secure-3PSID=3psid-value");
    })();
  });

  test("presents the desktop User-Agent, never the Android relay one", async () => {
    // Varying only this header is what turned a persistent 403 into a 200.
    const { impl, calls } = recordingFetch([{ body: pageWithoutToken }]);
    await advanceSession(jar, { fetchImpl: impl, now: NOW });
    expect(calls[0]?.headers["user-agent"]).toBe(ROTATION_USER_AGENT);
    expect(calls[0]?.headers["user-agent"]).not.toMatch(/Android/i);
  });

  test("a stub page short-circuits: no POST is issued", async () => {
    const { impl, calls } = recordingFetch([{ body: pageWithoutToken }]);
    const outcome = await advanceSession(jar, { fetchImpl: impl, now: NOW });
    expect(outcome.kind).toBe("not-due");
    expect(calls).toHaveLength(1);
  });
});

describe("Chrome header set", () => {
  // The measured request shape came from curl_cffi impersonate="chrome", which supplies Chrome's whole
  // header block. An earlier GET sent only two. These assert the full set is now present — the one
  // difference Node CAN close from userspace. Order on the wire is undici's to decide, so this client asserts
  // presence, not sequence; wire order and TLS/JA3 are the residual differences below the fetch API.
  const chromeGetHeaders = [
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "upgrade-insecure-requests",
    "accept",
    "accept-language",
    "accept-encoding",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-user",
    "sec-fetch-dest",
  ];

  test("the GET carries Chrome's full navigation header set, not just UA and cookie", async () => {
    const { impl, calls } = recordingFetch([{ body: pageWithoutToken }]);
    await advanceSession(jar, { fetchImpl: impl, now: NOW });
    const sent = calls[0]?.headers ?? {};
    for (const name of chromeGetHeaders) expect(sent, `missing ${name}`).toHaveProperty(name);
    expect(sent["sec-ch-ua"]).toContain("Chromium");
    expect(sent["accept-encoding"]).toContain("br");
    expect(sent["sec-fetch-mode"]).toBe("navigate");
  });

  test("the POST carries the client hints and same-origin fetch metadata", async () => {
    const { impl, calls } = recordingFetch([
      { body: pageWithToken() },
      { body: rotateBody(), setCookie: ["__Secure-1PSIDTS=sidts-fresh"] },
    ]);
    await advanceSession(jar, { fetchImpl: impl, now: NOW });
    const sent = calls[1]?.headers ?? {};
    expect(sent["content-type"]).toBe("application/json");
    expect(sent["origin"]).toBe("https://accounts.google.com");
    expect(sent["sec-ch-ua-platform"]).toBe('"Windows"');
    expect(sent["sec-fetch-site"]).toBe("same-origin");
    expect(sent["user-agent"]).toBe(ROTATION_USER_AGENT);
  });
});

describe("a 200 is not success", () => {
  test("the freshness token moving is what counts as advanced", async () => {
    const { impl } = recordingFetch([
      { body: pageWithToken() },
      { body: rotateBody(), setCookie: ["__Secure-1PSIDTS=sidts-fresh; Secure"] },
    ]);
    const outcome = await advanceSession(jar, { fetchImpl: impl, now: NOW });
    expect(outcome.kind).toBe("advanced");
    if (outcome.kind !== "advanced") return;
    expect(outcome.advanced).toContain("__Secure-1PSIDTS");
    expect(outcome.jar["__Secure-1PSIDTS"]).toBe("sidts-fresh");
  });

  test("counters moving without the freshness token is reported as no-effect", async () => {
    // Exactly what the placeholder body produced: 200, Set-Cookie present, session still dying.
    const { impl } = recordingFetch([
      { body: pageWithToken() },
      {
        body: rotateBody(),
        setCookie: ["SIDCC=advanced; Secure", "__Secure-3PSIDCC=advanced; Secure"],
      },
    ]);
    const outcome = await advanceSession(jar, { fetchImpl: impl, now: NOW });
    expect(outcome.kind).toBe("no-effect");
    if (outcome.kind !== "no-effect") return;
    // The counters are not even in the presented set, so nothing was absorbed at all.
    expect(outcome.touched).toEqual([]);
    expect(outcome.jar["__Secure-1PSIDTS"]).toBe("sidts-original");
  });
});

describe("refusals", () => {
  test("int32-max as the retry interval is recognised as a rejected User-Agent", async () => {
    const { impl } = recordingFetch([
      { status: 403, body: `)]}'\n[["identity.hfcr",${NEVER_AGAIN_SECONDS}]]` },
    ]);
    const outcome = await advanceSession(jar, { fetchImpl: impl, now: NOW });
    expect(outcome.kind).toBe("refused");
    if (outcome.kind !== "refused") return;
    expect(outcome.status).toBe(403);
    expect(outcome.userAgentRejected).toBe(true);
  });

  test("a refusal on the POST is reported, not swallowed", async () => {
    const { impl } = recordingFetch([
      { body: pageWithToken() },
      { status: 400, body: "bad token" },
    ]);
    const outcome = await advanceSession(jar, { fetchImpl: impl, now: NOW });
    expect(outcome.kind).toBe("refused");
    if (outcome.kind !== "refused") return;
    expect(outcome.status).toBe(400);
    expect(outcome.userAgentRejected).toBe(false);
  });
});

describe("polling cadence", () => {
  test("uses Google's advertised interval", () => {
    const outcome = { kind: "not-due", jar, retryAfterSeconds: 600 } as const;
    expect(nextPollSeconds(outcome)).toBe(600);
  });

  test("clamps the never-again reply instead of sleeping for 68 years", () => {
    const outcome = {
      kind: "refused",
      jar,
      status: 403,
      userAgentRejected: true,
      retryAfterSeconds: NEVER_AGAIN_SECONDS,
    } as const;
    expect(nextPollSeconds(outcome)).toBe(600);
  });

  test("falls back when Google says nothing", () => {
    const outcome = { kind: "not-due", jar, retryAfterSeconds: null } as const;
    expect(nextPollSeconds(outcome)).toBe(600);
  });

  test("never runs below the 60 s floor Google's own bundle applies", () => {
    // `db`: a<60&&(a=60), applied to whatever the response advertises. Polling faster earned a 429.
    expect(MIN_ROTATION_INTERVAL_SECONDS).toBe(60);
    expect(nextPollSeconds({ kind: "not-due", jar, retryAfterSeconds: 5 })).toBe(60);
    // The fallback stands in for the advertised value, so it is floored the same way.
    expect(nextPollSeconds({ kind: "not-due", jar, retryAfterSeconds: null }, 1)).toBe(60);
    // Above the floor, the advertised value is honoured as-is.
    expect(nextPollSeconds({ kind: "not-due", jar, retryAfterSeconds: 61 })).toBe(61);
  });

  test("a cycle that threw doubles the interval it was running at", () => {
    // The bundle's only backoff: `.catch(()=>{a.g*=2})`. No cap of its own; the timer clamps.
    expect(rotationBackoffSeconds(600)).toBe(1200);
    expect(rotationBackoffSeconds(1200)).toBe(2400);
    // Floored like every interval, and a nonsense previous value starts from the floor.
    expect(rotationBackoffSeconds(10)).toBe(60);
    expect(rotationBackoffSeconds(0)).toBe(120);
    expect(rotationBackoffSeconds(Number.NaN)).toBe(120);
  });
});
