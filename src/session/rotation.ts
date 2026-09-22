// Cookie rotation through /RotateCookies, which refreshes __Secure-1PSIDTS for a session Chrome has NOT
// bound to a device.
//
// A DBSC-enrolled session is refreshed by the browser with a hardware-held key and no external client can
// sustain it, which is why session import gates on __Secure-1PSIDRTS.

import {
  absorbSetCookies,
  narrowJar,
  setCookieHeaders,
  toCookieHeader,
  type CookieJar,
} from "./cookies.js";

const ACCOUNTS_ORIGIN = "https://accounts.google.com";
const MESSAGES_ORIGIN = "https://messages.google.com";

/** Google's product id for Messages. A seed: the page echoes it back and this client trust the echo. */
export const MESSAGES_OG_PID = 504;

/**
 * Rotation is a DESKTOP web flow and refuses the Android User-Agent the Messages relay requires:
 *
 *     desktop Chrome           200   hfcr=600
 *     Android (the relay UA)   403   hfcr=2147483647
 *
 * So the client presents two different User-Agents by endpoint, on purpose. Making them agree
 * breaks one call or the other.
 */
export const ROTATION_USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " +
  "Chrome/131.0.0.0 Safari/537.36";

/** int32 max, Google's "never ask again". In practice the signature of a refused User-Agent. */
export const NEVER_AGAIN_SECONDS = 2147483647;

/**
 * The floor under every rotation interval: Google's own rotation bundle clamps whatever the response
 * advertises to no less than this before it becomes the next timer (`db`: `a<60&&(a=60)`). The loop it
 * seeds runs at 600 and never below 60, and a 429 is what polling faster earns.
 */
export const MIN_ROTATION_INTERVAL_SECONDS = 60;

/** The only cookie whose movement is evidence a rotation did anything. */
export const FRESHNESS_COOKIE = "__Secure-1PSIDTS";

/**
 * Chrome's request preamble, matched to ROTATION_USER_AGENT (Chrome 131 on Windows).
 *
 * A second difference: the working reproduction is `curl_cffi impersonate="chrome"`, which
 * sends NO explicit headers, so the impersonation supplies Chrome's ENTIRE set (client hints,
 * Accept*, Sec-Fetch-*, upgrade-insecure-requests) in Chrome's order. An earlier GET sent exactly
 * two, `user-agent` and `cookie`, so accounts.google.com saw a request no browser would make. This
 * closes that gap for everything Node can control from userspace. It does NOT reproduce Chrome's
 * TLS/JA3 handshake (difference #1) or the exact HPACK header ORDER — both live below the fetch API
 * and are the residual if this set proves insufficient.
 */
const CHROME_CLIENT_HINTS = {
  "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
  "sec-ch-ua-mobile": "?0",
  "sec-ch-ua-platform": '"Windows"',
} as const;

const CHROME_ACCEPT =
  "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp," +
  "image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";
const CHROME_ACCEPT_LANGUAGE = "en-US,en;q=0.9";
// Chrome's full list. undici (Node 25) decompresses gzip/deflate/br/zstd, so advertising them
// cannot garble the body this client parse a token out of. Verified against a real br response.
const CHROME_ACCEPT_ENCODING = "gzip, deflate, br, zstd";

/** Headers for the RotateCookiesPage GET: a Chrome top-level navigation, the shape curl_cffi sends. */
function pageHeaders(cookie: string): Record<string, string> {
  return {
    ...CHROME_CLIENT_HINTS,
    "upgrade-insecure-requests": "1",
    "user-agent": ROTATION_USER_AGENT,
    accept: CHROME_ACCEPT,
    "sec-fetch-site": "none",
    "sec-fetch-mode": "navigate",
    "sec-fetch-user": "?1",
    "sec-fetch-dest": "document",
    "accept-encoding": CHROME_ACCEPT_ENCODING,
    "accept-language": CHROME_ACCEPT_LANGUAGE,
    cookie,
  };
}

/**
 * Headers for the RotateCookies POST. Google's own code sets only `Content-Type` and the browser adds the
 * rest for a same-origin fetch from the accounts.google.com iframe, so they are set explicitly here
 * because Node's fetch adds nothing.
 */
function postHeaders(cookie: string, pageUrl: string): Record<string, string> {
  return {
    ...CHROME_CLIENT_HINTS,
    "content-type": "application/json",
    "user-agent": ROTATION_USER_AGENT,
    accept: "*/*",
    origin: ACCOUNTS_ORIGIN,
    referer: pageUrl,
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "same-origin",
    "sec-fetch-dest": "empty",
    "accept-encoding": CHROME_ACCEPT_ENCODING,
    "accept-language": CHROME_ACCEPT_LANGUAGE,
    cookie,
  };
}

const rotationPageUrl = (ogPid: number): string =>
  `${ACCOUNTS_ORIGIN}/RotateCookiesPage?og_pid=${ogPid}&rot=3` +
  `&origin=${encodeURIComponent(MESSAGES_ORIGIN)}&exp_id=0`;

const ROTATION_POST_URL = `${ACCOUNTS_ORIGIN}/RotateCookies`;

/**
 * Pull the one-time token out of the rotation page: `init('<token>', 504.0, 0.0, 0.0, 600.0)`.
 * First argument is the token, second is og_pid. No client-side crypto; it is served in the HTML.
 *
 * null is the NORMAL case between rotations, not a parse failure.
 */
export function parseRotationToken(html: string): { token: string; ogPid: number } | null {
  const match = /init\(\s*'([^']+)'\s*,\s*([\d.]+)/.exec(html);
  if (!match?.[1]) return null;
  const ogPid = Math.trunc(Number(match[2]));
  return { token: match[1], ogPid: Number.isFinite(ogPid) && ogPid > 0 ? ogPid : MESSAGES_OG_PID };
}

/** Google's "ask again in N seconds", from `[["identity.hfcr",600],["di",N]]`. */
export function parseRetryInterval(body: string): number | null {
  const match = /\["identity\.hfcr",(\d+)\]/.exec(body);
  return match?.[1] ? Number(match[1]) : null;
}

export interface AdvanceDeps {
  /** Required, no global default — the jar this posts is the whole account. Same rule as the transport. */
  readonly fetchImpl: typeof fetch;
  readonly now?: () => number;
}

export type AdvanceOutcome =
  /** The freshness token moved. The only outcome that extends the session's life. */
  | {
      readonly kind: "advanced";
      readonly jar: CookieJar;
      readonly advanced: readonly string[];
      readonly retryAfterSeconds: number | null;
    }
  /** No token on offer. Expected between rotations, and what a superseded jar sees forever. */
  | { readonly kind: "not-due"; readonly jar: CookieJar; readonly retryAfterSeconds: number | null }
  /**
   * Token accepted, freshness cookie did NOT move. A distinct outcome because this is the false
   * success a placeholder POST body produced for a day: 200s, counters rotating, session dying.
   */
  | {
      readonly kind: "no-effect";
      readonly jar: CookieJar;
      readonly touched: readonly string[];
      readonly retryAfterSeconds: number | null;
    }
  | {
      readonly kind: "refused";
      readonly jar: CookieJar;
      readonly status: number;
      readonly userAgentRejected: boolean;
      readonly retryAfterSeconds: number | null;
    };

/**
 * Run one rotation cycle: fetch the page, and if it offers a token, spend it.
 *
 * Two steps, one session. The Referer must be the page this client just loaded and the cookies must match,
 * or the POST is not recognised as continuing that flow.
 *
 * SOLE-ROTATOR DISCIPLINE, not enforceable here and therefore the caller's problem.
 *
 * Rotation is a RACE, not a lockout. Measured 2026-08-07 against a live browser session still running on
 * the same account: this client's first cycle ADVANCED, moving both `__Secure-1PSIDTS` and
 * `__Secure-3PSIDTS` — so a second rotator is not starved of tokens. What it does is win them, leaving the
 * other party holding a superseded jar.
 *
 * That is why the discipline still holds, but the failure is not the one it sounds like: the risk is not
 * that a copied jar is refused forever, it is that TWO rotators supersede each other in turn and whichever
 * loses a round is stale. Seed from a fresh export and be its only rotator.
 *
 * Polling faster than the advertised interval earns HTTP 429 rather than a token — the same measurement,
 * from cycles two through four at four-second spacing. `nextPollSeconds` exists to prevent that.
 */
export async function advanceSession(jar: CookieJar, deps: AdvanceDeps): Promise<AdvanceOutcome> {
  const fetchImpl = deps.fetchImpl;
  const now = deps.now ?? Date.now;

  const presented = narrowJar(jar);
  const pageUrl = rotationPageUrl(MESSAGES_OG_PID);
  const cookie = toCookieHeader(presented);

  const pageRes = await fetchImpl(pageUrl, {
    method: "GET",
    headers: pageHeaders(cookie),
    redirect: "follow",
  });
  const pageBody = await pageRes.text();

  if (!pageRes.ok) {
    const retryAfterSeconds = parseRetryInterval(pageBody);
    return {
      kind: "refused",
      jar: presented,
      status: pageRes.status,
      userAgentRejected: retryAfterSeconds === NEVER_AGAIN_SECONDS,
      retryAfterSeconds,
    };
  }

  const offer = parseRotationToken(pageBody);
  if (!offer) {
    return { kind: "not-due", jar: presented, retryAfterSeconds: parseRetryInterval(pageBody) };
  }

  const postRes = await fetchImpl(ROTATION_POST_URL, {
    method: "POST",
    headers: postHeaders(cookie, pageUrl),
    body: JSON.stringify([offer.ogPid, offer.token]),
    redirect: "follow",
  });
  const postBody = await postRes.text();
  const retryAfterSeconds = parseRetryInterval(postBody);

  if (!postRes.ok) {
    return {
      kind: "refused",
      jar: presented,
      status: postRes.status,
      userAgentRejected: retryAfterSeconds === NEVER_AGAIN_SECONDS,
      retryAfterSeconds,
    };
  }

  const absorbed = absorbSetCookies(presented, setCookieHeaders(postRes), now());

  // Counters moving is not the session getting fresher. Only the freshness token is.
  if (!absorbed.advanced.includes(FRESHNESS_COOKIE)) {
    return { kind: "no-effect", jar: absorbed.jar, touched: absorbed.advanced, retryAfterSeconds };
  }

  return { kind: "advanced", jar: absorbed.jar, advanced: absorbed.advanced, retryAfterSeconds };
}

/**
 * How long to wait before the next cycle that RETURNED — the cadence after a cycle that threw is
 * {@link rotationBackoffSeconds}.
 *
 * Google advertises 600s but only offers a token roughly every 30 minutes, serving a stub in
 * between. Poll the advertised cadence and rotate opportunistically: a stub is one cheap GET, not
 * a failure. The int32-max reply is clamped because it means "wrong User-Agent", not "sleep".
 *
 * Never less than {@link MIN_ROTATION_INTERVAL_SECONDS}, the floor Google's bundle applies to the
 * value it is told. The fallback is floored too: it stands in for the advertised value, and the
 * bundle's loop has no path below 60 either.
 */
export function nextPollSeconds(outcome: AdvanceOutcome, fallback = 600): number {
  const advertised = outcome.retryAfterSeconds;
  const seconds =
    advertised === null || advertised <= 0 || advertised >= NEVER_AGAIN_SECONDS ? fallback : advertised;
  return Math.max(seconds, MIN_ROTATION_INTERVAL_SECONDS);
}

/**
 * How long to wait after a cycle that THREW — a network failure, an aborted request, a body that would
 * not parse. Twice the interval the loop was running at.
 *
 * This is the one backoff Google's rotation bundle has: on any rejection it doubles its interval
 * (`ab`: `.catch(()=>{a.g*=2})`) and retries nothing else. So the caller keeps the interval its last
 * cycle was scheduled at, hands it here when a cycle throws, and runs the next one at the result — a run
 * of failures backs off geometrically, and the first cycle that returns resets the cadence through
 * {@link nextPollSeconds}. Floored like every interval; left uncapped because the timer that consumes it
 * clamps at the int32 ceiling already, as the bundle's does. A previous interval that is not a positive
 * finite number is taken as the floor.
 */
export function rotationBackoffSeconds(previousSeconds: number): number {
  const previous =
    Number.isFinite(previousSeconds) && previousSeconds > 0 ? previousSeconds : MIN_ROTATION_INTERVAL_SECONDS;
  return Math.max(previous * 2, MIN_ROTATION_INTERVAL_SECONDS);
}
