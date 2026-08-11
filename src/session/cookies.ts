import { GmessagesError } from "../errors.js";

/** A cookie jar is a flat name-to-value map. Attributes matter only while parsing a Set-Cookie. */
export type CookieJar = Readonly<Record<string, string>>;

/** The input to {@link parseCookieJar} did not contain any cookies in a shape it recognises. */
export class CookieParseError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "CookieParseError";
  }
}

/**
 * Parse a browser cookie export into a {@link CookieJar}, so a caller can hand over whatever a
 * cookie-export extension or tool gave it without converting first. Accepts:
 *
 *  - a **Netscape `cookies.txt`** string (tab-separated lines, `#` comments),
 *  - a **JSON string** of either shape below,
 *  - an **array of `{ name, value }`** objects (what most extensions export), or
 *  - an already-flat **`{ name: value }`** map (returned as-is).
 *
 * FORMAT conversion only. Every cookie name found is kept — including `__Secure-1PSIDRTS`, so the
 * device-bound (DBSC) gate downstream can still see and refuse such a jar. It does NOT check that the
 * required cookies are present; that stays with pairing and import. On a duplicate name (the same cookie
 * on two domains in a Netscape file) the last one wins. Throws {@link CookieParseError} if nothing parses.
 */
export function parseCookieJar(
  input: string | readonly { readonly name: string; readonly value: string }[] | Record<string, string>,
): CookieJar {
  const jar: Record<string, string> = {};

  if (typeof input === "string") {
    const trimmed = input.trim();
    if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
      return parseCookieJar(JSON.parse(trimmed) as never);
    }
    // Netscape: domain \t flag \t path \t secure \t expiry \t name \t value
    for (const line of trimmed.split(/\r?\n/)) {
      if (line.startsWith("#") || line.trim() === "") continue;
      const f = line.split("\t");
      if (f.length >= 7 && f[5]?.trim()) jar[f[5].trim()] = f[6] ?? "";
    }
  } else if (Array.isArray(input)) {
    for (const c of input) {
      if (c && typeof c.name === "string" && typeof c.value === "string") jar[c.name] = c.value;
    }
  } else if (input && typeof input === "object") {
    for (const [name, value] of Object.entries(input)) {
      if (typeof value === "string") jar[name] = value;
    }
  }

  if (Object.keys(jar).length === 0) {
    throw new CookieParseError(
      "no cookies found — expected Netscape cookies.txt text, a JSON array of {name, value}, or a name→value object",
    );
  }
  return jar;
}

/**
 * The cookies this client present to Google, and no others. The MEASURED minimal set — five.
 *
 * Every one earned its place by drop-one against the live server: remove
 * any of these and something breaks; remove anything else and nothing does. Four separate floors
 * were measured independently and the union is exactly this set:
 *
 *     config auth        1 cookie suffices
 *     rotation           __Secure-1PSIDTS, __Secure-3PSID, __Secure-3PSIDTS
 *     RegisterRefresh    SAPISID, __Secure-3PAPISID, __Secure-3PSID, __Secure-3PSIDTS
 *     ReceiveMessages    the same four as the relay
 *
 * It is the THIRD-PARTY family plus the SAPISIDHASH pair. Rotation authenticates on the 3P line,
 * not the 1P one — a 1P-only jar authenticates `/web/config` and then never advances SIDTS, which
 * is a session that works for two hours and then dies.
 *
 * `SID` / `__Secure-1PSID` were thought mandatory. Both drop cleanly from every floor.
 *
 * `OSID` / `__Secure-OSID` are a CORRECTION on a correction. said the stream needs them;
 * said the drop-one refuted that; found's config-floor measurement void,
 * because the liveness check it judged by was inverted — it read the signed-OUT HTML shell as alive
 * (the shell happens to contain "@" and "gmail") and would have read the real config body as dead
 * (that body contains no email at all). The stream indeed does not need them, judged on HTTP status,
 * but `/web/config` does: without one, the probe gets the app shell instead of the config.
 *
 * The `*SIDCC` counters stay out for the original reason: they are advanced by whoever else is using
 * the account, so presenting a superseded one is worse than presenting nothing. A cookie this does not
 * send cannot be stale — and this jar sends as little as the wire allows.
 *
 * Verified end to end before adoption: a 5-cookie jar listed real conversations and messages
 * (Gate 1), and sustained a live session for 130 minutes across 70 rotations with zero failures,
 * past the 105-125 minute wall (Gate 2).
 *
 * SCOPE: this library is a read-only client. Send, react and media are not built, so this set is certified
 * for {config, rotation, refresh, read stream} only. Re-run the drop-one before assuming it covers
 * a write path.
 */
export const PRESENTED_COOKIES = [
  "SAPISID",
  "__Secure-3PAPISID",
  "__Secure-3PSID",
  "__Secure-3PSIDTS",
  "__Secure-1PSIDTS",
  // The origin session. RESTORED 2026-08-05 after's drop-one was found void: it judged the
  // config floor with a broken liveness check. `/web/config` returns the 10KB config ARRAY only when
  // one of these is presented, and the 1.2MB HTML app shell otherwise. Either alone suffices; both
  // are carried because's "half the origin session is a different credential" reasoning stands.
  "OSID",
  "__Secure-OSID",
] as const;

const PRESENTED = new Set<string>(PRESENTED_COOKIES);

/**
 * Absence is fatal, not degraded — and since the presented set is now the measured minimum, every
 * cookie in it is required by at least one floor:
 *
 *     __Secure-1PSIDTS                      rotation (the credential being refreshed)
 *     __Secure-3PSID, __Secure-3PSIDTS      rotation AND relay AND stream
 *     SAPISID, __Secure-3PAPISID            relay and stream (the SAPISIDHASH pair)
 *
 * So REQUIRED equals PRESENTED. That is not a tautology to be tidied away: it is the statement that
 * nothing carried is optional. A jar missing any of these authenticates against something and fails
 * at something else — most cruelly, one missing the 3P pair authenticates fine and then cannot
 * rotate, dying at ~2h. Gating here turns that silent death into a loud import refusal.
 */
export const REQUIRED_COOKIES = [
  "SAPISID",
  "__Secure-3PAPISID",
  "__Secure-3PSID",
  "__Secure-3PSIDTS",
  "__Secure-1PSIDTS",
] as const;

/** Reduce a jar to the cookies this is willing to present. */
export function narrowJar(jar: CookieJar): CookieJar {
  const out: Record<string, string> = {};
  for (const name of PRESENTED_COOKIES) {
    const value = jar[name];
    if (value !== undefined && value !== "") out[name] = value;
  }
  return out;
}

/** Which required cookies this jar is missing. Empty means it is at least well-formed. */
export function missingRequired(jar: CookieJar): string[] {
  return REQUIRED_COOKIES.filter((name) => !jar[name]);
}

/** Render a jar as a Cookie request header value. */
export function toCookieHeader(jar: CookieJar): string {
  return Object.entries(jar)
    .map(([name, value]) => `${name}=${value}`)
    .join("; ");
}

export interface CookieDirective {
  readonly name: string;
  readonly value: string;
  readonly deletes: boolean;
}

/**
 * Decide whether a Set-Cookie sets a value or removes one.
 *
 * A deletion stored as an empty string becomes a credential that authenticates as nobody while
 * passing every later presence check. Absence and emptiness must stay different states.
 */
export function parseSetCookie(header: string, now: number): CookieDirective | null {
  const [pair, ...attrs] = header.split(";");
  if (!pair) return null;
  const eq = pair.indexOf("=");
  if (eq <= 0) return null;

  const name = pair.slice(0, eq).trim();
  const value = pair.slice(eq + 1).trim();
  if (!name) return null;

  // Collect BOTH attributes before deciding. Deciding while scanning made precedence depend on the
  // order the server wrote them in, and servers are under no obligation there.
  let maxAgeSeconds: number | null = null;
  let expiresAt: number | null = null;

  for (const attr of attrs) {
    const sep = attr.indexOf("=");
    const key = (sep < 0 ? attr : attr.slice(0, sep)).trim().toLowerCase();
    const raw = sep < 0 ? "" : attr.slice(sep + 1).trim();

    if (key === "max-age") {
      const seconds = Number(raw);
      if (raw !== "" && Number.isFinite(seconds)) maxAgeSeconds = seconds;
    } else if (key === "expires") {
      const at = Date.parse(raw);
      if (Number.isFinite(at)) expiresAt = at;
    }
  }

  // Empty value deletes regardless. Otherwise Max-Age beats Expires, per RFC 6265.
  let deletes = value === "";
  if (maxAgeSeconds !== null) deletes ||= maxAgeSeconds <= 0;
  else if (expiresAt !== null) deletes ||= expiresAt <= now;

  return { name, value, deletes };
}

export interface AbsorbResult {
  readonly jar: CookieJar;
  /** Names whose value changed. The freshness signal rotation.ts reports on. */
  readonly advanced: readonly string[];
  readonly removed: readonly string[];
  /** Names outside PRESENTED_COOKIES, dropped. Recorded so "this client ignored this" stays visible. */
  readonly ignored: readonly string[];
}

/**
 * Fold Set-Cookie headers into a jar.
 *
 * Runs at ONE chokepoint. Absorbing wherever a response happens to be handled produces a jar that
 * is current in memory and stale on disk, so every restart reloads a dead session and the cause
 * looks like server-side expiry.
 */
export function absorbSetCookies(
  jar: CookieJar,
  headers: readonly string[],
  now: number,
): AbsorbResult {
  const next: Record<string, string> = { ...jar };
  const advanced: string[] = [];
  const removed: string[] = [];
  const ignored: string[] = [];

  for (const header of headers) {
    const directive = parseSetCookie(header, now);
    if (!directive) continue;

    if (!PRESENTED.has(directive.name)) {
      if (!ignored.includes(directive.name)) ignored.push(directive.name);
      continue;
    }

    if (directive.deletes) {
      if (directive.name in next) {
        delete next[directive.name];
        removed.push(directive.name);
      }
      continue;
    }

    if (next[directive.name] !== directive.value) {
      next[directive.name] = directive.value;
      advanced.push(directive.name);
    }
  }

  return { jar: next, advanced, removed, ignored };
}

/** `getSetCookie()` is the only correct accessor: folding loses information here, because cookie
 *  values may contain commas. */
export function setCookieHeaders(res: Response): string[] {
  const headers = res.headers as Headers & { getSetCookie?: () => string[] };
  if (typeof headers.getSetCookie === "function") return headers.getSetCookie();
  const single = res.headers.get("set-cookie");
  return single ? [single] : [];
}
