// Verifies the jar rules. Every test names a claim that could be false, and the two
// deletion suites exist because storing a deletion as an empty string is a real bug this codebase
// shipped once: the resulting jar authenticates as nobody while looking, to every later check,
// exactly like a jar this client holds.

import { describe, expect, test } from "vitest";
import {
  CookieParseError,
  PRESENTED_COOKIES,
  absorbSetCookies,
  missingRequired,
  narrowJar,
  parseCookieJar,
  parseSetCookie,
  setCookieHeaders,
  toCookieHeader,
} from "../src/session/cookies.js";

const NOW = Date.UTC(2026, 7, 3, 12, 0, 0);

const liveJar = {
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
  // The 3P session — rotation authenticates on this pair, not the 1P line.
  "__Secure-3PSID": "3psid-value",
  "__Secure-3PSIDTS": "3psidts-original",
};

describe("narrowing", () => {
  test("drops the integrity counters, which are advanced by other users of the account", () => {
    const exported = {
      ...liveJar,
      SIDCC: "counter",
      "__Secure-1PSIDCC": "counter",
      "__Secure-3PSIDCC": "counter",
      NID: "tracking",
      AEC: "tracking",
    };
    const narrowed = narrowJar(exported);
    expect(Object.keys(narrowed).sort()).toEqual([...PRESENTED_COOKIES].sort());
    for (const dropped of ["SIDCC", "__Secure-1PSIDCC", "__Secure-3PSIDCC", "NID", "AEC"]) {
      expect(narrowed[dropped]).toBeUndefined();
    }
  });

  test("keeps BOTH halves of the origin session: /web/config needs one", () => {
    // Without an OSID, `/web/config` serves the app shell instead of the config, so the origin session is
    // required. An earlier measurement said neither half was needed and was void: it judged liveness by an
    // email heuristic that read the signed-OUT HTML shell as alive.
    const narrowed = narrowJar(liveJar);
    expect(narrowed["OSID"]).toBe("osid-value");
    expect(narrowed["__Secure-OSID"]).toBe("secure-osid-value");
  });

  test("drops the 1P session line: rotation authenticates on the 3P one", () => {
    // The other refuted belief. A 1P-only jar authenticates /web/config and then never advances
    // SIDTS — a session that works for two hours and dies.
    const narrowed = narrowJar(liveJar);
    expect(narrowed["SID"]).toBeUndefined();
    expect(narrowed["__Secure-1PSID"]).toBeUndefined();
    expect(narrowed["__Secure-3PSID"]).toBe("3psid-value");
    expect(narrowed["__Secure-3PSIDTS"]).toBe("3psidts-original");
  });

  test("treats an empty value as absent rather than carrying it forward", () => {
    const narrowed = narrowJar({ ...liveJar, "__Secure-1PSIDTS": "" });
    expect("__Secure-1PSIDTS" in narrowed).toBe(false);
  });

  test("missingRequired reports a jar that cannot authenticate", () => {
    expect(missingRequired(liveJar)).toEqual([]);
    // Individually mandatory: a drop-one test against the live server returns 401
    // invalid-credential without the freshness token, not a slower path.
    const { "__Secure-1PSIDTS": _dropped, ...withoutFreshness } = liveJar;
    expect(missingRequired(withoutFreshness)).toEqual(["__Secure-1PSIDTS"]);
  });

  test("renders a Cookie header", () => {
    expect(toCookieHeader({ SID: "a", SAPISID: "b" })).toBe("SID=a; SAPISID=b");
  });
});

describe("Set-Cookie parsing: set versus delete", () => {
  test("an ordinary directive sets a value", () => {
    const d = parseSetCookie("__Secure-1PSIDTS=sidts-fresh; Path=/; Secure; HttpOnly", NOW);
    expect(d).toEqual({ name: "__Secure-1PSIDTS", value: "sidts-fresh", deletes: false });
  });

  test("an empty value is a deletion", () => {
    expect(parseSetCookie("OSID=; Path=/", NOW)?.deletes).toBe(true);
  });

  test("Max-Age of zero or less is a deletion", () => {
    expect(parseSetCookie("OSID=x; Max-Age=0", NOW)?.deletes).toBe(true);
    expect(parseSetCookie("OSID=x; Max-Age=-1", NOW)?.deletes).toBe(true);
  });

  test("a positive Max-Age is not a deletion", () => {
    expect(parseSetCookie("OSID=x; Max-Age=3600", NOW)?.deletes).toBe(false);
  });

  test("an Expires in the past is a deletion, in the future is not", () => {
    expect(parseSetCookie("OSID=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT", NOW)?.deletes).toBe(true);
    expect(parseSetCookie("OSID=x; Expires=Fri, 01 Jan 2100 00:00:00 GMT", NOW)?.deletes).toBe(false);
  });

  test("Max-Age wins over Expires when both appear", () => {
    // RFC 6265. A past Expires alongside a live Max-Age must not delete the cookie.
    const d = parseSetCookie("OSID=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=3600", NOW);
    expect(d?.deletes).toBe(false);
  });

  test("a malformed Max-Age is ignored rather than read as a deletion", () => {
    expect(parseSetCookie("OSID=x; Max-Age=soon", NOW)?.deletes).toBe(false);
  });

  test("a header with no name or no equals sign yields nothing", () => {
    expect(parseSetCookie("garbage", NOW)).toBeNull();
    expect(parseSetCookie("=value", NOW)).toBeNull();
  });
});

describe("absorbing rotations", () => {
  test("a changed value is reported as advanced", () => {
    const r = absorbSetCookies(liveJar, ["__Secure-1PSIDTS=sidts-fresh; Secure"], NOW);
    expect(r.advanced).toEqual(["__Secure-1PSIDTS"]);
    expect(r.jar["__Secure-1PSIDTS"]).toBe("sidts-fresh");
  });

  test("an unchanged value is not reported as advanced", () => {
    const r = absorbSetCookies(liveJar, ["__Secure-1PSIDTS=sidts-original; Secure"], NOW);
    expect(r.advanced).toEqual([]);
  });

  test("a deletion REMOVES the cookie and never stores an empty string", () => {
    // The bug this guards: an empty credential is worse than no credential, because every later
    // presence check still passes.
    // Uses a PRESENTED cookie: absorption ignores anything outside the presented set, so a
    // deletion of a non-presented one would pass vacuously and prove nothing.
    const r = absorbSetCookies(liveJar, ["__Secure-3PSID=; Max-Age=0"], NOW);
    expect(r.removed).toEqual(["__Secure-3PSID"]);
    expect("__Secure-3PSID" in r.jar).toBe(false);
    expect(r.jar["__Secure-3PSID"]).not.toBe("");
  });

  test("cookies outside the presented set are ignored and recorded as ignored", () => {
    const r = absorbSetCookies(liveJar, ["SIDCC=counter-advanced; Secure"], NOW);
    expect(r.ignored).toEqual(["SIDCC"]);
    expect("SIDCC" in r.jar).toBe(false);
    expect(r.advanced).toEqual([]);
  });

  test("the input jar is not mutated", () => {
    const before = { ...liveJar };
    absorbSetCookies(liveJar, ["__Secure-1PSIDTS=sidts-fresh"], NOW);
    expect(liveJar).toEqual(before);
  });

  test("reads repeated Set-Cookie headers off a Response without folding them", () => {
    // Set-Cookie is the one header where comma-folding loses information, because cookie values
    // may themselves contain commas.
    const headers = new Headers();
    headers.append("set-cookie", "__Secure-1PSIDTS=one; Secure");
    headers.append("set-cookie", "SIDCC=two; Secure");
    expect(setCookieHeaders(new Response("", { headers }))).toHaveLength(2);
  });
});

describe("parseCookieJar", () => {
  const NETSCAPE =
    "# Netscape HTTP Cookie File\n" +
    ".google.com\tTRUE\t/\tTRUE\t2000000000\tSAPISID\tsapi-val\n" +
    ".google.com\tTRUE\t/\tTRUE\t2000000000\t__Secure-3PSID\t3psid-val\n";

  test("parses a Netscape cookies.txt string", () => {
    expect(parseCookieJar(NETSCAPE)).toEqual({ SAPISID: "sapi-val", "__Secure-3PSID": "3psid-val" });
  });

  test("parses a JSON array of {name, value} (what extensions export)", () => {
    const arr = [
      { name: "SAPISID", value: "sapi-val", domain: ".google.com" },
      { name: "__Secure-3PSID", value: "3psid-val" },
    ];
    expect(parseCookieJar(arr)).toEqual({ SAPISID: "sapi-val", "__Secure-3PSID": "3psid-val" });
  });

  test("parses a JSON string of either shape", () => {
    expect(parseCookieJar('[{"name":"SAPISID","value":"v"}]')).toEqual({ SAPISID: "v" });
    expect(parseCookieJar('{"SAPISID":"v"}')).toEqual({ SAPISID: "v" });
  });

  test("passes an already-flat name→value map through", () => {
    expect(parseCookieJar({ SAPISID: "v" })).toEqual({ SAPISID: "v" });
  });

  test("keeps __Secure-1PSIDRTS so the DBSC gate downstream can still see it", () => {
    const jar = parseCookieJar(NETSCAPE + ".google.com\tTRUE\t/\tTRUE\t2\t__Secure-1PSIDRTS\trts\n");
    expect(jar["__Secure-1PSIDRTS"]).toBe("rts");
  });

  test("handles CRLF line endings", () => {
    expect(parseCookieJar(NETSCAPE.replace(/\n/g, "\r\n"))["SAPISID"]).toBe("sapi-val");
  });

  test("last value wins on a duplicate name", () => {
    const dup = ".google.com\tTRUE\t/\tTRUE\t2\tX\tfirst\n.mail.google.com\tTRUE\t/\tTRUE\t2\tX\tsecond\n";
    expect(parseCookieJar(dup)).toEqual({ X: "second" });
  });

  test("throws CookieParseError when nothing parses", () => {
    expect(() => parseCookieJar("# just a comment\n")).toThrow(CookieParseError);
    expect(() => parseCookieJar([])).toThrow(CookieParseError);
    expect(() => parseCookieJar({})).toThrow(CookieParseError);
  });
});
