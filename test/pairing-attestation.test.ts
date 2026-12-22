// The browser attestation: what is parsed from a person's paste, what goes on the wire, and the one
// retry `pairFromCookies` makes when the relay challenges sign-in.
//
// The wire shape is Google's (`_.aI`, the bundle, L61962-62018): snapshot at 1, the nonce's UTF-8 bytes
// at 2, a constant 1 at 3, and a retry marker at 4 only on the attempt that answers a challenge.

import { createHash, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { describe, expect, test } from "vitest";
import {
  attestationHeaders,
  encodeAttestation,
  parseBrowserAttestation,
  AttestationFormatError,
} from "../src/pairing/attestation.js";
import { buildSignInGaiaRequest, SIGN_IN_NONCE_BYTES } from "../src/pairing/sign-in.js";
import { pairFromCookies } from "../src/pairing/pair.js";
import { AttestationRequiredError } from "../src/session/session.js";
import { BROWSER_ATTESTATION_PAGE_URL, BROWSER_ATTESTATION_SCRIPT } from "../src/pairing/mint-script.js";
import { MINT_FUNCTION_SOURCE } from "../src/pairing/mint-script.gen.js";
import { GOOGLE_ATTESTATION_API_KEY, GOOGLE_ATTESTATION_CREATE_URL } from "../src/client/endpoints.js";

const NONCE = "0F9C1B2A-3D4E-4F60-8182-93A4B5C6D7E8";
const ATTESTATION = {
  snapshot: "snapshot-bytes-as-google-returned-them",
  nonce: NONCE,
  userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:150.0) Gecko/20100101 Firefox/150.0",
};

describe("encodeAttestation", () => {
  test("a first attempt carries snapshot, nonce bytes and the constant, and no retry marker", () => {
    expect(encodeAttestation(ATTESTATION, false)).toEqual([
      ATTESTATION.snapshot,
      Buffer.from(NONCE, "utf8").toString("base64"),
      1,
    ]);
  });

  test("an attempt answering a challenge adds the retry marker as the number 1", () => {
    expect(encodeAttestation(ATTESTATION, true)[3]).toBe(1);
  });
});

describe("the sign-in request", () => {
  const init = { deviceUuid: "0f9c1b2a-3d4e-5f60-7182-93a4b5c6d7e8", nonce: new Uint8Array(SIGN_IN_NONCE_BYTES) };

  test("carries the attestation at inner field 39, beside the device id and the nonce", () => {
    const body = JSON.parse(buildSignInGaiaRequest({ ...init, attestation: { value: ATTESTATION, retry: true } }));
    const inner = body[1];
    expect(inner).toHaveLength(39);
    expect(inner[38]).toEqual(encodeAttestation(ATTESTATION, true));
    expect(inner[35]).toBeTypeOf("string");
    expect(inner[0][1]).toBe(`messages-web-${init.deviceUuid}`);
  });

  test("is byte-identical to before when no attestation is given", () => {
    const inner = JSON.parse(buildSignInGaiaRequest(init))[1];
    expect(inner).toHaveLength(36);
  });
});

describe("parseBrowserAttestation", () => {
  test("reads the script's JSON text, client hints included", () => {
    const parsed = parseBrowserAttestation(
      JSON.stringify({ ...ATTESTATION, clientHints: { secChUa: '"Chromium";v="152"', secChUaMobile: "?0" } }),
    );
    expect(parsed.snapshot).toBe(ATTESTATION.snapshot);
    expect(parsed.clientHints).toEqual({ secChUa: '"Chromium";v="152"', secChUaMobile: "?0" });
  });

  test("reports the script's own error as itself", () => {
    expect(() => parseBrowserAttestation('{"error":"not signed in"}')).toThrow(/browser script reported: not signed in/);
  });

  test.each([
    ["not json", "{"],
    ["an array", "[]"],
    ["no snapshot", JSON.stringify({ nonce: NONCE })],
    ["no nonce", JSON.stringify({ snapshot: "s" })],
    ["a header with a line break", JSON.stringify({ ...ATTESTATION, userAgent: "a\r\nx-injected: 1" })],
  ])("refuses %s", (_name, text) => {
    expect(() => parseBrowserAttestation(text)).toThrow(AttestationFormatError);
  });

  test("the error for unparseable text does not quote it", () => {
    const error = (() => {
      try {
        parseBrowserAttestation("secret-looking-paste{");
      } catch (e) {
        return e as Error;
      }
      return null;
    })();
    expect(error?.message).not.toContain("secret-looking-paste");
  });
});

describe("attestationHeaders", () => {
  test("sets only what the browser reported", () => {
    expect(attestationHeaders(ATTESTATION)).toEqual({ "user-agent": ATTESTATION.userAgent });
    expect(attestationHeaders({ snapshot: "s", nonce: "n" })).toEqual({});
  });
});

// ── the retry in pairFromCookies ─────────────────────────────────────────────────────────────────────

const RPC = "https://relay.example/$rpc/google.internal.communications.instantmessaging.v1";
const ENDPOINTS = {
  receiveUrl: `${RPC}.Messaging/ReceiveMessages`,
  registerRefreshUrl: `${RPC}.Registration/RegisterRefresh`,
  configUrl: "https://messages.example/web/config",
};
const COOKIES = {
  SAPISID: "sapisid",
  "__Secure-3PAPISID": "3papisid",
  "__Secure-3PSID": "3psid",
  "__Secure-3PSIDTS": "3psidts",
  "__Secure-1PSIDTS": "1psidts",
};
const CHALLENGE =
  '[7,"The caller does not have permission",' +
  '[["type.googleapis.com/google.internal.communications.instantmessaging.v1.TachyonError",[49]]]]';

interface SignInCall {
  readonly inner: unknown[];
  readonly userAgent: string | null;
}

/**
 * A relay that answers each SignInGaia from a script and refuses everything else. A sign-in that gets
 * past the script answers with a body naming no device, which ends the flow with a SignInError: these
 * tests are about what the sign-in attempts carried, not the handshake after them.
 */
function relay(script: ReadonlyArray<"challenge" | "accept">): { fetchImpl: typeof fetch; calls: SignInCall[] } {
  const calls: SignInCall[] = [];
  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const href = typeof url === "string" ? url : url instanceof URL ? url.href : url.url;
    if (!href.includes("SignInGaia")) throw new Error(`unexpected request to ${href}`);
    const headers = new Headers(init?.headers);
    calls.push({ inner: JSON.parse(String(init?.body))[1], userAgent: headers.get("user-agent") });
    const step = script[calls.length - 1] ?? "challenge";
    return step === "challenge"
      ? new Response(CHALLENGE, { status: 403, headers: { "content-type": "application/json+protobuf" } })
      : new Response("[null,null,null,[\"dG9rZW4=\",\"86400000000\"]]", {
          status: 200,
          headers: { "content-type": "application/json+protobuf" },
        });
  }) as unknown as typeof fetch;
  return { fetchImpl, calls };
}

const base = { endpoints: ENDPOINTS, cookies: COOKIES, onVerification: () => {} };

describe("pairFromCookies and the sign-in challenge", () => {
  test("a challenge asks the caller once, and retries with the attestation marked as a retry", async () => {
    const r = relay(["challenge", "accept"]);
    let asked = 0;
    const error = await pairFromCookies({
      ...base,
      fetchImpl: r.fetchImpl,
      onAttestationRequired: () => {
        asked++;
        return ATTESTATION;
      },
    }).then(
      () => null,
      (e: unknown) => e as Error,
    );
    expect(asked).toBe(1);
    expect(r.calls).toHaveLength(2);
    expect(r.calls[0]!.inner).toHaveLength(36);
    expect(r.calls[1]!.inner[38]).toEqual(encodeAttestation(ATTESTATION, true));
    // The attested request names the minting browser; the first one does not.
    expect(r.calls[1]!.userAgent).toBe(ATTESTATION.userAgent);
    expect(r.calls[0]!.userAgent).not.toBe(ATTESTATION.userAgent);
    // Past sign-in: the scripted body names no device, which is where this fake stops.
    expect(error?.name).toBe("SignInError");
  });

  test("a second challenge is terminal: one retry, never a loop", async () => {
    const r = relay(["challenge", "challenge", "challenge"]);
    const error = await pairFromCookies({
      ...base,
      fetchImpl: r.fetchImpl,
      onAttestationRequired: () => ATTESTATION,
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AttestationRequiredError);
    expect(r.calls).toHaveLength(2);
  });

  test("a caller that declines ends the flow without a second request", async () => {
    const r = relay(["challenge"]);
    const error = await pairFromCookies({
      ...base,
      fetchImpl: r.fetchImpl,
      onAttestationRequired: () => null,
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AttestationRequiredError);
    expect(r.calls).toHaveLength(1);
  });

});

// ── the browser script ───────────────────────────────────────────────────────────────────────────────
//
// It cannot run here: it needs a signed-in browser and Google's program. What CAN be checked is that the
// text a person is handed is a complete, parseable program that closes over nothing, names the hosts the
// docs say it names and no others, and that the docs carry the same text.

describe("the browser attestation script", () => {
  test("is fixed text generated from the typed source, and the generated file is current", async () => {
    // The text is produced when this package is built, never by `Function.prototype.toString` at run
    // time: a consumer's bundler rewrites functions, and one that preserves names wraps inner functions
    // in a helper a browser does not have. That broke the script the first time a bundled server served it.
    const { renderGeneratedFile, renderMintFunctionSource } = await import("../scripts/gen-mint-script.mjs");
    expect(MINT_FUNCTION_SOURCE).toBe(renderMintFunctionSource());
    expect(readFileSync(new URL("../src/pairing/mint-script.gen.ts", import.meta.url), "utf8")).toBe(renderGeneratedFile());
    expect(BROWSER_ATTESTATION_SCRIPT.startsWith(`(${MINT_FUNCTION_SOURCE})(`)).toBe(true);
    expect(BROWSER_ATTESTATION_SCRIPT).not.toMatch(/__name|__vite|__publicField|GOOGLE_ATTESTATION_|MINT_CONFIG|import\(|require\(/);
  });

  test("names only Google hosts, and loads the interpreter from one or not at all", () => {
    // Two hosts appear as literals: the attestation service, and the base an interpreter URL is resolved
    // against before its host is checked.
    const hosts = new Set([...BROWSER_ATTESTATION_SCRIPT.matchAll(/https?:\/\/([a-z0-9.-]+)/g)].map((m) => m[1]));
    expect([...hosts].sort()).toEqual(["waa-pa.googleapis.com", "www.google.com"]);
    expect(BROWSER_ATTESTATION_SCRIPT).toContain('"/web/config"');
    expect(new URL(BROWSER_ATTESTATION_PAGE_URL).hostname).toBe("messages.google.com");
    expect(BROWSER_ATTESTATION_SCRIPT).toContain(GOOGLE_ATTESTATION_CREATE_URL);
    expect(BROWSER_ATTESTATION_SCRIPT).toContain(GOOGLE_ATTESTATION_API_KEY);
  });

  test("reads no cookie", () => {
    expect(BROWSER_ATTESTATION_SCRIPT).not.toMatch(/document\.cookie|\.cookie\b/);
  });

  // The script cannot meet Google here. It CAN be run as a browser would run it: as bare text in a
  // fresh global with nothing of this package in scope. That is what proves it is self-contained.
  const EMAIL = "someone@example.com";
  const PROGRAM = "the-program";

  interface FakePage {
    readonly context: Record<string, unknown>;
    readonly requests: Array<{ url: string; credentials: unknown; body: unknown }>;
    readonly loaded: string[];
    readonly bindings: unknown[];
  }

  /** A page that answers the script's two requests and plays Google's program. */
  function fakePage(options: { hostname?: string; interpreterUrl?: string } = {}): FakePage {
    const requests: FakePage["requests"] = [];
    const loaded: string[] = [];
    const bindings: unknown[] = [];
    const challenge = ["bfkj", null, [null, null, null, options.interpreterUrl ?? "//www.google.com/js/bg/abc.js"], "id", PROGRAM, "botguard", null, "[null,null,null,null,null,null,null,[],[]]"];
    const page: Record<string, unknown> = {
      location: { hostname: options.hostname ?? "messages.google.com" },
      console: { log: () => {} },
      crypto: webcrypto,
      navigator: { userAgent: "A Browser/1.0", userAgentData: { brands: [{ brand: "Chromium", version: "158" }], mobile: false, platform: "macOS" } },
      atob: (text: string) => Buffer.from(text, "base64").toString("latin1"),
      URL,
      TextEncoder,
      TextDecoder,
      Uint8Array,
      setTimeout,
      fetch: async (url: string, init?: { credentials?: unknown; body?: unknown }) => {
        requests.push({ url, credentials: init?.credentials, body: init?.body });
        if (url === "/web/config") {
          return { ok: true, json: async () => ["20261218", "server", [], [[["E7HgEf", [null, null, "the-request-key"]]]], [null, EMAIL]] };
        }
        return { ok: true, status: 200, json: async () => [challenge] };
      },
      document: {
        head: {
          appendChild: (script: { src?: string; onload?: () => void }) => {
            loaded.push(String(script.src));
            // Loading the interpreter registers Google's program under the name the challenge gave.
            page["botguard"] = {
              a: (program: string, onReady: (snapshot: unknown) => void) => {
                expect(program).toBe(PROGRAM);
                onReady((done: (value: string) => void, args: unknown[]) => {
                  bindings.push(args[0]);
                  done("a-snapshot");
                });
              },
            };
            script.onload?.();
          },
        },
        createElement: () => ({}),
        querySelector: () => null,
      },
    };
    page["globalThis"] = page;
    return { context: page, requests, loaded, bindings };
  }

  const run = async (page: FakePage): Promise<Record<string, unknown>> =>
    JSON.parse((await runInNewContext(BROWSER_ATTESTATION_SCRIPT, page.context)) as string) as Record<string, unknown>;

  test("runs as bare text in a fresh global: one snapshot, bound to the account and a fresh nonce", async () => {
    const page = fakePage();
    const result = await run(page);

    expect(result["snapshot"]).toBe("a-snapshot");
    expect(result["userAgent"]).toBe("A Browser/1.0");
    expect(result["clientHints"]).toEqual({ secChUa: '"Chromium";v="158"', secChUaMobile: "?0", secChUaPlatform: '"macOS"' });
    const nonce = result["nonce"] as string;
    expect(nonce).toMatch(/^[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$/);
    // The output parses as what the library carries.
    expect(parseBrowserAttestation(result).nonce).toBe(nonce);

    // The bindings Google's client computes: lowercase hex SHA-256 of the value followed by the nonce.
    const sha = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");
    expect(page.bindings).toEqual([{ selfId: sha(EMAIL + nonce), salt: sha(nonce) }]);

    // Two requests of its own: the config with the browser's session, the challenge without cookies.
    expect(page.requests.map((r) => [r.url, r.credentials])).toEqual([
      ["/web/config", "include"],
      [GOOGLE_ATTESTATION_CREATE_URL, "omit"],
    ]);
    expect(page.requests[1]!.body).toBe(JSON.stringify(["the-request-key"]));
    expect(page.loaded).toEqual(["//www.google.com/js/bg/abc.js"]);
  });

  test("refuses an interpreter outside Google's hosts, and loads nothing", async () => {
    const page = fakePage({ interpreterUrl: "https://evil.example/bg.js" });
    const result = await run(page);
    expect(String(result["error"])).toMatch(/unexpected host: evil\.example/);
    expect(page.loaded).toEqual([]);
  });

  test("off Google's origin it stops before any request", async () => {
    const page = fakePage({ hostname: "example.com" });
    const result = await run(page);
    expect(result).toEqual({ error: "run this on messages.google.com" });
    expect(page.requests).toEqual([]);
  });
});
