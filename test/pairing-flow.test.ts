// `pairFromCookies` end to end, over a fake relay.
//
// This is the test whose absence let a real bug through: the flow produced session keys and no signing
// key, so a pairing succeeded and the session it yielded could never refresh its token. Every part was
// covered and the ORCHESTRATION was not, which is exactly the gap an integration test closes.
//
// The relay here is a fake `fetch` that routes on URL and a scripted stream, because the ordering is the
// thing under test: the receive stream must be open before the init request goes out, and the reply arrives
// on the stream rather than in the POST response.

import { describe, expect, test } from "vitest";
import { create, toBinary } from "@bufbuild/protobuf";
import {
  Action44ResponseSchema,
  M_oAaSchema,
  M_UEaSchema,
  TachyonEnvelopeSchema,
} from "../src/protocol/gen/bugle_pb.js";
import { Ukey2ServerInitSchema, Ukey2MessageSchema } from "../src/protocol/gen/ukey2_pb.js";
import { EcP256PublicKeySchema, GenericPublicKeySchema } from "../src/protocol/gen/ukey2_pb.js";
import { pbliteSerialize } from "../src/codec/pblite.js";
import { pairFromCookies, sessionFromPairing } from "../src/pairing/pair.js";
import { readRefreshKey } from "../src/crypto/keys.js";

const subtle = globalThis.crypto.subtle;

/** The relay's token is validated as canonical base64 before use, so the fake must be real base64. */
const TOKEN = "YS10YWNoeW9uLXRva2VuLW9mLXBsYXVzaWJsZS1sZW5ndGgtMDEyMzQ1Njc4OQ==";

// The real method paths: `deriveSendMessageUrl` refuses anything else by name rather than guessing a URL.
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

/** A sign-in response: own device at 3.1.1, one phone registration, and a token. */
function signInBody(): string {
  const phoneId = Buffer.from("phone-registration-id", "utf8").toString("base64");
  return JSON.stringify([
    null,
    null,
    [[[16, "1234567890123456789", "GDitto"]], [[phoneId, null, null, 1]], null, null],
    [TOKEN, "86400000000"],
  ]);
}

/** The peer half of the handshake, so the ServerInit the fake relay returns is cryptographically real. */
async function serverInitEnvelope(): Promise<Uint8Array> {
  const pair = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const jwk = await subtle.exportKey("jwk", pair.publicKey);
  const withZero = (b64url: string): Uint8Array => {
    const raw = new Uint8Array(Buffer.from(b64url, "base64url"));
    const out = new Uint8Array(raw.length + 1);
    out.set(raw, 1);
    return out;
  };
  const publicKey = toBinary(
    GenericPublicKeySchema,
    create(GenericPublicKeySchema, {
      type: 1,
      ecP256PublicKey: create(EcP256PublicKeySchema, { x: withZero(jwk.x!), y: withZero(jwk.y!) }),
    }),
  );
  return toBinary(
    Ukey2MessageSchema,
    create(Ukey2MessageSchema, {
      messageType: 3,
      messageData: toBinary(
        Ukey2ServerInitSchema,
        create(Ukey2ServerInitSchema, {
          version: 1,
          random: globalThis.crypto.getRandomValues(new Uint8Array(32)),
          handshakeCipher: 100,
          publicKey,
        }),
      ),
    }),
  );
}

/** One correlated reply, as a stream data block. */
function replyBlock(requestId: string, payload: Uint8Array): string {
  // `M_oAa` is the INBOUND rpc type and its plaintext slot is field 5. The outbound type `M_gAa` puts
  // plaintext at field 3, so building the reply with that one produces a payload the reader cannot find.
  const rpc = toBinary(M_oAaSchema, create(M_oAaSchema, { f1: requestId, f5: payload }));
  const envelope = pbliteSerialize(create(TachyonEnvelopeSchema, { message: rpc }), TachyonEnvelopeSchema);
  // Oneof case 2, and the payload IS the envelope. Wrapping it in another array puts the envelope at
  // field 1 instead of field 12, which parses to an empty message with no request id — so the reply is
  // dispatched, correlates with nothing, and the flow waits forever.
  return `[null,${envelope}]`;
}

interface Harness {
  readonly fetchImpl: typeof fetch;
  readonly posts: string[];
  /** Push a data block onto the open receive stream. */
  emit(block: string): void;
}

function harness(options: { onPost: (body: string, harness: Harness) => void }): Harness {
  const posts: string[] = [];
  let push: ((chunk: string) => void) | null = null;
  const pending: string[] = [];

  // The stream is ONE top-level array for its whole life: `[[block,block,...],trailer]`. Emitting a
  // self-contained `[[block],null]` per reply closes it after the first, and every later reply is
  // discarded — which presents as the flow hanging rather than as a malformed stream.
  let opened = false;
  const emit = (block: string): void => {
    const chunk = opened ? `,${block}` : `[[${block}`;
    opened = true;
    if (push) push(chunk);
    else pending.push(chunk);
  };

  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const href = typeof url === "string" ? url : url instanceof URL ? url.href : url.url;
    const body = typeof init?.body === "string" ? init.body : "";

    if (href.includes("SignInGaia")) {
      return new Response(signInBody(), {
        status: 200,
        headers: { "content-type": "application/json+protobuf" },
      });
    }
    if (href.includes("ReceiveMessages")) {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          const encoder = new TextEncoder();
          push = (chunk) => controller.enqueue(encoder.encode(chunk));
          for (const queued of pending.splice(0)) push(queued);
          // Honour the abort, as a real transport does, so cleanup does not depend on a courtesy.
          init?.signal?.addEventListener("abort", () => controller.close(), { once: true });
        },
      });
      return new Response(stream, { status: 200 });
    }
    if (href.includes("SendMessage")) {
      posts.push(body);
      options.onPost(body, api);
      return new Response("[]", { status: 200, headers: { "content-type": "application/json+protobuf" } });
    }
    throw new Error(`unrouted fetch: ${href}`);
  }) as unknown as typeof fetch;

  const api: Harness = { fetchImpl, posts, emit };
  return api;
}

/** The request id a SendMessage body carries, so a reply can be correlated to it. */
function requestIdOf(body: string): string {
  const parsed = JSON.parse(body) as unknown[];
  const envelope = parsed[1] as unknown[];
  return String(envelope[0]);
}

describe("pairFromCookies", () => {
  test("an emoji table revision this build does not know does not abort the pairing", async () => {
    // Google can ship a revision beyond the captured build, and `emojiVerificationCode` refuses to
    // render one rather than showing a wrong glyph. That refusal must stay cosmetic: the numeric code
    // needs no table and is still correct, so the pairing continues with `emoji: null`. Letting the
    // throw propagate would take down a pairing that had everything it needed.
    const serverInit = await serverInitEnvelope();
    let stage = 0;
    const h = harness({
      onPost: (body, api) => {
        stage += 1;
        const requestId = requestIdOf(body);
        const attemptId = "attempt-id";
        const response =
          stage === 1
            ? create(Action44ResponseSchema, {
                f1: 0, f3: true, f4: attemptId,
                // f6 is the VERIFICATION CODE version — a revision far beyond anything this build
                // describes. f7 (key derivation) stays at a supported value, so the only thing this
                // exercises is the emoji table refusing.
                f6: 99,
                f7: 1,
                f5: create(M_UEaSchema, {}),
              })
            : create(Action44ResponseSchema, { f1: 0, f3: false, f4: attemptId });
        if (stage === 1) {
          const patched = patchServerInit(toBinary(Action44ResponseSchema, response), serverInit);
          setTimeout(() => api.emit(replyBlock(requestId, patched)), 0);
        } else {
          setTimeout(() => api.emit(replyBlock(requestId, toBinary(Action44ResponseSchema, response))), 0);
        }
      },
    });

    let prompt: { emoji: string | null; numeric: string } | null = null;
    const result = await pairFromCookies({
      endpoints: ENDPOINTS,
      cookies: COOKIES,
      fetchImpl: h.fetchImpl,
      newId: idSequence(["session-id", "receive-id", "attempt-id"]),
      onVerification: (p) => {
        prompt = p;
      },
    });

    expect(prompt).not.toBeNull();
    // No emoji this build can vouch for…
    expect(prompt!.emoji).toBeNull();
    // …but a numeric code a human can still compare, and a completed pairing.
    expect(prompt!.numeric).toMatch(/^\d{3}$/);
    expect(result.keys.encKey).toHaveLength(32);
  });

  test("signs in, handshakes, and returns everything a session file needs", async () => {
    const serverInit = await serverInitEnvelope();
    let stage = 0;

    const h = harness({
      onPost: (body, api) => {
        stage += 1;
        const requestId = requestIdOf(body);
        const attemptId = "attempt-id";
        // Init gets a ServerInit back; finish gets an acknowledgement with no UKEY2 payload.
        const response =
          stage === 1
            ? create(Action44ResponseSchema, {
                f1: 0, f3: true, f4: attemptId, f6: 0, f7: 1,
                f5: create(M_UEaSchema, {}),
              })
            : create(Action44ResponseSchema, { f1: 0, f3: false, f4: attemptId });
        if (stage === 1) {
          // The ServerInit must be the real envelope, so it is injected as raw bytes.
          const withInit = toBinary(Action44ResponseSchema, response);
          const patched = patchServerInit(withInit, serverInit);
          setTimeout(() => api.emit(replyBlock(requestId, patched)), 0);
        } else {
          setTimeout(() => api.emit(replyBlock(requestId, toBinary(Action44ResponseSchema, response))), 0);
        }
      },
    });

    let shown: string | null = null;
    const ids = idSequence(["session-id", "receive-id", "attempt-id"]);
    const result = await pairFromCookies({
      endpoints: ENDPOINTS,
      cookies: COOKIES,
      fetchImpl: h.fetchImpl,
      newId: ids,
      onVerification: (prompt) => {
        shown = prompt.emoji;
      },
    });

    // The verification code reached the caller before finish went out.
    expect(shown).not.toBeNull();
    expect(h.posts).toHaveLength(2);

    // Keys, and the signing key whose absence was the bug.
    expect(result.keys.encKey).toHaveLength(32);
    expect(result.keys.hmacKey).toHaveLength(32);
    expect(readRefreshKey(result.ecdsaRefreshKey).privateKey).toHaveLength(32);
    expect(result.phoneRegistrationId).toBe("phone-registration-id");
    expect(result.tachyonToken).toBe(TOKEN);
    expect(result.keyDerivationVersion).toBe(1);

    // And it converts to a session file `connect()` would accept.
    const file = sessionFromPairing(result);
    expect(file.version).toBe(1);
    expect(file.pairing.ecdsaRefreshKey).toBe(result.ecdsaRefreshKey);
    expect(file.pairing.destRegistrationId).toBe("phone-registration-id");
    expect(file.lastSeen).toBeNull();
  });

  test("an account with no phone registered is refused before anything is sent", async () => {
    const h = harness({ onPost: () => {} });
    // Replace the sign-in body with one whose registrations carry no phone role.
    const noPhone = (async (url: string | URL | Request, init?: RequestInit) => {
      const href = typeof url === "string" ? url : url instanceof URL ? url.href : url.url;
      if (href.includes("SignInGaia")) {
        return new Response(
          JSON.stringify([null, null, [[[16, "src", "GDitto"]], [[Buffer.from("x").toString("base64"), null, null, 6]]], ["tok", "1"]]),
          { status: 200, headers: { "content-type": "application/json+protobuf" } },
        );
      }
      return h.fetchImpl(url, init);
    }) as unknown as typeof fetch;

    await expect(
      pairFromCookies({
        endpoints: ENDPOINTS,
        cookies: COOKIES,
        fetchImpl: noPhone,
        onVerification: () => {},
      }),
    ).rejects.toThrow(/no phone registered/);
    // Nothing was sent: there was no destination to send it to.
    expect(h.posts).toHaveLength(0);
  });

  test("a DBSC device-bound jar (__Secure-1PSIDRTS) is refused before anything is sent", async () => {
    let fetched = false;
    const spyFetch = (async (...args: unknown[]) => {
      fetched = true;
      return (fetch as unknown as (...a: unknown[]) => Promise<Response>)(...args);
    }) as unknown as typeof fetch;

    await expect(
      pairFromCookies({
        endpoints: ENDPOINTS,
        cookies: { ...COOKIES, "__Secure-1PSIDRTS": "device-bound-marker" },
        fetchImpl: spyFetch,
        onVerification: () => {},
      }),
    ).rejects.toThrow(/DBSC device-bound|__Secure-1PSIDRTS/);
    expect(fetched).toBe(false); // refused at the gate, before sign-in
  });

  test("a failed pairing POST does not leak the abandoned correlation as an unhandled rejection", async () => {
    // The pairing send closure registers a correlation BEFORE it POSTs, then abandons that registration
    // with a bare `.catch` if the POST throws — because the flow's `finally` calls `correlation.failAll`,
    // which rejects the still-pending promise on the way out. Without the abandon, that rejection has no
    // handler and takes the host process down — during pairing, the one flow where the user has already
    // tapped a code on the handset. This is the pairing twin of the dispatcher's abandon tests, and the
    // reason it needs its own: deleting only the sink in pair.ts leaves every other suite green.
    // Verified by mutation — remove `void wait.catch(() => {})` in pair.ts's `send` and this goes red.
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const h = harness({ onPost: () => {} });
      // Sign-in and the receive stream succeed; the FIRST SendMessage POST (the pairing init) fails,
      // after its correlation has been registered.
      const failingInit = (async (url: string | URL | Request, init?: RequestInit) => {
        const href = typeof url === "string" ? url : url instanceof URL ? url.href : url.url;
        if (href.includes("SendMessage")) throw new Error("relay unreachable");
        return h.fetchImpl(url, init);
      }) as unknown as typeof fetch;

      await expect(
        pairFromCookies({
          endpoints: ENDPOINTS,
          cookies: COOKIES,
          fetchImpl: failingInit,
          onVerification: () => {},
        }),
      ).rejects.toThrow();

      // Let a would-be unhandled rejection surface: it fires a macrotask after failAll rejects the promise.
      await new Promise((resolve) => setTimeout(resolve, 10));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });
});

/** Deterministic ids, falling back to counted ones once the script runs out. */
function idSequence(scripted: string[]): () => string {
  const queue = [...scripted];
  let n = 0;
  return () => queue.shift() ?? `id-${++n}`;
}

/**
 * Put a real ServerInit envelope into field 5 of an encoded response.
 *
 * The generated field is a typed submessage and the envelope is bytes, so it is spliced in rather than
 * re-encoded — the handshake verifies the bytes it receives, and a re-encode risks a different encoding of
 * the same message.
 */
function patchServerInit(encoded: Uint8Array, serverInit: Uint8Array): Uint8Array {
  const tag = (5 << 3) | 2;
  const out = new Uint8Array(encoded.length + serverInit.length + 8);
  let at = 0;
  // Copy everything except an existing field 5, then append the real one.
  for (let i = 0; i < encoded.length; ) {
    if (encoded[i] === tag) {
      const len = encoded[i + 1]!;
      i += 2 + len;
      continue;
    }
    out[at++] = encoded[i++]!;
  }
  out[at++] = tag;
  out[at++] = serverInit.length;
  out.set(serverInit, at);
  return out.subarray(0, at + serverInit.length);
}
