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
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  Action44ResponseSchema,
  M_ctSchema,
  M_gAaSchema,
  M_oAaSchema,
  M_UEaSchema,
  TachyonEnvelopeSchema,
} from "../src/protocol/gen/bugle_pb.js";
import { Ukey2ServerInitSchema, Ukey2MessageSchema } from "../src/protocol/gen/ukey2_pb.js";
import { EcP256PublicKeySchema, GenericPublicKeySchema } from "../src/protocol/gen/ukey2_pb.js";
import { pbliteParse, pbliteSerialize } from "../src/codec/pblite.js";
import { pairFromCookies, sessionFromPairing } from "../src/pairing/pair.js";
import { PAIRING_ATTESTATION_NOTICE, PairingError, UnsupportedVerificationRevisionError } from "../src/pairing/request.js";
import { pairingEmojiTable } from "../src/pairing/verification.js";
import { AttestationRequiredError, MissingCookiesError } from "../src/session/session.js";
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
  /** An init reply confirming the given versions, followed by a plain finish acknowledgement. */
  function replyingWithVersions(serverInit: Uint8Array, versions: { f6: number; f7: number; f9?: number }): Harness {
    let stage = 0;
    return harness({
      onPost: (body, api) => {
        stage += 1;
        const requestId = requestIdOf(body);
        const attemptId = "attempt-id";
        if (stage === 1) {
          const response = create(Action44ResponseSchema, {
            f1: 0, f3: true, f4: attemptId, ...versions, f5: create(M_UEaSchema, {}),
          });
          const patched = patchServerInit(toBinary(Action44ResponseSchema, response), serverInit);
          setTimeout(() => api.emit(replyBlock(requestId, patched)), 0);
        } else {
          const response = create(Action44ResponseSchema, { f1: 0, f3: false, f4: attemptId });
          setTimeout(() => api.emit(replyBlock(requestId, toBinary(Action44ResponseSchema, response))), 0);
        }
      },
    });
  }

  test("a verification-code revision this build does not know is refused before any code is shown", async () => {
    // Google's own client clamps the confirmed revision to 2 and throws if it was higher, before
    // rendering anything. This build used to continue with `emoji: null` and the numeric code instead —
    // but no handset has ever been seen to show the numeric form, so that was a pairing the person could
    // not confirm, offered as if they could. Now it is the typed refusal, and finish never goes out.
    // f6 is the VERIFICATION CODE version; f7 (key derivation) stays supported, so this exercises the
    // revision check alone.
    const h = replyingWithVersions(await serverInitEnvelope(), { f6: 99, f7: 1 });

    let shown = false;
    let caught: unknown;
    try {
      await pairFromCookies({
        endpoints: ENDPOINTS,
        cookies: COOKIES,
        fetchImpl: h.fetchImpl,
        newId: idSequence(["session-id", "receive-id", "attempt-id"]),
        onVerification: () => {
          shown = true;
        },
      });
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(UnsupportedVerificationRevisionError);
    expect((caught as UnsupportedVerificationRevisionError).revision).toBe(99);
    expect(shown).toBe(false); // refused before the prompt existed
    expect(h.posts).toHaveLength(1); // init only: the phone was never asked to confirm anything
  });

  test("the first revision above the proposal is refused the same way", async () => {
    // The boundary itself: 2 is rendered (below), 3 is not.
    const h = replyingWithVersions(await serverInitEnvelope(), { f6: 3, f7: 1 });
    let shown = false;
    let caught: unknown;
    try {
      await pairFromCookies({
        endpoints: ENDPOINTS,
        cookies: COOKIES,
        fetchImpl: h.fetchImpl,
        newId: idSequence(["session-id", "receive-id", "attempt-id"]),
        onVerification: () => {
          shown = true;
        },
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(UnsupportedVerificationRevisionError);
    expect((caught as UnsupportedVerificationRevisionError).revision).toBe(3);
    expect(shown).toBe(false);
    expect(h.posts).toHaveLength(1);
  });

  test.each([0, 1, 2])("a confirmed verification-code revision %i shows the emoji from that revision's table", async (revision) => {
    // Init proposes 2 and the relay may confirm any revision up to it. Whichever it confirms selects the
    // table, by the same number modulo that table's own length.
    const h = replyingWithVersions(await serverInitEnvelope(), { f6: revision, f7: 1 });
    const prompts: { emoji: string | null; number: number; codeVersion: number }[] = [];
    await pairFromCookies({
      endpoints: ENDPOINTS,
      cookies: COOKIES,
      fetchImpl: h.fetchImpl,
      newId: idSequence(["session-id", "receive-id", "attempt-id"]),
      onVerification: (prompt) => {
        prompts.push(prompt);
      },
    });
    expect(prompts).toHaveLength(1);
    const table = pairingEmojiTable(revision);
    expect(table).toHaveLength([305, 308, 307][revision]!);
    expect(prompts[0]!.codeVersion).toBe(revision);
    expect(prompts[0]!.emoji).toBe(table[prompts[0]!.number % table.length]);
    // The proposal went out on init only.
    expect(h.posts.map((body) => containerOf(body).f5)).toEqual([2, 0]);
  });

  test("a key-derivation version this build does not know is refused on the init reply too", async () => {
    // Google's `$db`, the twin of the check above. Before this, the version was consulted only when
    // deriving keys AFTER finish — after the person had confirmed on the phone.
    const h = replyingWithVersions(await serverInitEnvelope(), { f6: 1, f7: 99 });

    let shown = false;
    await expect(
      pairFromCookies({
        endpoints: ENDPOINTS,
        cookies: COOKIES,
        fetchImpl: h.fetchImpl,
        newId: idSequence(["session-id", "receive-id", "attempt-id"]),
        onVerification: () => {
          shown = true;
        },
      }),
    ).rejects.toThrow(/key-derivation version 99/);
    expect(shown).toBe(false);
    expect(h.posts).toHaveLength(1);
  });

  test("the finish leg carries the attestation, and the init leg does not", async () => {
    // Since late August 2026 the relay refuses a finish without it (status 3, detail 32), after the
    // person has already confirmed. This is the seam: the revision from the init reply has to reach the
    // finish builder.
    const h = replyingWithVersions(await serverInitEnvelope(), { f6: 1, f7: 1, f9: 0 });
    await pairFromCookies({
      endpoints: ENDPOINTS,
      cookies: COOKIES,
      fetchImpl: h.fetchImpl,
      newId: idSequence(["session-id", "receive-id", "attempt-id"]),
      onVerification: () => {},
    });
    const attestations = h.posts.map((body) => containerOf(body).f8);
    expect(attestations).toEqual(["", PAIRING_ATTESTATION_NOTICE]);
  });

  test("an attestation revision this build does not know is refused before any code is shown", async () => {
    const h = replyingWithVersions(await serverInitEnvelope(), { f6: 1, f7: 1, f9: 1 });
    let shown = false;
    await expect(
      pairFromCookies({
        endpoints: ENDPOINTS,
        cookies: COOKIES,
        fetchImpl: h.fetchImpl,
        newId: idSequence(["session-id", "receive-id", "attempt-id"]),
        onVerification: () => {
          shown = true;
        },
      }),
    ).rejects.toThrow(/client-attestation revision 1/);
    expect(shown).toBe(false);
    expect(h.posts).toHaveLength(1);
  });

  test("both legs carry the one timestamp the attempt started at", async () => {
    // Google's client computes the container timestamp once per attempt and reuses it on init and
    // finish. A clock that moves on every read makes a per-leg `now()` show up as two different values.
    const h = replyingWithVersions(await serverInitEnvelope(), { f6: 0, f7: 1 });
    let tick = 1_700_000_000_000;
    await pairFromCookies({
      endpoints: ENDPOINTS,
      cookies: COOKIES,
      fetchImpl: h.fetchImpl,
      clock: { now: () => (tick += 1000) },
      newId: idSequence(["session-id", "receive-id", "attempt-id"]),
      onVerification: () => {},
    });
    const stamps = h.posts.map(containerTimestampOf);
    expect(stamps).toHaveLength(2);
    expect(stamps[1]).toBe(stamps[0]);
  });

  test("a wrong code chosen on the phone is reported as such from the finish reply", async () => {
    // The finish leg runs the same detail mapping as init: detail 5 is the person picking the wrong
    // emoji on the handset, and a caller should be able to say so without parsing the message.
    const serverInit = await serverInitEnvelope();
    let stage = 0;
    const h = harness({
      onPost: (body, api) => {
        stage += 1;
        const requestId = requestIdOf(body);
        const attemptId = "attempt-id";
        if (stage === 1) {
          const response = create(Action44ResponseSchema, {
            f1: 0, f3: true, f4: attemptId, f6: 0, f7: 1, f5: create(M_UEaSchema, {}),
          });
          const patched = patchServerInit(toBinary(Action44ResponseSchema, response), serverInit);
          setTimeout(() => api.emit(replyBlock(requestId, patched)), 0);
        } else {
          const refused = create(Action44ResponseSchema, { f1: 1, f2: 5, f4: attemptId });
          setTimeout(() => api.emit(replyBlock(requestId, toBinary(Action44ResponseSchema, refused))), 0);
        }
      },
    });

    let caught: unknown;
    try {
      await pairFromCookies({
        endpoints: ENDPOINTS,
        cookies: COOKIES,
        fetchImpl: h.fetchImpl,
        newId: idSequence(["session-id", "receive-id", "attempt-id"]),
        onVerification: () => {},
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(PairingError);
    expect((caught as PairingError).reason).toBe("wrong-code");
    expect((caught as PairingError).status).toBe(1);
    expect((caught as PairingError).errorDetail).toBe(5);
  });

  test("a jar missing a required cookie is refused before anything is sent", async () => {
    // The same check `connect()` makes, made here first: without it a jar could sign in, complete the
    // handshake, have the person confirm on the phone — and then be refused by `connect()` for a cookie
    // set that was never going to rotate.
    let fetched = false;
    const spyFetch = (async (...args: unknown[]) => {
      fetched = true;
      return (fetch as unknown as (...a: unknown[]) => Promise<Response>)(...args);
    }) as unknown as typeof fetch;
    const { SAPISID: _dropped, ...withoutSapisid } = COOKIES;

    let caught: unknown;
    try {
      await pairFromCookies({
        endpoints: ENDPOINTS,
        cookies: withoutSapisid,
        fetchImpl: spyFetch,
        onVerification: () => {},
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(MissingCookiesError);
    expect((caught as MissingCookiesError).missing).toEqual(["SAPISID"]);
    expect(fetched).toBe(false);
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
    // The device id sign-in registered, kept so a token refresh can name it as Google's client does.
    expect(file.pairing.signInDeviceId).toBe(`messages-web-${result.sessionId}`);
    expect(file.lastSeen).toBeNull();
  });

  test("a BotGuard challenge at sign-in is AttestationRequiredError, and nothing else is sent", async () => {
    // SignInGaia is one of the two calls Google's 20261201 client attests. The challenge is gRPC 7 with a
    // TachyonError 49 detail; the library names it rather than surfacing a bare 403.
    const h = harness({ onPost: () => {} });
    const challenged = (async (url: string | URL | Request, init?: RequestInit) => {
      const href = typeof url === "string" ? url : url instanceof URL ? url.href : url.url;
      if (href.includes("SignInGaia")) {
        return new Response(
          '[7,"The caller does not have permission",' +
            '[["type.googleapis.com/google.internal.communications.instantmessaging.v1.TachyonError",[49]]]]',
          { status: 403, headers: { "content-type": "application/json+protobuf" } },
        );
      }
      return h.fetchImpl(url, init);
    }) as unknown as typeof fetch;
    const error = await pairFromCookies({
      endpoints: ENDPOINTS,
      cookies: COOKIES,
      fetchImpl: challenged,
      onVerification: () => {},
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AttestationRequiredError);
    expect(h.posts).toHaveLength(0);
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

/**
 * The pairing container's start timestamp (field 3) out of a SendMessage POST body: the Tachyon
 * envelope sits at field 2 of the body, the outbound rpc is its `message` bytes, and the plaintext
 * container is that rpc's field 3.
 */
function containerTimestampOf(body: string): bigint {
  return containerOf(body).f3;
}

/** The plaintext pairing container out of a SendMessage POST body (see `containerTimestampOf`). */
function containerOf(body: string) {
  const parsed = JSON.parse(body) as unknown[];
  const envelope = pbliteParse(JSON.stringify(parsed[1]), TachyonEnvelopeSchema);
  const rpc = fromBinary(M_gAaSchema, envelope.message);
  return fromBinary(M_ctSchema, rpc.f3);
}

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
