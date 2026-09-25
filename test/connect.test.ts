// `connect()` end to end, offline: a scripted fetch that plays the relay, a controllable long-poll body,
// an injected clock and a real pairing's keys. What is asserted is the wiring the unit suites cannot see
// — that every inbound block reaches the ack POST with Google's cadence and shape, that the cursor
// advances into the store and back out in the next poll, that the payload slot is chosen by action, and
// that the session-control signals on the stream (alerts, unpair, pair-route revoke, field 9, field 11)
// reach the session as the death they are. No account, no network, no real timers.

import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { BinaryWriter, WireType } from "@bufbuild/protobuf/wire";
import { describe, expect, test } from "vitest";
import { connect, type ClientEvent, type ConnectOptions } from "../src/client/connect.js";
import { parseLossless } from "../src/codec/json.js";
import { generateRefreshKey } from "../src/crypto/keys.js";
import { createPayloadCrypto } from "../src/crypto/payload-keys.js";
import { NAMED_OPERATIONS, type NamedOperation } from "../src/dispatch/operation-names.js";
import {
  M_gAaSchema,
  M_oAaSchema,
  ServerEventUnionSchema,
  type ServerEventUnion,
} from "../src/protocol/gen/bugle_pb.js";
import type { CookieJar } from "../src/session/cookies.js";
import type { DeathReason } from "../src/session/session.js";

const enc = new TextEncoder();
const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");

const JAR: CookieJar = {
  SID: "sid",
  HSID: "hsid",
  SSID: "ssid",
  OSID: "osid",
  "__Secure-OSID": "secure-osid",
  APISID: "apisid",
  SAPISID: "sapisid",
  "__Secure-1PAPISID": "1papisid",
  "__Secure-3PAPISID": "3papisid",
  "__Secure-1PSID": "1psid",
  "__Secure-1PSIDTS": "1psidts",
  "__Secure-3PSID": "3psid",
  "__Secure-3PSIDTS": "3psidts",
};

/** Deterministic bytes, never a real key. */
function seeded(seed: number, length: number): Uint8Array {
  let state = seed >>> 0 || 1;
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    state ^= state << 13;
    state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5;
    state >>>= 0;
    out[i] = state & 0xff;
  }
  return out;
}

const TOKEN_B64 = b64(new Uint8Array(104).fill(7));
const PAIRING = {
  tachyonToken: TOKEN_B64,
  ecdsaRefreshKey: generateRefreshKey(),
  aesKey: b64(seeded(11, 32)),
  hmacKey: b64(seeded(29, 32)),
  pairingId: "1",
  device: { userId: "1", sourceId: "src", network: "GDitto" },
};
const SESSION_BLOB = JSON.stringify({ version: 1, jar: JAR, pairing: PAIRING, lastSeen: null });

const ENDPOINTS = {
  receiveUrl: "https://relay.test/$rpc/google.internal.communications.instantmessaging.v1.Messaging/ReceiveMessages",
  registerRefreshUrl: "https://relay.test/$rpc/google.internal.communications.instantmessaging.v1.Registration/RegisterRefresh",
  configUrl: "https://messages.test/web/config",
};
const ACK_URL =
  "https://relay.test/$rpc/google.internal.communications.instantmessaging.v1.Messaging/AckMessages";

const NOW_MS = 1_785_000_000_000;

const op = (action: number): NamedOperation => {
  const found = NAMED_OPERATIONS.find((o) => o.action === action);
  if (!found) throw new Error(`no operation ${action}`);
  return found;
};

class FakeClock {
  private current = NOW_MS;
  private nextId = 1;
  private readonly timers = new Map<number, { due: number; fn: () => void }>();

  now = (): number => this.current;
  setTimeout = (fn: () => void, ms: number): unknown => {
    const id = this.nextId++;
    this.timers.set(id, { due: this.current + ms, fn });
    return id;
  };
  clearTimeout = (timer: unknown): void => {
    this.timers.delete(timer as number);
  };
  /** Move the clock and fire what became due, in due order, including timers armed while firing. */
  async advance(ms: number): Promise<void> {
    this.current += ms;
    for (;;) {
      const due = [...this.timers.entries()]
        .filter(([, t]) => t.due <= this.current)
        .sort((a, b) => a[1].due - b[1].due);
      if (due.length === 0) break;
      for (const [id, t] of due) {
        this.timers.delete(id);
        t.fn();
        await settle();
      }
    }
  }
}

/** Real macrotask yields: WebCrypto resolves off the microtask queue. */
const settle = async (): Promise<void> => {
  for (let i = 0; i < 4; i += 1) await new Promise<void>((resolve) => setTimeout(resolve, 0));
};

async function until(predicate: () => boolean, what: string): Promise<void> {
  for (let i = 0; i < 200; i += 1) {
    if (predicate()) return;
    await new Promise<void>((resolve) => setTimeout(resolve, 5));
  }
  throw new Error(`timed out waiting for ${what}`);
}

const okPblite = (text: string): Response =>
  new Response(text, { status: 200, headers: { "content-type": "application/json+protobuf" } });

/** One long-poll body the test writes blocks into. `[[` is sent at open; each block is one element. */
class StreamHandle {
  private controller!: ReadableStreamDefaultController<Uint8Array>;
  private first = true;
  readonly response: Response;

  constructor(signal: AbortSignal | undefined) {
    const body = new ReadableStream<Uint8Array>({
      start: (controller) => {
        this.controller = controller;
        controller.enqueue(enc.encode("[["));
        const abort = (): void => {
          try {
            controller.error(new DOMException("aborted", "AbortError"));
          } catch {
            /* already closed */
          }
        };
        if (signal?.aborted) abort();
        else signal?.addEventListener("abort", abort, { once: true });
      },
    });
    this.response = new Response(body, {
      status: 200,
      headers: { "content-type": "application/json+protobuf" },
    });
  }
  push(block: string): void {
    this.controller.enqueue(enc.encode(`${this.first ? "" : ","}${block}`));
    this.first = false;
  }
  end(): void {
    this.controller.enqueue(enc.encode("],null]"));
    this.controller.close();
  }
}

interface Recorded {
  readonly url: string;
  readonly body: string | null;
}

interface HarnessConfig {
  readonly acks?: boolean;
  readonly sendMessageStatus?: () => number;
}

async function harness(config: HarnessConfig = {}) {
  const clock = new FakeClock();
  const calls: Recorded[] = [];
  const events: ClientEvent[] = [];
  const ackErrors: unknown[] = [];
  const streams: StreamHandle[] = [];
  let nextId = 1;
  const cipher = await createPayloadCrypto(PAIRING);

  const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = typeof url === "string" ? url : url instanceof URL ? url.href : url.url;
    calls.push({ url: u, body: typeof init?.body === "string" ? init.body : null });
    if (u.includes("RotateCookiesPage")) return new Response("no token", { status: 200 });
    if (u.includes("RotateCookies")) return okPblite("[]");
    if (u.includes("RegisterRefresh")) return okPblite(`[null,["${TOKEN_B64}",86400000000]]`);
    if (u.includes("ReceiveMessages")) {
      const stream = new StreamHandle(init?.signal ?? undefined);
      streams.push(stream);
      return stream.response;
    }
    if (u.includes("SendMessage")) {
      const status = config.sendMessageStatus?.() ?? 200;
      return status === 200 ? okPblite("[]") : new Response("", { status });
    }
    if (u.includes("AckMessages")) return okPblite("[]");
    throw new Error(`unrouted fetch: ${u}`);
  }) as unknown as typeof fetch;

  const options: ConnectOptions = {
    endpoints: ENDPOINTS,
    session: SESSION_BLOB,
    fetchImpl,
    onEvent: (event) => events.push(event),
    clock,
    sleep: async () => {},
    newId: () => `id-${nextId++}`,
    onAckError: (error) => ackErrors.push(error),
    onSessionUpdate: () => {},
    ...(config.acks !== undefined ? { acks: config.acks } : {}),
  };
  const client = await connect(options);
  await until(() => streams.length > 0, "the long poll to open");

  const stream = (): StreamHandle => streams[streams.length - 1]!;
  const ackCalls = (): Recorded[] => calls.filter((c) => c.url === ACK_URL);
  const sendCalls = (): Recorded[] => calls.filter((c) => c.url.includes("SendMessage"));
  const receiveCalls = (): Recorded[] => calls.filter((c) => c.url.includes("ReceiveMessages"));
  const ofKind = <K extends ClientEvent["kind"]>(kind: K): Extract<ClientEvent, { kind: K }>[] =>
    events.filter((e): e is Extract<ClientEvent, { kind: K }> => e.kind === kind);

  return {
    client,
    clock,
    cipher,
    calls,
    events,
    ackErrors,
    streams,
    stream,
    ackCalls,
    sendCalls,
    receiveCalls,
    ofKind,
    /** The session id `connect` minted: the first id the injected source handed out. */
    sessionId: "id-1",
  };
}

// ── Block builders ────────────────────────────────────────────────────────────────────────────────

type RpcFields = Partial<{
  f1: string;
  f3: bigint;
  f4: number;
  f5: Uint8Array;
  f6: boolean;
  f7: number;
  f8: Uint8Array;
  f9: boolean;
  f11: Uint8Array;
}>;

const rpcBytes = (fields: RpcFields): Uint8Array => toBinary(M_oAaSchema, create(M_oAaSchema, fields));

interface OuterFields {
  readonly messageId?: string;
  readonly route?: number;
  /** Written into the JSON verbatim, so a value past 2^53 can be a bare number literal. */
  readonly timestamp?: string;
  readonly ackClass?: number;
  readonly message: Uint8Array;
}

/** The outer `TachyonEnvelope` as pblite: 1 id, 2 route, 3 timestamp, 5 ack class, 12 message. */
function envelopeJson(outer: OuterFields): string {
  const slots: unknown[] = [
    outer.messageId ?? null,
    outer.route ?? 19,
    outer.timestamp === undefined ? null : "__TS__",
    null,
    outer.ackClass ?? null,
    null,
    null,
    null,
    null,
    null,
    null,
    b64(outer.message),
  ];
  return JSON.stringify(slots).replace('"__TS__"', outer.timestamp ?? "null");
}

/** Block case 2's slot is the second element. */
const dataBlock = (outer: OuterFields): string => `[null,${envelopeJson(outer)}]`;

const updateBytes = (event: ServerEventUnion["event"]): Uint8Array =>
  toBinary(ServerEventUnionSchema, create(ServerEventUnionSchema, { event }));

/** `UserAlertEvent{2: type}`. */
const userAlert = (type: number): Uint8Array =>
  updateBytes({ case: "userAlert", value: new BinaryWriter().tag(2, WireType.Varint).int32(type).finish() });

const UNPAIRED = updateBytes({ case: "unpaired", value: new Uint8Array(0) });

/** Field 11's plaintext: `{2: {1: email}}`. */
const accountNoticeBytes = (email: string): Uint8Array =>
  new BinaryWriter()
    .tag(2, WireType.LengthDelimited)
    .bytes(new BinaryWriter().tag(1, WireType.LengthDelimited).string(email).finish())
    .finish();

/** A pair-route message with oneof member `field` set to an arbitrary submessage. */
const pairEventBytes = (field: number): Uint8Array =>
  new BinaryWriter().tag(field, WireType.LengthDelimited).bytes(new Uint8Array([0x0a, 0x01, 0x78])).finish();

let blockSeq = 0;
const nextMessageId = (): string => `tachyon-${++blockSeq}`;

/** Where a SendMessage body's request id, header request id and session id sit. */
function readSendBody(body: string | null): { requestId: string; headerRequestId: string; sessionId: string } {
  const slots = parseLossless(body ?? "") as unknown[];
  const envelope = slots[1] as unknown[];
  const header = slots[2] as unknown[];
  const rpc = fromBinary(M_gAaSchema, new Uint8Array(Buffer.from(envelope[11] as string, "base64")));
  return { requestId: envelope[0] as string, headerRequestId: header[0] as string, sessionId: rpc.f6 };
}

const deathOf = async (finished: Promise<DeathReason | null>): Promise<DeathReason | null> =>
  Promise.race([finished, new Promise<"pending">((resolve) => setTimeout(() => resolve("pending"), 50))]).then(
    (v) => (v === "pending" ? null : v),
  );

// ── Suites ────────────────────────────────────────────────────────────────────────────────────────

describe("delivery acks", () => {
  test("every data block's message id goes out 500 ms after the first, as {1: header, 2: ids}", async () => {
    const h = await harness();
    const push = await h.cipher.encrypt(userAlert(5));
    h.stream().push(dataBlock({ messageId: "m-push", message: rpcBytes({ f1: h.sessionId, f4: 16, f8: push }) }));
    h.stream().push(
      dataBlock({ messageId: "m-response", message: rpcBytes({ f1: "req-x", f4: 6, f8: await h.cipher.encrypt(enc.encode("r")) }) }),
    );
    // Typing-class (field 5 = 2) and class 5 are never acked.
    h.stream().push(dataBlock({ messageId: "m-typing", ackClass: 2, message: rpcBytes({ f1: "req-y", f4: 12 }) }));
    h.stream().push(dataBlock({ messageId: "m-ephemeral", ackClass: 5, message: rpcBytes({ f1: "req-z", f4: 6 }) }));
    await until(() => h.ofKind("push").length === 1 && h.ofKind("response").length === 3, "the blocks");
    expect(h.ackCalls()).toHaveLength(0);

    await h.clock.advance(499);
    expect(h.ackCalls()).toHaveLength(0);
    await h.clock.advance(1);
    await until(() => h.ackCalls().length === 1, "the ack POST");

    const body = parseLossless(h.ackCalls()[0]!.body ?? "") as unknown[];
    expect(body).toHaveLength(2);
    const header = body[0] as unknown[];
    expect(header[5]).toBe(TOKEN_B64); // field 6, the token, in the BODY
    expect(typeof header[0]).toBe("string");
    expect(body[1]).toEqual(["m-push", "m-response"]);
    expect(h.ackErrors).toEqual([]);

    // Already acked ids are never re-sent; the next id starts a new window.
    h.stream().push(dataBlock({ messageId: "m-later", message: rpcBytes({ f1: "req-w", f4: 6 }) }));
    await until(() => h.ofKind("response").length === 4, "the later block");
    await h.clock.advance(500);
    await until(() => h.ackCalls().length === 2, "the second ack POST");
    expect((parseLossless(h.ackCalls()[1]!.body ?? "") as unknown[])[1]).toEqual(["m-later"]);

    await h.client.stop();
  });

  test("a block that will not decode is still acked — the receipt is for the envelope", async () => {
    const h = await harness();
    h.stream().push(dataBlock({ messageId: "m-garbage", message: new Uint8Array([0xff, 0xff, 0xff]) }));
    await until(() => h.ofKind("undecodable").length === 1, "the undecodable event");
    await h.clock.advance(500);
    await until(() => h.ackCalls().length === 1, "the ack POST");
    expect((parseLossless(h.ackCalls()[0]!.body ?? "") as unknown[])[1]).toEqual(["m-garbage"]);
    await h.client.stop();
  });

  test("`acks: false` sends nothing, and stop() disarms a pending flush", async () => {
    const off = await harness({ acks: false });
    off.stream().push(dataBlock({ messageId: "m1", message: rpcBytes({ f1: "req", f4: 6 }) }));
    await until(() => off.ofKind("response").length === 1, "the block");
    await off.clock.advance(1000);
    expect(off.ackCalls()).toHaveLength(0);
    await off.client.stop();

    const on = await harness();
    on.stream().push(dataBlock({ messageId: "m1", message: rpcBytes({ f1: "req", f4: 6 }) }));
    await until(() => on.ofKind("response").length === 1, "the block");
    await on.client.stop();
    await on.clock.advance(1000);
    expect(on.ackCalls()).toHaveLength(0);
  });
});

describe("the resume cursor", () => {
  test("the first poll asks for the last minute; a block's field 3 becomes lastSeen and the next poll asks for lastSeen − 1", async () => {
    const h = await harness();
    const first = parseLossless(h.receiveCalls()[0]!.body ?? "") as unknown[];
    expect(first[3]).toEqual([(NOW_MS - 60_000) * 1000]);
    expect(h.client.store.state.lastSeen).toBeNull();

    // Past 2^53, as a bare number literal on the wire — the lossless parser hands it over intact.
    h.stream().push(
      dataBlock({ messageId: "m1", timestamp: "9007199254740993", message: rpcBytes({ f1: "req", f4: 6 }) }),
    );
    await until(() => h.ofKind("response").length === 1, "the block");
    expect(h.client.store.state.lastSeen).toBe("9007199254740993");

    // The latest envelope wins, not the greatest (`ri` is the most recent value).
    h.stream().push(dataBlock({ messageId: "m2", timestamp: "1785000000000500", message: rpcBytes({ f1: "req", f4: 6 }) }));
    await until(() => h.ofKind("response").length === 2, "the second block");
    expect(h.client.store.state.lastSeen).toBe("1785000000000500");

    h.stream().end();
    await until(() => h.receiveCalls().length === 2, "the rebind");
    const second = parseLossless(h.receiveCalls()[1]!.body ?? "") as unknown[];
    expect(second[3]).toEqual([1785000000000499]);
    await h.client.stop();
  });
});

describe("payload slot routing", () => {
  test("a response decrypts field 8 even when field 5 is non-empty", async () => {
    const h = await harness();
    h.stream().push(
      dataBlock({
        messageId: nextMessageId(),
        message: rpcBytes({ f1: "req", f4: 6, f5: enc.encode("decoy"), f8: await h.cipher.encrypt(enc.encode("real")) }),
      }),
    );
    await until(() => h.ofKind("response").length === 1, "the response");
    expect(new TextDecoder().decode(h.ofKind("response")[0]!.envelope.payload)).toBe("real");
    expect(h.ofKind("response")[0]!.envelope.messageId).toMatch(/^tachyon-/);
    await h.client.stop();
  });

  test("actions 44/45/47 read field 5 in the clear, whatever field 8 holds", async () => {
    const h = await harness();
    for (const action of [44, 45, 47]) {
      h.stream().push(
        dataBlock({
          messageId: nextMessageId(),
          message: rpcBytes({ f1: `req-${action}`, f4: action, f5: enc.encode("clear"), f8: new Uint8Array([1, 2, 3]) }),
        }),
      );
    }
    await until(() => h.ofKind("response").length === 3, "the responses");
    for (const event of h.ofKind("response")) {
      expect(new TextDecoder().decode(event.envelope.payload)).toBe("clear");
    }
    expect(h.ofKind("undecodable")).toHaveLength(0);
    await h.client.stop();
  });

  test("a push whose field 5 is not the unpaired case still decrypts field 8", async () => {
    const h = await harness();
    h.stream().push(
      dataBlock({
        messageId: nextMessageId(),
        message: rpcBytes({ f1: h.sessionId, f4: 16, f5: userAlert(5), f8: await h.cipher.encrypt(userAlert(6)) }),
      }),
    );
    await until(() => h.ofKind("push").length === 1, "the push");
    expect(h.ofKind("push")[0]!.update.case).toBe("userAlert");
    expect(h.ofKind("push")[0]!.envelope.payload).toEqual(userAlert(6));
    await h.client.stop();
  });

  test("fields 6, 7 and 9 of RPCMessageData reach the envelope", async () => {
    const h = await harness();
    h.stream().push(
      dataBlock({ messageId: nextMessageId(), message: rpcBytes({ f1: "req", f4: 6, f6: true, f7: 3, f9: true }) }),
    );
    await until(() => h.ofKind("response").length === 1, "the response");
    expect(h.ofKind("response")[0]!.envelope).toMatchObject({ finalBlock: true, blockIndex: 3, preempted: true });
    await h.client.stop();
  });
});

describe("field 11: the account-switch notice", () => {
  test("is decrypted, emitted, and pre-empts the block's own processing unless the action is 1", async () => {
    const h = await harness();
    const listContacts = h.client.operations.issueRaw(op(6), enc.encode("q"));
    await until(() => h.sendCalls().length >= 2, "the request POST");
    const { requestId } = readSendBody(h.sendCalls()[1]!.body);

    h.stream().push(
      dataBlock({
        messageId: nextMessageId(),
        message: rpcBytes({
          f1: requestId,
          f4: 6,
          f6: true,
          f7: 1,
          f8: await h.cipher.encrypt(enc.encode("would-settle")),
          f11: await h.cipher.encrypt(accountNoticeBytes("who@example.com")),
        }),
      }),
    );
    await until(() => h.ofKind("account-notice").length === 1, "the notice");
    expect(h.ofKind("account-notice")[0]).toEqual({ kind: "account-notice", email: "who@example.com", flag: true });
    expect(h.ofKind("response")).toHaveLength(0);
    // The waiter is NOT settled by it.
    const outcome = await Promise.race([listContacts.then(() => "settled"), settle().then(() => "pending")]);
    expect(outcome).toBe("pending");

    h.stream().push(
      dataBlock({
        messageId: nextMessageId(),
        message: rpcBytes({ f1: requestId, f4: 6, f6: true, f7: 1, f8: await h.cipher.encrypt(enc.encode("answer")) }),
      }),
    );
    expect(new TextDecoder().decode(await listContacts)).toBe("answer");

    // Action 1 goes on to be processed after the notice.
    h.stream().push(
      dataBlock({
        messageId: nextMessageId(),
        message: rpcBytes({
          f1: "req-list",
          f4: 1,
          f8: await h.cipher.encrypt(enc.encode("conversations")),
          f11: await h.cipher.encrypt(accountNoticeBytes("who@example.com")),
        }),
      }),
    );
    await until(() => h.ofKind("account-notice").length === 2, "the second notice");
    await until(() => h.ofKind("response").length === 2, "the action-1 response");
    expect(new TextDecoder().decode(h.ofKind("response")[1]!.envelope.payload)).toBe("conversations");
    await h.client.stop();
  });
});

describe("session-control signals", () => {
  test("BROWSER_ACTIVE (alert 2) adopts the push's session id for later requests, and the header's id equals the envelope's", async () => {
    const h = await harness();
    const subscribe = readSendBody(h.sendCalls()[0]!.body);
    expect(subscribe.requestId).toBe(h.sessionId);
    expect(subscribe.headerRequestId).toBe(h.sessionId);
    expect(subscribe.sessionId).toBe(h.sessionId);

    h.stream().push(
      dataBlock({ messageId: nextMessageId(), message: rpcBytes({ f1: "server-session", f4: 16, f8: await h.cipher.encrypt(userAlert(2)) }) }),
    );
    await until(() => h.ofKind("push").length === 1, "the alert");

    await h.client.operations.issueOneWay(op(22), enc.encode("ping"));
    const activity = readSendBody(h.sendCalls()[1]!.body);
    expect(activity.sessionId).toBe("server-session");
    expect(activity.headerRequestId).toBe(activity.requestId);
    expect(activity.requestId).not.toBe(h.sessionId);
    expect(await deathOf(h.client.finished())).toBeNull();
    await h.client.stop();
  });

  test.each([1, 8])("alert type %i terminates the session as preempted", async (alertType) => {
    const h = await harness();
    h.stream().push(
      dataBlock({ messageId: nextMessageId(), message: rpcBytes({ f1: h.sessionId, f4: 16, f8: await h.cipher.encrypt(userAlert(alertType)) }) }),
    );
    await expect(h.client.finished()).resolves.toEqual({ kind: "preempted", source: "alert", alertType });
    // The push itself was still delivered, and the ack timer died with the session.
    expect(h.ofKind("push")).toHaveLength(1);
    await h.clock.advance(1000);
    expect(h.ackCalls()).toHaveLength(0);
  });

  test("alert type 7 is ignored inside 30 s of the session's start, honoured after", async () => {
    const h = await harness();
    const timeout = async (): Promise<void> => {
      h.stream().push(
        dataBlock({ messageId: nextMessageId(), message: rpcBytes({ f1: h.sessionId, f4: 16, f8: await h.cipher.encrypt(userAlert(7)) }) }),
      );
    };
    await timeout();
    await until(() => h.ofKind("push").length === 1, "the first alert");
    expect(await deathOf(h.client.finished())).toBeNull();

    await h.clock.advance(30_000);
    await timeout();
    await expect(h.client.finished()).resolves.toEqual({ kind: "preempted", source: "alert", alertType: 7 });
  });

  // A restart on the same pairing: the relay retires the predecessor with an alert stamped with ITS id and
  // delivers it on this stream. Google's client drops a push stamped with another session's id before its
  // alert switch (`the bundle, L59189`, `59233`), so the alert says nothing about this session.
  test.each([1, 7, 8])("alert type %i stamped with another session's id leaves the session running", async (alertType) => {
    const h = await harness();
    await h.clock.advance(30_000); // past the young-session window, so type 7 is judged on its id alone
    const alert = async (sessionId: string): Promise<void> => {
      h.stream().push(
        dataBlock({ messageId: nextMessageId(), message: rpcBytes({ f1: sessionId, f4: 16, f8: await h.cipher.encrypt(userAlert(alertType)) }) }),
      );
    };
    await alert("predecessor-session");
    await until(() => h.ofKind("push").length === 1, "the foreign alert");
    expect(await deathOf(h.client.finished())).toBeNull();

    await alert(h.sessionId);
    await expect(h.client.finished()).resolves.toEqual({ kind: "preempted", source: "alert", alertType });
  });

  test("once BROWSER_ACTIVE reassigns the id, a preemption counts only when stamped with the adopted id", async () => {
    const h = await harness();
    const alert = async (sessionId: string, type: number): Promise<void> => {
      h.stream().push(
        dataBlock({ messageId: nextMessageId(), message: rpcBytes({ f1: sessionId, f4: 16, f8: await h.cipher.encrypt(userAlert(type)) }) }),
      );
    };
    await alert("server-session", 2);
    await until(() => h.ofKind("push").length === 1, "the BROWSER_ACTIVE alert");

    await alert(h.sessionId, 1); // the id this client minted, now superseded
    await until(() => h.ofKind("push").length === 2, "the stale alert");
    expect(await deathOf(h.client.finished())).toBeNull();

    await alert("server-session", 1);
    await expect(h.client.finished()).resolves.toEqual({ kind: "preempted", source: "alert", alertType: 1 });
  });

  test("the unpaired push (case 14, in the clear at field 5) terminates the session as unpaired", async () => {
    const h = await harness();
    // Field 5 plaintext and NO field 8: the keys are gone on the phone's side, so nothing is encrypted.
    h.stream().push(dataBlock({ messageId: nextMessageId(), message: rpcBytes({ f1: h.sessionId, f4: 16, f5: UNPAIRED }) }));
    await expect(h.client.finished()).resolves.toEqual({ kind: "unpaired" });
    expect(h.ofKind("push")[0]?.update.case).toBe("unpaired");
    expect(h.ofKind("undecodable")).toHaveLength(0);
  });

  test("a pair-route block (route 14) is a pair event: revoke terminates as unpaired, anything else passes through", async () => {
    const h = await harness();
    h.stream().push(dataBlock({ messageId: nextMessageId(), route: 14, message: pairEventBytes(1) }));
    await until(() => h.ofKind("pair-event").length === 1, "the pair event");
    expect(h.ofKind("pair-event")[0]).toMatchObject({ revoked: false, envelope: { route: 14, action: 0, requestId: "" } });
    expect(h.ofKind("response")).toHaveLength(0);
    expect(await deathOf(h.client.finished())).toBeNull();

    h.stream().push(dataBlock({ messageId: nextMessageId(), route: 14, message: pairEventBytes(5) }));
    await expect(h.client.finished()).resolves.toEqual({ kind: "unpaired" });
    expect(h.ofKind("pair-event")[1]?.revoked).toBe(true);
  });

  test("response field 9 terminates as preempted only once BROWSER_ACTIVE has confirmed us, for a request under the current session id", async () => {
    const h = await harness();
    const respond = async (requestId: string): Promise<void> => {
      h.stream().push(
        dataBlock({
          messageId: nextMessageId(),
          message: rpcBytes({ f1: requestId, f4: 6, f6: true, f7: 1, f9: true, f8: await h.cipher.encrypt(enc.encode("x")) }),
        }),
      );
    };
    const issue = async (): Promise<{ reply: Promise<Uint8Array>; requestId: string }> => {
      const before = h.sendCalls().length;
      const reply = h.client.operations.issueRaw(op(6), enc.encode("q"));
      await until(() => h.sendCalls().length > before, "the POST");
      return { reply, requestId: readSendBody(h.sendCalls()[before]!.body).requestId };
    };

    // Before any BROWSER_ACTIVE the relay's "not active" is not news.
    const a = await issue();
    await respond(a.requestId);
    await a.reply;
    expect(await deathOf(h.client.finished())).toBeNull();

    // A request issued under a session id the server has since replaced is stale, not a verdict.
    const b = await issue();
    h.stream().push(
      dataBlock({ messageId: nextMessageId(), message: rpcBytes({ f1: "server-session", f4: 16, f8: await h.cipher.encrypt(userAlert(2)) }) }),
    );
    await until(() => h.ofKind("push").length === 1, "the alert");
    await respond(b.requestId);
    await b.reply;
    expect(await deathOf(h.client.finished())).toBeNull();

    // Confirmed active, current session id: this one counts.
    const c = await issue();
    await respond(c.requestId);
    await expect(h.client.finished()).resolves.toEqual({ kind: "preempted", source: "response" });
  });
});

describe("the subscribe", () => {
  test("a refused subscribe is reported — event and `subscribed` false — and the stream keeps running", async () => {
    const h = await harness({ sendMessageStatus: () => 500 });
    await expect(h.client.subscribed).resolves.toBe(false);
    expect(h.ofKind("subscribe-failed")).toHaveLength(1);
    expect(h.ofKind("subscribe-failed")[0]!.cause).toBeInstanceOf(Error);
    // The transport's own retries ran; there is no loop above them.
    expect(h.sendCalls().length).toBeGreaterThanOrEqual(1);
    expect(h.sendCalls().length).toBeLessThanOrEqual(3);

    h.stream().push(dataBlock({ messageId: nextMessageId(), message: rpcBytes({ f1: "req", f4: 6 }) }));
    await until(() => h.ofKind("response").length === 1, "a block after the failed subscribe");
    expect(await deathOf(h.client.finished())).toBeNull();
    await h.client.stop();
  });

  test("an accepted subscribe resolves `subscribed` true", async () => {
    const h = await harness();
    await expect(h.client.subscribed).resolves.toBe(true);
    expect(h.ofKind("subscribe-failed")).toHaveLength(0);
    await h.client.stop();
  });
});
