// The dispatch layer, offline: a scripted POST and a fake registry, no real I/O and no
// real account. The layer sends when called — policy belongs above the library — so what is worth
// testing here is the correlation flow, the encryption, the per-action envelope fields Google sets, and
// the refusals that prevent a request the relay would only answer with an unexplained 400.

import { describe, expect, test, vi } from "vitest";
import { create, fromBinary } from "@bufbuild/protobuf";
import { AuthHeaderSchema } from "../src/measured/gen/measured_pb.js";
import { M_gAaSchema } from "../src/protocol/gen/bugle_pb.js";
import { OPERATIONS } from "../src/protocol/operations.js";
import { CorrelationTimeoutError } from "../src/dispatch/correlation.js";
import {
  FIRE_AND_FORGET_ACTIONS,
  OUTBOUND_DESPITE_READ_LABEL,
  operationByAction,
  operationByName,
} from "../src/dispatch/operation-names.js";
import {
  ACTION_TTL_MICROS,
  OperationDispatcher,
  TTL_24H_MICROS,
  type Ack,
  type DispatchDeps,
  type RegisterRequestOptions,
} from "../src/dispatch/operation-dispatch.js";

const auth = create(AuthHeaderSchema, { requestId: "r", network: "GDitto" });

function harness(overrides: Partial<DispatchDeps> = {}) {
  const posted: string[] = [];
  const registered: Array<{ id: string; options: RegisterRequestOptions | undefined }> = [];
  const authIds: string[] = [];
  const deps: DispatchDeps = {
    auth: async (requestId) => {
      authIds.push(requestId);
      return create(AuthHeaderSchema, { ...auth, requestId });
    },
    //: a data-plane action without a device identity is refused before the wire.
    device: () => ({ userId: "16", sourceId: "fake@example.com", network: "GDitto" }),
    sessionId: "session-xyz",
    newRequestId: (() => {
      let n = 0;
      return () => `req-${++n}`;
    })(),
    encrypt: async (p) => new Uint8Array([0x9e, ...p]), // a marker prefix so we can see it ran
    register: async (id, options) => {
      registered.push({ id, options });
      return [new Uint8Array([1, 2, 3])]; // the one "decrypted response" block
    },
    post: async (body): Promise<Ack> => {
      posted.push(body);
      return { ok: true, status: 200 };
    },
    ...overrides,
  };
  return { deps, posted, registered, authIds, dispatcher: new OperationDispatcher(deps) };
}

/** The posted body's pblite slots, by FIELD number, so a test reads `field(body, 5)` not `body[4]`. */
function slots(body: string): (field: number) => unknown {
  const parsed = JSON.parse(body) as unknown[];
  return (field) => parsed[field - 1] ?? null;
}
/** The Tachyon envelope (SendMessage field 2), by field number. */
function envelope(body: string): (field: number) => unknown {
  const env = slots(body)(2) as unknown[];
  return (field) => env[field - 1] ?? null;
}
/** The inner `OutgoingRPCData`, decoded from envelope field 12. */
function rpcData(body: string) {
  return fromBinary(M_gAaSchema, new Uint8Array(Buffer.from(envelope(body)(12) as string, "base64")));
}

const READ = operationByName("LIST_CONVERSATIONS"); // a1, READ
const WRITE = operationByName("SEND_MESSAGE"); // a3, WRITE
const TYPING = operationByName("SET_TYPING"); // a12, one-way

describe("the contract", () => {
  test("a mutation issues with no ceremony — the library sends when called", async () => {
    const h = harness();
    const out = await h.dispatcher.issueRaw(WRITE, new Uint8Array([1]));
    expect(out).toEqual(new Uint8Array([1, 2, 3]));
    expect(h.posted).toHaveLength(1);
  });

  test("OUTBOUND_DESPITE_READ_LABEL stays consistent with the operations table", () => {
    // Every listed action really is labelled READ with no recovered response — the shape the fact
    // corrects for. And SET_TYPING is present as an observed fact, because that entry is the reason
    // the export exists: Google's label calls an outward-visible notification a read.
    for (const fact of OUTBOUND_DESPITE_READ_LABEL) {
      const op = OPERATIONS.find((o) => o.action === fact.action && o.direction === "READ");
      expect(op, `action ${fact.action}`).toBeDefined();
      expect(op!.response, `action ${fact.action} response`).toBeNull();
    }
    const typing = OUTBOUND_DESPITE_READ_LABEL.find((f) => f.action === 12);
    expect(typing?.confidence).toBe("observed");
  });

  test("FIRE_AND_FORGET_ACTIONS is exactly the six with no response codec that Google never waits on", () => {
    // `beb = new Set([22, 10, 25, 27, 12, 17])`, mw_b:60827. Every one records `response: null`.
    expect([...FIRE_AND_FORGET_ACTIONS].sort((a, b) => a - b)).toEqual([10, 12, 17, 22, 25, 27]);
    for (const action of FIRE_AND_FORGET_ACTIONS) {
      expect(operationByAction(action).response, `action ${action}`).toBeNull();
    }
  });
});

describe("the correlation flow", () => {
  test("registers the request id BEFORE posting — the stream can beat the ack", async () => {
    const order: string[] = [];
    const h = harness({
      register: async (id) => {
        order.push(`register:${id}`);
        return [new Uint8Array([9])];
      },
      post: async () => {
        order.push("post");
        return { ok: true, status: 200 };
      },
    });
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]));
    expect(order).toEqual(["register:req-1", "post"]);
  });

  test("a non-2xx ack fails the call with its status", async () => {
    const h = harness({ post: async () => ({ ok: false, status: 401 }) });
    await expect(h.dispatcher.issueRaw(READ, new Uint8Array([1]))).rejects.toMatchObject({
      name: "DispatchError",
      status: 401,
    });
  });

  test("the payload is encrypted before it is sent", async () => {
    const encrypt = vi.fn(async (p: Uint8Array) => new Uint8Array([0xaa, ...p]));
    const h = harness({ encrypt });
    await h.dispatcher.issueRaw(READ, new Uint8Array([5, 6]));
    expect(encrypt).toHaveBeenCalledWith(new Uint8Array([5, 6]));
    // the body carries the encrypted bytes (base64 of 0xaa-prefixed), never the plaintext
    expect(h.posted[0]).not.toContain("BQY="); // base64 of [5,6] must not appear raw
  });

  test("an empty payload is ALLOWED and not encrypted — the envelope omits field 5", async () => {
    // INVERTED 2026-08-05 after a live 400. An operation with no request fields (IS_BUGLE_DEFAULT)
    // encodes to zero bytes; that is legitimate, and Google's own client sets no payload field for
    // it. Refusing it forced a 0x00 pad byte — field 0, wire 0, not valid protobuf — which the relay
    // answered HTTP 400 to.
    const encrypt = vi.fn(async (p: Uint8Array) => new Uint8Array([0xaa, ...p]));
    const h = harness({ encrypt });
    await expect(h.dispatcher.issueRaw(READ, new Uint8Array([]))).resolves.toBeDefined();
    expect(encrypt).not.toHaveBeenCalled(); // nothing to encrypt, so the cipher is not invoked
    expect(h.posted).toHaveLength(1);
  });

  test("a data-plane action without a device identity is refused before the wire", async () => {
    const h = harness({ device: () => undefined });
    await expect(h.dispatcher.issueRaw(READ, new Uint8Array([1]))).rejects.toMatchObject({
      name: "DispatchError",
    });
    expect(h.posted).toEqual([]);
  });

  test("the auth header is minted with the envelope's own request id", async () => {
    // Google writes one id to both the header and the envelope (`requestId: h`, mw_b:48117, 48136).
    const h = harness();
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]));
    await h.dispatcher.issueOneWay(TYPING, new Uint8Array([1]));
    expect(h.authIds).toEqual(["req-1", "req-2"]);
    for (const [i, body] of h.posted.entries()) {
      expect(envelope(body)(1)).toBe(h.authIds[i]); // envelope field 1
      expect(rpcData(body).f1).toBe(h.authIds[i]); // OutgoingRPCData field 1
      expect(JSON.stringify(slots(body)(3))).toContain(`"${h.authIds[i]}"`); // header carries it too
    }
  });

  test("the session id may be a getter, read per call", async () => {
    // A BROWSER_ACTIVE alert can reassign the session id mid-run; a request built after that must carry
    // the new one, which a string captured at construction cannot.
    let current = "session-1";
    const h = harness({ sessionId: () => current });
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]));
    current = "session-2";
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]));
    expect(h.posted.map((b) => rpcData(b).f6)).toEqual(["session-1", "session-2"]);
  });
});

describe("multi-block replies", () => {
  const THREE = [new Uint8Array([1]), new Uint8Array([2]), new Uint8Array([3])];

  test("issueRaw hands back the LAST block — what Google's single-answer callers keep", async () => {
    const h = harness({ register: async () => THREE });
    expect(await h.dispatcher.issueRaw(WRITE, new Uint8Array([1]))).toEqual(new Uint8Array([3]));
  });

  test("issueRawAll hands back every block, in the order the registry resolved them", async () => {
    const h = harness({ register: async () => THREE });
    expect(await h.dispatcher.issueRawAll(READ, new Uint8Array([1]))).toEqual(THREE);
  });

  test("register receives the per-action timeout and resequence switches, and nothing for the rest", async () => {
    const h = harness();
    await h.dispatcher.issueRaw(operationByName("UPDATE_CONVERSATION"), new Uint8Array([1])); // 15
    await h.dispatcher.issueRaw(operationByName("LIST_CONTACTS"), new Uint8Array([1])); // 6
    await h.dispatcher.issueRaw(READ, new Uint8Array([1])); // 1
    await h.dispatcher.issueRaw(WRITE, new Uint8Array([1])); // 3
    await h.dispatcher.issueRaw(operationByName("GET_CONVERSATION_TYPE"), new Uint8Array([1])); // 21
    expect(h.registered.map((r) => r.options)).toEqual([
      {}, // UPDATE_CONVERSATION: the 2026-09-18 build dropped the rename path's 15 s timeout
      { resequence: true }, // mB: !0, mw_b:61432
      { timeoutMs: 600_000 }, // rW: 0 in Google's client; bounded here on purpose
      {}, // SEND_MESSAGE: the registry's default, arrival order
      { resequence: true }, // mB: !0, mw_b:61635
    ]);
  });

  test("a caller's own timeout wins over the table", async () => {
    const h = harness();
    await h.dispatcher.issueRaw(WRITE, new Uint8Array([1]), { timeoutMs: 5_000 });
    expect(h.registered[0]?.options).toEqual({ timeoutMs: 5_000 });
  });

  test("a timeout is reported as 'the phone may still act', never as 'not sent'", async () => {
    // The relay accepted the POST. A caller that reads the timeout as failure and
    // retries a send double-sends, irreversibly, so the error says so and keeps the cause.
    const h = harness({
      register: async () => {
        throw new CorrelationTimeoutError("req-1", 600_000);
      },
    });
    const error = await h.dispatcher.issueRaw(WRITE, new Uint8Array([1])).catch((e: unknown) => e);
    expect(error).toMatchObject({ name: "DispatchError" });
    expect((error as Error).message).toMatch(/may still act/);
    expect((error as Error).message).toMatch(/do not retry blindly/);
    expect((error as Error).cause).toBeInstanceOf(CorrelationTimeoutError);
  });

  test("a non-timeout rejection from the registry passes through unchanged", async () => {
    const reason = new Error("long poll closed");
    const h = harness({ register: async () => Promise.reject(reason) });
    await expect(h.dispatcher.issueRaw(WRITE, new Uint8Array([1]))).rejects.toBe(reason);
  });
});

describe("the per-action envelope fields Google sets", () => {
  test("the FIRST LIST_CONVERSATIONS of a session goes out as message type 16, every later one as 2", async () => {
    // `d = !this.Mda.has(1); d && (e = 16)`, mw_b:61592-61598; absent ⇒ 2.
    const h = harness();
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]));
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]));
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]));
    expect(h.posted.map((b) => envelope(b)(23))).toEqual([[null, 16], [null, 2], [null, 2]]);
  });

  test("no other action reads the first-seen set: a first SEND_MESSAGE is type 2, and it does not consume action 1's turn", async () => {
    const h = harness();
    await h.dispatcher.issueRaw(WRITE, new Uint8Array([1]));
    await h.dispatcher.issueRaw(operationByName("LIST_CONTACTS"), new Uint8Array([1]));
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]));
    expect(h.posted.map((b) => envelope(b)(23))).toEqual([[null, 2], [null, 2], [null, 16]]);
  });

  test("the annotation is per dispatcher, as Google's set is per service instance", async () => {
    const a = harness();
    const b = harness();
    await a.dispatcher.issueRaw(READ, new Uint8Array([1]));
    await b.dispatcher.issueRaw(READ, new Uint8Array([1]));
    expect(envelope(a.posted[0]!)(23)).toEqual([null, 16]);
    expect(envelope(b.posted[0]!)(23)).toEqual([null, 16]);
  });

  test("an explicit messageType overrides the annotation", async () => {
    const h = harness();
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]), { messageType: 2 });
    expect(envelope(h.posted[0]!)(23)).toEqual([null, 2]);
  });

  test("TTL: 24 h on the reads Google holds, none on a send, none on SUBSCRIBE (mw_b:60901-62574)", async () => {
    const h = harness();
    await h.dispatcher.issueRaw(READ, new Uint8Array([1])); // 1: Jg 864E5
    await h.dispatcher.issueRaw(WRITE, new Uint8Array([1])); // 3: none
    await h.dispatcher.issueRaw(operationByName("LIST_MESSAGES"), new Uint8Array([1])); // 2
    await h.dispatcher.issueRaw(operationByName("DELETE_MESSAGE"), new Uint8Array([1])); // 23: none
    await h.dispatcher.issueRaw(operationByName("GET_FULL_SIZE_MEDIA"), new Uint8Array([1])); // 36: none
    await h.dispatcher.issueRaw(operationByAction(31), new Uint8Array([])); // 31: Jg 864E5
    await h.dispatcher.issueOneWay(operationByName("SUBSCRIBE"), new Uint8Array([])); // 16: none
    const ttl = h.posted.map((b) => slots(b)(5));
    expect(ttl).toEqual([86_400_000_000, null, 86_400_000_000, null, null, 86_400_000_000, null]);
    expect(TTL_24H_MICROS).toBe(86_400_000_000n);
    // The table's membership, pinned against the grep of every dispatcher call (32 carries `Ff: 864E5`
    // in both captured builds; it was missing here until the 2026-09-18 re-verification).
    expect([...ACTION_TTL_MICROS.keys()].sort((x, y) => x - y)).toEqual([
      1, 2, 6, 12, 17, 21, 22, 26, 28, 29, 31, 32, 43, 49, 52, 53, 56,
    ]);
    for (const absent of [3, 9, 10, 13, 15, 16, 19, 23, 25, 27, 33, 36, 37, 38]) {
      expect(ACTION_TTL_MICROS.has(absent), `action ${absent}`).toBe(false);
    }
  });

  test("a caller's ttlMicros wins over the table", async () => {
    const h = harness();
    await h.dispatcher.issueRaw(WRITE, new Uint8Array([1]), { ttlMicros: 1_000n });
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]), { ttlMicros: 2_000n });
    expect(h.posted.map((b) => slots(b)(5))).toEqual([1_000, 2_000]);
  });

  test("typing marks the OUTER envelope's field 5 with ack class 2 and carries the 24 h TTL; a read leaves field 5 a hole", async () => {
    // `kH: 2` and `Jg: 864E5` on action 12, mw_b:62248-62252; `_.ko(d, 5, e)` writes the outer
    // envelope, mw_b:48126. Field 5 sits between fields 2 and 12, so an unset
    // one is a pblite hole (null), not an absent slot.
    const h = harness();
    await h.dispatcher.issueOneWay(TYPING, new Uint8Array([1]));
    await h.dispatcher.issueRaw(READ, new Uint8Array([1]));
    await h.dispatcher.issueRaw(WRITE, new Uint8Array([1]));
    expect(h.posted.map((b) => envelope(b)(5))).toEqual([2, null, null]);
    expect(slots(h.posted[0]!)(5)).toBe(86_400_000_000);
    expect(envelope(h.posted[0]!)(2)).toBe(19); // the route is untouched
  });

  test("a caller's ackClass wins over the table", async () => {
    const h = harness();
    await h.dispatcher.issueOneWay(TYPING, new Uint8Array([1]), { ackClass: 0 });
    await h.dispatcher.issueRaw(WRITE, new Uint8Array([1]), { ackClass: 5 });
    expect(h.posted.map((b) => envelope(b)(5))).toEqual([null, 5]);
  });
});

describe("the abandoned registration is not a leaked rejection", () => {
  // When the POST fails, the correlation this call registered will never be answered; the session's
  // sweep (or its death) rejects that pending promise later. `issueRawAll` abandons it with a bare
  // `.catch`, and this suite is what keeps that line from being deleted as noise: without it the
  // abandoned promise is an unhandled rejection, which takes the host process down over an error the
  // call already reported. Verified by mutation — remove either `void wait.catch(() => {})` and these go
  // red.
  async function runWithUnhandledCapture(body: () => Promise<void>): Promise<unknown[]> {
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      await body();
      // Let a would-be unhandled rejection surface: it fires a macrotask after the promise is abandoned.
      await new Promise((resolve) => setTimeout(resolve, 10));
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
    return unhandled;
  }

  // The registration the session rejects later, exactly as the sweep does to an unanswered id.
  const rejectingRegister = () => Promise.reject(new Error("registration abandoned by the session"));

  test("a non-2xx ack abandons the registration without leaking it", async () => {
    const h = harness({ register: rejectingRegister, post: async () => ({ ok: false, status: 500 }) });
    const unhandled = await runWithUnhandledCapture(async () => {
      await expect(h.dispatcher.issueRaw(WRITE, new Uint8Array([1]))).rejects.toMatchObject({
        name: "DispatchError",
        status: 500,
      });
    });
    expect(unhandled).toEqual([]);
  });

  test("a thrown POST abandons the registration without leaking it", async () => {
    const h = harness({
      register: rejectingRegister,
      post: async () => {
        throw new Error("network down");
      },
    });
    const unhandled = await runWithUnhandledCapture(async () => {
      await expect(h.dispatcher.issueRaw(WRITE, new Uint8Array([1]))).rejects.toThrow("network down");
    });
    expect(unhandled).toEqual([]);
  });
});

describe("issueOneWay — the fire-and-forget path", () => {
  // Google registers no waiter for a request it passes no response parser (mw_b:60907), and that is
  // actions 10, 12, 17, 22, 25, 27. The load-bearing assertion is that this path posts and never
  // registers a correlation id — if anyone ever routes one of them through `issueRaw`, `registered`
  // stops being empty and this goes red.

  test("posts once and NEVER registers a correlation id", async () => {
    const h = harness();
    await h.dispatcher.issueOneWay(TYPING, new Uint8Array([1]));
    await h.dispatcher.issueOneWay(operationByName("MARK_READ"), new Uint8Array([1]));
    await h.dispatcher.issueOneWay(operationByName("NOTIFY_ACTIVITY"), new Uint8Array([1]));
    expect(h.posted).toHaveLength(3);
    expect(h.registered).toEqual([]);
  });

  test("encrypts the payload before it is sent", async () => {
    const encrypt = vi.fn(async (p: Uint8Array) => new Uint8Array([0xaa, ...p]));
    const h = harness({ encrypt });
    await h.dispatcher.issueOneWay(TYPING, new Uint8Array([5, 6]));
    expect(encrypt).toHaveBeenCalledWith(new Uint8Array([5, 6]));
  });

  test("a non-2xx ack rejects with its status", async () => {
    const h = harness({ post: async () => ({ ok: false, status: 503 }) });
    await expect(h.dispatcher.issueOneWay(TYPING, new Uint8Array([1]))).rejects.toMatchObject({
      name: "DispatchError",
      status: 503,
    });
  });
});
