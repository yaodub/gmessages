// The dispatch layer, offline: a scripted POST and a fake registry, no real I/O and no
// real account. The layer sends when called — policy belongs above the library — so what is worth
// testing here is the correlation flow, the encryption, and the refusals that prevent a request the
// relay would only answer with an unexplained 400.

import { describe, expect, test, vi } from "vitest";
import { create } from "@bufbuild/protobuf";
import { AuthHeaderSchema } from "../src/measured/gen/measured_pb.js";
import { OPERATIONS } from "../src/protocol/operations.js";
import { OUTBOUND_DESPITE_READ_LABEL, operationByName } from "../src/dispatch/operation-names.js";
import { OperationDispatcher, type Ack, type DispatchDeps } from "../src/dispatch/operation-dispatch.js";

const auth = create(AuthHeaderSchema, { requestId: "r", network: "GDitto" });

function harness(overrides: Partial<DispatchDeps> = {}) {
  const posted: string[] = [];
  const registered: string[] = [];
  const deps: DispatchDeps = {
    auth: async () => auth,
    //: a data-plane action without a device identity is refused before the wire.
    device: () => ({ userId: "16", sourceId: "fake@example.com", network: "GDitto" }),
    sessionId: "session-xyz",
    newRequestId: (() => {
      let n = 0;
      return () => `req-${++n}`;
    })(),
    encrypt: async (p) => new Uint8Array([0x9e, ...p]), // a marker prefix so we can see it ran
    register: async (id) => {
      registered.push(id);
      return new Uint8Array([1, 2, 3]); // the "decrypted response"
    },
    post: async (body): Promise<Ack> => {
      posted.push(body);
      return { ok: true, status: 200 };
    },
    ...overrides,
  };
  return { deps, posted, registered, dispatcher: new OperationDispatcher(deps) };
}

const READ = operationByName("LIST_CONVERSATIONS"); // a1, READ
const WRITE = operationByName("SEND_MESSAGE"); // a3, WRITE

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
});

describe("the correlation flow", () => {
  test("registers the request id BEFORE posting — the stream can beat the ack", async () => {
    const order: string[] = [];
    const h = harness({
      register: async (id) => {
        order.push(`register:${id}`);
        return new Uint8Array([9]);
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
});

describe("the abandoned registration is not a leaked rejection", () => {
  // When the POST fails, the correlation this call registered will never be answered; the session's
  // sweep (or its death) rejects that pending promise later. `issueRaw` abandons it with a bare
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
  // SET_TYPING is the only operation that uses this method, and its whole reason to exist is that the
  // relay accepts a typing call and answers NOTHING: awaiting a correlated response hangs the full 30s
  // window. So the load-bearing assertion is that this path posts and never registers a correlation id —
  // if anyone ever routes it through `issueRaw`, `registered` stops being empty and this goes red.
  const TYPING = operationByName("SET_TYPING"); // action 12

  test("posts once and NEVER registers a correlation id", async () => {
    const h = harness();
    await h.dispatcher.issueOneWay(TYPING, new Uint8Array([1]));
    expect(h.posted).toHaveLength(1);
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
