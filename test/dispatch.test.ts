// Verifies. The suite opens with the end-to-end check because it is the entry's
// falsifier: every other test could pass against a dispatcher wired to stub decoders that never
// touch a real descriptor. Payloads here are built with Google's own generated schemas, serialized,
// framed as a real stream body, and pushed through the framer, so what is asserted at the far end
// is that a captured payload decodes to a typed event and not that the fixtures agree with
// themselves. Offline: no account, no network, no timers.

import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { describe, expect, test } from "vitest";
import {
  MessagePushSchema,
  MessageSchema,
  M_oAaSchema,
  ServerEventUnionSchema,
  SettingsPushSchema,
  TachyonEnvelopeSchema,
  type ServerEventUnion,
} from "../src/protocol/gen/bugle_pb.js";
import { pbliteParse, pbliteSerialize } from "../src/codec/pblite.js";
import { StreamFramer, type RawFrame } from "../src/codec/framing.js";
import { CorrelationRegistry } from "../src/dispatch/correlation.js";
import {
  createDispatcher,
  PUSH_ACTION,
  type DispatchDeps,
  type InboundEnvelope,
  type InboundEvent,
} from "../src/dispatch/dispatch.js";

/** The oneof as the generated schema declares it — this is the "typed" in "typed event". */
type Update = ServerEventUnion["event"];
type Event = InboundEvent<InboundEnvelope, Update>;

const RESPONSE_ACTION = 6; // LIST_CONTACTS; any action that is not 16 exercises the same branch.

/**
 * The real inbound decode, as a caller would wire it: pblite envelope, binary `RPCMessageData` at
 * field 12, `UpdateEvents` in the payload. Injected rather than imported by the module.
 */
const codecs = {
  readEnvelope: (raw: string): InboundEnvelope => {
    const envelope = pbliteParse(raw, TachyonEnvelopeSchema);
    const rpc = fromBinary(M_oAaSchema, envelope.message);
    return { requestId: rpc.f1, action: rpc.f4, payload: rpc.f5 };
  },
  readUpdate: (payload: Uint8Array): Update => fromBinary(ServerEventUnionSchema, payload).event,
};

/** A `Message` batch inside a `MessagePush` inside the `UpdateEvents` oneof, as bytes. */
function messagePushBytes(fields: { id: string; conversationId: string; type: number }): Uint8Array {
  const message = create(MessageSchema, {
    f1: fields.id,
    conversationId: fields.conversationId,
    type: fields.type,
  });
  const push = create(MessagePushSchema, { data: [message], f3: "cursor-1" });
  return toBinary(ServerEventUnionSchema, create(ServerEventUnionSchema, {
    event: { case: "message", value: push },
  }));
}

/** Block case 2's payload: `RPCMessageData` at `TachyonEnvelope` field 12, pblite-serialized. */
function envelopeJson(parts: {
  requestId: string;
  action: number;
  payload?: Uint8Array;
  finalBlock?: boolean;
  blockIndex?: number;
}): string {
  const rpc = create(M_oAaSchema, {
    f1: parts.requestId,
    f4: parts.action,
    f5: parts.payload ?? new Uint8Array(),
    ...(parts.finalBlock !== undefined ? { f6: parts.finalBlock } : {}),
    ...(parts.blockIndex !== undefined ? { f7: parts.blockIndex } : {}),
  });
  const envelope = create(TachyonEnvelopeSchema, { message: toBinary(M_oAaSchema, rpc) });
  return pbliteSerialize(envelope, TachyonEnvelopeSchema);
}

/** pblite index = field number − 1, so the case-2 slot is the second element. */
const dataBlock = (payload: string): string => `[null,${payload}]`;

/** The long-poll body: `[[<block>,…],<trailer>]`. A null trailer yields no status frame. */
const streamBody = (blocks: string[], trailer = "null"): string =>
  `[[${blocks.join(",")}],${trailer}]`;

interface Harness {
  readonly events: Event[];
  readonly registry: CorrelationRegistry<InboundEnvelope>;
  readonly onFrame: (frame: RawFrame) => void;
  idle(): Promise<void>;
  /** Drive the real framer over a whole body, then wait for the dispatch chain to drain. */
  stream(body: string): Promise<void>;
}

/** The two decode seams, at the module's own width: either may be sync or async. */
type Codecs = Pick<DispatchDeps<InboundEnvelope, Update>, "readEnvelope" | "readUpdate">;

function harness(overrides: Partial<Codecs> = {}): Harness {
  const events: Event[] = [];
  const registry = new CorrelationRegistry<InboundEnvelope>(() => 0, 30_000);
  const dispatcher = createDispatcher<InboundEnvelope, Update>({
    ...codecs,
    ...overrides,
    correlator: registry,
    emit: (event) => events.push(event),
  });
  return {
    events,
    registry,
    onFrame: dispatcher.onFrame,
    idle: () => dispatcher.idle(),
    async stream(body: string): Promise<void> {
      const framer = new StreamFramer(dispatcher.onFrame);
      framer.push(body);
      framer.end();
      await dispatcher.idle();
    },
  };
}

/** Narrow to the one kind under test, failing loudly rather than silently asserting on undefined. */
function only<K extends Event["kind"]>(events: Event[], kind: K): Extract<Event, { kind: K }> {
  const matches = events.filter((e) => e.kind === kind);
  expect(matches).toHaveLength(1);
  return matches[0] as Extract<Event, { kind: K }>;
}

describe("the full path: stream bytes to a typed event", () => {
  test("a captured payload decodes to a typed message event", async () => {
    const h = harness();
    const payload = messagePushBytes({ id: "msg-1", conversationId: "conv-7", type: 3 });
    await h.stream(streamBody([dataBlock(envelopeJson({ requestId: "sess-1", action: PUSH_ACTION, payload }))]));

    const event = only(h.events, "push");
    // The assertion the entry exists for: the oneof case discriminates, and the domain message
    // inside it came back field for field, through framing, pblite, binary and the oneof.
    expect(event.update.case).toBe("message");
    if (event.update.case !== "message") throw new Error("unreachable");
    expect(event.update.value.data).toHaveLength(1);
    expect(event.update.value.data[0]?.f1).toBe("msg-1");
    expect(event.update.value.data[0]?.conversationId).toBe("conv-7");
    expect(event.update.value.data[0]?.type).toBe(3);
    expect(event.update.value.f3).toBe("cursor-1");
    expect(event.envelope.action).toBe(PUSH_ACTION);
    expect(event.envelope.requestId).toBe("sess-1");
  });

  test("a settings push decodes to its own case, not the message one", async () => {
    const h = harness();
    const payload = toBinary(ServerEventUnionSchema, create(ServerEventUnionSchema, {
      event: { case: "settings", value: create(SettingsPushSchema, { f5: "settings-marker" }) },
    }));
    await h.stream(streamBody([dataBlock(envelopeJson({ requestId: "s", action: PUSH_ACTION, payload }))]));

    const event = only(h.events, "push");
    expect(event.update.case).toBe("settings");
    if (event.update.case !== "settings") throw new Error("unreachable");
    expect(event.update.value.f5).toBe("settings-marker");
  });

  test("a case whose payload type did not derive still discriminates, as an opaque slot", async () => {
    // Case 2 is `bytes` in the derived schema. Preserving the slot is what keeps the event
    // nameable when the payload is not.
    const h = harness();
    const opaque = new Uint8Array([1, 2, 3, 4]);
    const payload = toBinary(ServerEventUnionSchema, create(ServerEventUnionSchema, {
      event: { case: "conversation", value: opaque },
    }));
    await h.stream(streamBody([dataBlock(envelopeJson({ requestId: "s", action: PUSH_ACTION, payload }))]));

    const event = only(h.events, "push");
    expect(event.update.case).toBe("conversation");
    if (event.update.case !== "conversation") throw new Error("unreachable");
    expect(Array.from(event.update.value)).toEqual([1, 2, 3, 4]);
  });

  test("multiple blocks in one body each produce their own event, in order", async () => {
    const h = harness();
    const first = messagePushBytes({ id: "msg-1", conversationId: "c", type: 1 });
    const second = messagePushBytes({ id: "msg-2", conversationId: "c", type: 1 });
    await h.stream(
      streamBody([
        dataBlock(envelopeJson({ requestId: "s", action: PUSH_ACTION, payload: first })),
        dataBlock(envelopeJson({ requestId: "s", action: PUSH_ACTION, payload: second })),
      ]),
    );

    const ids = h.events.map((e) =>
      e.kind === "push" && e.update.case === "message" ? e.update.value.data[0]?.f1 : null,
    );
    expect(ids).toEqual(["msg-1", "msg-2"]);
  });
});

describe("an undeclared oneof case", () => {
  /** Field 20, wire type 2: a tag the `UpdateEvents` descriptor does not declare (it ends at 15). */
  const UNDECLARED = new Uint8Array([0xa2, 0x01, 0x03, 0x01, 0x02, 0x03]);

  test("parses as no case set, and does not crash", async () => {
    const h = harness();
    await h.stream(
      streamBody([dataBlock(envelopeJson({ requestId: "s", action: PUSH_ACTION, payload: UNDECLARED }))]),
    );

    const event = only(h.events, "push");
    expect(event.update.case).toBeUndefined();
    expect(h.events.some((e) => e.kind === "undecodable")).toBe(false);
  });

  test("is indistinguishable from an empty update, which is why the slots are preserved", async () => {
    const empty = toBinary(ServerEventUnionSchema, create(ServerEventUnionSchema, {}));
    const h = harness();
    await h.stream(streamBody([dataBlock(envelopeJson({ requestId: "s", action: PUSH_ACTION, payload: empty }))]));

    expect(only(h.events, "push").update.case).toBeUndefined();
  });
});

describe("block cases", () => {
  test("case 3 is a heartbeat", async () => {
    const h = harness();
    await h.stream(streamBody(["[null,null,[]]"]));
    expect(h.events).toEqual([{ kind: "heartbeat" }]);
  });

  test("cases 4 and 5 are batch boundaries and carry no payload", async () => {
    const h = harness();
    await h.stream(streamBody(["[null,null,null,1]", "[null,null,null,null,1]"]));
    expect(h.events).toEqual([{ kind: "batch-open" }, { kind: "batch-close" }]);
  });

  test("cases 6 and 7 are surfaced by number with the slot untouched", async () => {
    const h = harness();
    await h.stream(streamBody(['[null,null,null,null,null,["x"]]', "[null,null,null,null,null,null,7]"]));
    expect(h.events).toEqual([
      { kind: "unhandled", blockCase: 6, raw: '["x"]' },
      { kind: "unhandled", blockCase: 7, raw: "7" },
    ]);
  });

  test("the gRPC-web status trailer is passed through raw", async () => {
    const h = harness();
    await h.stream(streamBody(["[null,null,[]]"], '[16,"UNAUTHENTICATED"]'));
    expect(h.events).toEqual([
      { kind: "heartbeat" },
      { kind: "status", raw: '[16,"UNAUTHENTICATED"]' },
    ]);
  });

  test("a block that is not an array is undecodable, not a throw", async () => {
    const h = harness();
    h.onFrame({ kind: "data", raw: '"not-a-block"' });
    await h.idle();
    const event = only(h.events, "undecodable");
    expect(event.stage).toBe("block");
    expect(event.cause.message).toBe("block is not an array");
  });

  test("a block that sets no oneof case is undecodable, not a throw", async () => {
    const h = harness();
    h.onFrame({ kind: "data", raw: "[null]" });
    await h.idle();
    expect(only(h.events, "undecodable").cause.message).toBe("block sets no oneof case");
  });
});

describe("correlation", () => {
  test("a response settles its pending request and resolves the caller", async () => {
    const h = harness();
    const pending = h.registry.register("req-1");
    await h.stream(
      streamBody([dataBlock(envelopeJson({ requestId: "req-1", action: RESPONSE_ACTION }))]),
    );

    const event = only(h.events, "response");
    expect(event.matched).toBe(true);
    await expect(pending).resolves.toEqual([event.envelope]);
    expect(h.registry.size).toBe(0);
  });

  test("a multi-block reply settles every block as matched and resolves once the final one lands", async () => {
    // RPCMessageData field 6 = final block, field 7 = 1-based index. The reader
    // here copies both off the wire, as the connect layer's does.
    const h = harness({
      readEnvelope: (raw: string): InboundEnvelope => {
        const envelope = pbliteParse(raw, TachyonEnvelopeSchema);
        const rpc = fromBinary(M_oAaSchema, envelope.message);
        return { requestId: rpc.f1, action: rpc.f4, payload: rpc.f5, finalBlock: rpc.f6, blockIndex: rpc.f7 };
      },
    });
    const pending = h.registry.register("req-1");
    const block = (i: number, final: boolean, byte: number): string =>
      dataBlock(
        envelopeJson({
          requestId: "req-1",
          action: RESPONSE_ACTION,
          payload: new Uint8Array([byte]),
          blockIndex: i,
          finalBlock: final,
        }),
      );
    await h.stream(streamBody([block(1, false, 0xa1), block(2, false, 0xa2), block(3, true, 0xa3)]));

    const responses = h.events.filter((e) => e.kind === "response");
    expect(responses.map((e) => e.kind === "response" && e.matched)).toEqual([true, true, true]);
    const blocks = await pending;
    expect(blocks.map((b) => b.payload[0])).toEqual([0xa1, 0xa2, 0xa3]);
    expect(h.registry.size).toBe(0);
  });

  test("the correlator receives the envelope whole, so a wider reader loses nothing", async () => {
    const settled: Array<{ id: string; value: InboundEnvelope }> = [];
    const events: Event[] = [];
    const dispatcher = createDispatcher<InboundEnvelope, Update>({
      ...codecs,
      correlator: {
        settle: (id, value) => {
          settled.push({ id, value });
          return true;
        },
      },
      emit: (event) => events.push(event),
    });
    dispatcher.onFrame({
      kind: "data",
      raw: dataBlock(envelopeJson({ requestId: "req-1", action: RESPONSE_ACTION })),
    });
    await dispatcher.idle();

    expect(settled).toHaveLength(1);
    expect(settled[0]?.id).toBe("req-1");
    expect(settled[0]?.value).toBe((events[0] as Extract<Event, { kind: "response" }>).envelope);
  });

  test("a response for an id nobody is waiting on is matched:false, not an error", async () => {
    const h = harness();
    await h.stream(
      streamBody([dataBlock(envelopeJson({ requestId: "never-sent", action: RESPONSE_ACTION }))]),
    );
    expect(only(h.events, "response").matched).toBe(false);
  });

  test("a redelivered response is matched:false the second time", async () => {
    // The relay redelivers unacknowledged events, so the second copy is expected traffic.
    const h = harness();
    void h.registry.register("req-1").then(() => {});
    const block = dataBlock(envelopeJson({ requestId: "req-1", action: RESPONSE_ACTION }));
    await h.stream(streamBody([block, block]));

    const responses = h.events.filter((e) => e.kind === "response");
    expect(responses.map((e) => e.matched)).toEqual([true, false]);
  });

  test("a push is never correlated, even when its routing id is a pending request id", async () => {
    // SUBSCRIBE goes out with requestId === sessionId, and pushes carry the session id in the
    // same slot. Settling here would hand a stranger's update to that caller.
    const h = harness();
    let resolved = false;
    void h.registry.register("sess-1").then(() => {
      resolved = true;
    });
    const payload = messagePushBytes({ id: "msg-1", conversationId: "c", type: 1 });
    await h.stream(
      streamBody([dataBlock(envelopeJson({ requestId: "sess-1", action: PUSH_ACTION, payload }))]),
    );

    expect(only(h.events, "push").update.case).toBe("message");
    expect(h.events.some((e) => e.kind === "response")).toBe(false);
    expect(resolved).toBe(false);
    expect(h.registry.size).toBe(1);
  });
});

describe("a decode failure does not kill the stream", () => {
  const goodBlock = (): string =>
    dataBlock(
      envelopeJson({
        requestId: "s",
        action: PUSH_ACTION,
        payload: messagePushBytes({ id: "msg-ok", conversationId: "c", type: 1 }),
      }),
    );

  test("a malformed envelope is reported and the next frame still dispatches", async () => {
    const h = harness();
    await h.stream(streamBody([dataBlock('"garbage"'), goodBlock()]));

    expect(h.events).toHaveLength(2);
    expect(only(h.events, "undecodable").stage).toBe("envelope");
    expect(only(h.events, "push").update.case).toBe("message");
  });

  test("a malformed update is reported and the next frame still dispatches", async () => {
    const h = harness();
    const notAnUpdate = new Uint8Array([0xff, 0xff, 0xff]); // no valid tag
    await h.stream(
      streamBody([
        dataBlock(envelopeJson({ requestId: "s", action: PUSH_ACTION, payload: notAnUpdate })),
        goodBlock(),
      ]),
    );

    expect(only(h.events, "undecodable").stage).toBe("update");
    expect(only(h.events, "push").update.case).toBe("message");
  });

  test("a malformed block is reported and the next frame still dispatches", async () => {
    const h = harness();
    await h.stream(streamBody(["[null,[1],[2]]", goodBlock()]));

    expect(only(h.events, "undecodable").stage).toBe("block");
    expect(only(h.events, "push").update.case).toBe("message");
  });

  test("the failure carries the frame it failed on, whatever the stage", async () => {
    const h = harness();
    const frame: RawFrame = { kind: "data", raw: dataBlock('"garbage"') };
    h.onFrame(frame);
    await h.idle();
    expect(only(h.events, "undecodable").frame).toBe(frame);
  });

  test("onFrame never throws, so the framer feeding it keeps its own state", async () => {
    // A throw here would propagate out of StreamFramer.push into the attempt, which classifies
    // any throw as retryable and tears down a healthy long poll.
    const h = harness();
    const framer = new StreamFramer(h.onFrame);
    expect(() => framer.push(streamBody([dataBlock('"garbage"'), goodBlock()]))).not.toThrow();
    expect(() => framer.end()).not.toThrow();
    await h.idle();
    expect(h.events.map((e) => e.kind)).toEqual(["undecodable", "push"]);
  });
});

describe("ordering and drain", () => {
  test("frames are emitted in arrival order even when the first decodes slowest", async () => {
    // A promise per frame would emit these backwards, silently, only under load.
    const delays = new Map<string, number>([["slow", 20], ["fast", 0]]);
    const h = harness({
      readEnvelope: async (raw: string): Promise<InboundEnvelope> => {
        const envelope = codecs.readEnvelope(raw);
        await new Promise((resolve) => setTimeout(resolve, delays.get(envelope.requestId) ?? 0));
        return envelope;
      },
    });
    h.onFrame({ kind: "data", raw: dataBlock(envelopeJson({ requestId: "slow", action: RESPONSE_ACTION })) });
    h.onFrame({ kind: "data", raw: dataBlock(envelopeJson({ requestId: "fast", action: RESPONSE_ACTION })) });
    await h.idle();

    const order = h.events.map((e) => (e.kind === "response" ? e.envelope.requestId : e.kind));
    expect(order).toEqual(["slow", "fast"]);
  });

  test("idle() resolves only after every frame handed over so far has been dispatched", async () => {
    const h = harness({
      readEnvelope: async (raw: string): Promise<InboundEnvelope> => {
        await new Promise((resolve) => setTimeout(resolve, 5));
        return codecs.readEnvelope(raw);
      },
    });
    h.onFrame({ kind: "data", raw: dataBlock(envelopeJson({ requestId: "a", action: RESPONSE_ACTION })) });
    h.onFrame({ kind: "data", raw: dataBlock(envelopeJson({ requestId: "b", action: RESPONSE_ACTION })) });
    expect(h.events).toHaveLength(0);
    await h.idle();
    expect(h.events).toHaveLength(2);
  });

  test("a sink that throws loses its own event and nothing else", async () => {
    const seen: string[] = [];
    const dispatcher = createDispatcher<InboundEnvelope, Update>({
      ...codecs,
      correlator: { settle: () => false },
      emit: (event) => {
        if (event.kind === "heartbeat") throw new Error("consumer bug");
        seen.push(event.kind);
      },
    });
    dispatcher.onFrame({ kind: "data", raw: "[null,null,[]]" });
    dispatcher.onFrame({ kind: "data", raw: dataBlock(envelopeJson({ requestId: "a", action: RESPONSE_ACTION })) });
    await dispatcher.idle();

    expect(seen).toEqual(["response"]);
  });
});
