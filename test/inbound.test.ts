//. Decoding a push into an application-facing message, offline.

import { describe, expect, test } from "vitest";
import { create, toBinary, fromBinary } from "@bufbuild/protobuf";
import {
  MessageSchema,
  MessagePushSchema,
  M_BzaSchema,
  M_DBaSchema,
  M_HBaSchema,
  M_pBaSchema,
  M_oBaSchema,
  M_sBaSchema,
  ServerEventUnionSchema,
} from "../src/protocol/gen/bugle_pb.js";
import {
  CONVERSATION_TYPE_RCS,
  CONVERSATION_TYPE_SMS,
  OBSERVED_STATUS,
  SEEN_STATUS_CODES,
  STATUS_RCS_DELIVERED,
  STATUS_RCS_DISPLAYED,
  STATUS_SENDING,
  STATUS_SMS_COMPLETE,
  createMessageTracker,
  deliveryStateOf,
  describeMessage,
  reportsDelivery,
  isOwnMessage,
  messagesOf,
} from "../src/api/inbound.js";

const textPart = (text: string) =>
  create(M_sBaSchema, { value: { case: "f2", value: create(M_pBaSchema, { f1: text }) } });

function sample(overrides: Parameters<typeof create<typeof MessageSchema>>[1] = {}) {
  return create(MessageSchema, {
    f1: "90011",
    conversationId: "100",
    f9: "2",
    f5: 1785987929055000n,
    f10: [textPart("hello")],
    f4: create(M_BzaSchema, { f2: 5, f5: "Sending" }),
    ...overrides,
  });
}

describe("describeMessage", () => {
  test("names the fields an application actually needs", () => {
    const m = describeMessage(sample());
    expect(m).toMatchObject({
      messageId: "90011",
      conversationId: "100",
      participantId: "2",
      text: "hello",
      statusCode: 5,
      statusLabel: "Sending",
    });
    expect(m.timestampMicros).toBe(1785987929055000n);
  });

  test("the timestamp stays a bigint, so microsecond precision survives", () => {
    // Number(1785987929055000) is representable, but adding a rounding step to a value that arrives
    // exact is a loss for no gain, and it would only show up on comparisons.
    const m = describeMessage(sample());
    expect(typeof m.timestampMicros).toBe("bigint");
    expect(String(m.timestampMicros)).toBe("1785987929055000");
  });

  test("concatenates multiple text parts and ignores non-text ones", () => {
    const media = create(M_sBaSchema, {}); // no oneof case set
    expect(describeMessage(sample({ f10: [textPart("a"), media, textPart("b")] })).text).toBe("ab");
  });

  test("a media-only message reads as empty text rather than throwing", () => {
    expect(describeMessage(sample({ f10: [create(M_sBaSchema, {})] })).text).toBe("");
    expect(describeMessage(sample({ f10: [] })).text).toBe("");
  });

  test("surfaces reactions off field 19, the same M_DBa a reaction request sends", () => {
    const reacted = sample({
      f19: [create(M_HBaSchema, { f1: create(M_DBaSchema, { f1: "\u{1F44D}", type: 1 }) })],
    });
    expect(describeMessage(reacted).reactions).toEqual(["\u{1F44D}"]);
    expect(describeMessage(sample()).reactions).toEqual([]);
  });

  test("a missing status block reads as code 0 and a null label, not as a crash", () => {
    const m = describeMessage(sample({ f4: undefined }));
    expect(m.statusCode).toBe(0);
    expect(m.statusLabel).toBeNull();
  });

  test("an empty status label is null rather than an empty string", () => {
    // Absent and empty are indistinguishable in proto3, so both map to the same absent answer.
    expect(describeMessage(sample({ f4: create(M_BzaSchema, { f2: 1 }) })).statusLabel).toBeNull();
  });
});

describe("messagesOf", () => {
  test("decodes a batch out of a real serialised push", () => {
    // Round-tripped through the wire encoding rather than hand-built, so the oneof case name this
    // module keys on is the one protobuf-es actually produces.
    const push = create(ServerEventUnionSchema, {
      event: { case: "message", value: create(MessagePushSchema, { data: [sample(), sample({ f1: "2" })] }) },
    });
    const back = fromBinary(ServerEventUnionSchema, toBinary(ServerEventUnionSchema, push));
    const messages = messagesOf(back.event);
    expect(messages.map((m) => m.messageId)).toEqual(["90011", "2"]);
  });

  test("a push about something else yields nothing rather than an error", () => {
    const settings = create(ServerEventUnionSchema, { event: { case: "typing", value: new Uint8Array([1]) } });
    expect(messagesOf(settings.event)).toEqual([]);
    expect(messagesOf(create(ServerEventUnionSchema, {}).event)).toEqual([]);
  });
});

describe("isOwnMessage", () => {
  test("matches on the participant id, since the tmpId is never echoed", () => {
    const m = describeMessage(sample());
    expect(isOwnMessage(m, "2")).toBe(true);
    expect(isOwnMessage(m, "669")).toBe(false);
  });

  test("an unknown own-identity never claims a message, so it fails closed", () => {
    // Returning true for "" would make every inbound message look like this client’s own echo and an app would
    // silently drop real traffic.
    expect(isOwnMessage(describeMessage(sample({ f9: "" })), "")).toBe(false);
  });
});

describe("the observed status table", () => {
  test("lists only what was measured", () => {
    expect(OBSERVED_STATUS.get(5)).toBe("Sending");
    expect(OBSERVED_STATUS.get(1)).toBe("SMS");
    expect(OBSERVED_STATUS.size).toBe(2);
  });
});

describe("attachments", () => {
  const media = (over: Record<string, unknown> = {}) =>
    create(M_sBaSchema, {
      value: {
        case: "f3",
        value: create(M_oBaSchema, {
          f1: 1, f2: "media-abc", f4: "Attachment0", f5: 150091n,
          f11: new Uint8Array(32).fill(3), f14: "image/jpeg", ...over,
        }),
      },
    });

  test("surfaces everything downloadMedia needs, with the key from the wire", () => {
    const m = describeMessage(sample({ f10: [media()] }));
    expect(m.attachments).toHaveLength(1);
    expect(m.attachments[0]).toMatchObject({
      mediaId: "media-abc",
      mimeType: "image/jpeg",
      sizeBytes: 150091n,
      fileName: "Attachment0",
    });
    expect(m.attachments[0]!.key).toHaveLength(32);
    // A media-only message has no text, and that is not an error.
    expect(m.text).toBe("");
  });

  test("a text message has no attachments, and a media message no text", () => {
    expect(describeMessage(sample()).attachments).toEqual([]);
    expect(describeMessage(sample({ f10: [media()] })).text).toBe("");
  });

  test("text and media in one message are BOTH surfaced", () => {
    // The parts are a repeated field, so a message can carry either or both.
    const both = describeMessage(sample({ f10: [textPart("look"), media()] }));
    expect(both.text).toBe("look");
    expect(both.attachments).toHaveLength(1);
  });

  test("an absent key reads as empty rather than as a 32-byte zero key", () => {
    // Encryption is flag-gated: no key means the bytes are plaintext. A zero-filled key would look like a
    // real one to a caller and decrypt to garbage.
    const plain = describeMessage(sample({ f10: [media({ f11: new Uint8Array() })] }));
    expect(plain.attachments[0]!.key).toHaveLength(0);
  });

  test("the size is a bigint, matching the plaintext length the relay declares", () => {
    expect(typeof describeMessage(sample({ f10: [media()] })).attachments[0]!.sizeBytes).toBe("bigint");
  });
});

describe("delivery semantics", () => {
  test("the SMS ceiling is explicit: accepted is terminal, not a stage on the way to delivered", () => {
    // The measurement behind this: across six SMS threads, status 1 appears and 2 and 11 never do. An app
    // waiting for delivery on SMS waits forever, so the API has to be able to say that.
    expect(deliveryStateOf(STATUS_SMS_COMPLETE, CONVERSATION_TYPE_SMS)).toBe("accepted");
    expect(reportsDelivery(CONVERSATION_TYPE_SMS)).toBe(false);
  });

  test("RCS reports delivery and read, and SMS reports neither", () => {
    expect(deliveryStateOf(STATUS_RCS_DELIVERED)).toBe("delivered");
    expect(deliveryStateOf(STATUS_RCS_DISPLAYED)).toBe("read");
    expect(reportsDelivery(CONVERSATION_TYPE_RCS)).toBe(true);
  });

  test("conversationType is honoured: an RCS delivery code on an SMS thread caps at accepted", () => {
    // The body used to ignore its `conversationType` argument entirely, so a delivered/read code on an
    // SMS thread reported delivery the thread can never actually signal. Known-SMS now caps at accepted.
    expect(deliveryStateOf(STATUS_RCS_DELIVERED, CONVERSATION_TYPE_SMS)).toBe("accepted");
    expect(deliveryStateOf(STATUS_RCS_DISPLAYED, CONVERSATION_TYPE_SMS)).toBe("accepted");
    // Unknown type leaves the raw reading rather than guessing SMS and hiding a real RCS delivery.
    expect(deliveryStateOf(STATUS_RCS_DELIVERED)).toBe("delivered");
    expect(deliveryStateOf(STATUS_RCS_DELIVERED, CONVERSATION_TYPE_RCS)).toBe("delivered");
  });

  test("sending is distinguished from accepted", () => {
    expect(deliveryStateOf(STATUS_SENDING)).toBe("sending");
    expect(deliveryStateOf(STATUS_SENDING)).not.toBe(deliveryStateOf(STATUS_SMS_COMPLETE));
  });

  test("an unmeasured code is 'unknown', never optimistically 'delivered'", () => {
    // 206 and 229 were seen once each and mean nothing yet. Guessing them as success would report a
    // delivery that may not have happened, which is the one wrong answer that matters here.
    for (const code of [0, 6, 206, 229, 300, 999]) {
      expect(deliveryStateOf(code), String(code)).toBe("unknown");
    }
  });

  test("the newly seen codes are recorded rather than dropped", () => {
    for (const code of [206, 229]) expect(SEEN_STATUS_CODES.has(code), String(code)).toBe(true);
  });

  test("the two labelled codes still come from the relay, not from us", () => {
    // OBSERVED_STATUS holds only what the relay itself labelled. The delivery constants are a separate,
    // measured claim and must not have quietly grown labels.
    expect(OBSERVED_STATUS.size).toBe(2);
    expect(OBSERVED_STATUS.has(STATUS_RCS_DELIVERED)).toBe(false);
  });
});

describe("createMessageTracker", () => {
  // One InboundMessage by id + status code, through the real decode path.
  const at = (id: string, code: number) =>
    describeMessage(sample({ f1: id, f4: create(M_BzaSchema, { f2: code }) }));

  test("the captured triple-push [sending, sending, accepted] collapses to [message, null, delivery]", () => {
    // This is the exact sequence observed live for a send: id 19570 pushed three times, two of them the
    // same status. The consumer should react ONCE and see one status move.
    const track = createMessageTracker();
    expect(track(at("A", STATUS_SENDING))).toMatchObject({ type: "message" });
    expect(track(at("A", STATUS_SENDING))).toBeNull();
    expect(track(at("A", STATUS_SMS_COMPLETE))).toMatchObject({
      type: "delivery",
      previous: "sending",
      current: "accepted",
    });
  });

  test("first sighting is `message` even when the status is already advanced (replayed history)", () => {
    const track = createMessageTracker();
    // A message the tracker meets for the first time at `accepted` (e.g. a subscribe replay) is still new.
    expect(track(at("B", STATUS_SMS_COMPLETE))).toMatchObject({ type: "message" });
    expect(track(at("B", STATUS_SMS_COMPLETE))).toBeNull();
  });

  test("independent message ids are tracked separately and interleave", () => {
    const track = createMessageTracker();
    expect(track(at("A", STATUS_SENDING))?.type).toBe("message");
    expect(track(at("B", STATUS_SENDING))?.type).toBe("message");
    expect(track(at("A", STATUS_SMS_COMPLETE))?.type).toBe("delivery");
    expect(track(at("B", STATUS_RCS_DISPLAYED))?.type).toBe("delivery");
  });

  test("a delivery event names both ends of the move", () => {
    const track = createMessageTracker();
    track(at("A", STATUS_SMS_COMPLETE)); // first sighting: message
    expect(track(at("A", STATUS_RCS_DISPLAYED))).toMatchObject({
      type: "delivery",
      previous: "accepted",
      current: "read",
    });
  });

  test("an exact repeat after a status move is still dropped", () => {
    const track = createMessageTracker();
    expect(track(at("A", STATUS_SENDING))?.type).toBe("message");
    expect(track(at("A", STATUS_SMS_COMPLETE))?.type).toBe("delivery");
    expect(track(at("A", STATUS_SMS_COMPLETE))).toBeNull();
  });

  test("the id memory is bounded: an evicted id re-reads as a fresh message", () => {
    const track = createMessageTracker({ maxIds: 2 });
    expect(track(at("A", STATUS_SENDING))?.type).toBe("message"); // seen: A
    expect(track(at("B", STATUS_SENDING))?.type).toBe("message"); // seen: A, B
    expect(track(at("C", STATUS_SENDING))?.type).toBe("message"); // seen: B, C  (A evicted)
    // B is still remembered — an unchanged re-push drops.
    expect(track(at("B", STATUS_SENDING))).toBeNull();
    // A was evicted, so it is new again rather than a duplicate.
    expect(track(at("A", STATUS_SENDING))).toMatchObject({ type: "message" });
  });
});
