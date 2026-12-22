// Decoding a push into an application-facing message, offline.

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
  M_oBa_f15Schema,
  M_sBaSchema,
  ServerEventUnionSchema,
} from "../src/protocol/gen/bugle_pb.js";
import {
  CONVERSATION_TYPE_RCS,
  CONVERSATION_TYPE_SMS,
  FAILURE_REASON_CODES,
  OBSERVED_STATUS,
  SEEN_STATUS_CODES,
  STATUS_DELETED,
  STATUS_FAILED_CODES,
  STATUS_INBOUND,
  STATUS_PENDING_CODES,
  STATUS_RCS_DELIVERED,
  STATUS_RCS_DISPLAYED,
  STATUS_SENDING,
  STATUS_SENT_CODES,
  STATUS_SMS_COMPLETE,
  SYSTEM_STATUS_CODES,
  createMessageTracker,
  deliveryStateOf,
  describeMessage,
  directionOf,
  failureReasonOf,
  isRenderable,
  isSystemRow,
  mmsDownloadStateOf,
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

  test("ids fall back to the nested blocks when field 1 and field 7 are empty, as the relay now sends them", () => {
    // Google's 20261201 client takes a message's id from f24.f1 when f1 is empty, and its conversation
    // from the identity block at f23. Without this, every message id reads "" and every message-keyed
    // write (delete, react, full-size media) and the tracker's dedupe break.
    const nested = describeMessage(
      sample({ f1: "", conversationId: "", f24: { f1: "4711", f2: "rcs-id" }, f23: { f1: "42" } }),
    );
    expect(nested.messageId).toBe("4711");
    expect(nested.conversationId).toBe("42");
    // Field 1 and field 7 win where present, so an older record reads exactly as before.
    const both = describeMessage(sample({ f24: { f1: "nested" }, f23: { f1: "nested-conv" } }));
    expect(both.messageId).toBe("90011");
    expect(both.conversationId).toBe("100");
    // f24.f2 is a different id (Google's display id for RCS); it is not the request id.
    expect(describeMessage(sample({ f1: "", f24: { f2: "only-f2" } })).messageId).toBe("");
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

  test("the preview tier is surfaced: inline bytes (7), thumbnail id and key (9, 12), duration (13)", () => {
    const preview = new Uint8Array([0xff, 0xd8, 0xff]);
    const thumbKey = new Uint8Array(32).fill(9);
    const a = describeMessage(
      sample({ f10: [media({ f7: preview, f9: "thumb-1", f12: thumbKey, f13: 4200n })] }),
    ).attachments[0]!;
    expect(a.previewBytes).toEqual(preview);
    expect(a.thumbnailMediaId).toBe("thumb-1");
    expect(a.thumbnailKey).toEqual(thumbKey);
    expect(a.duration).toBe(4200n);
    // Each field is read from its own number: the full-size id and key are untouched.
    expect(a.mediaId).toBe("media-abc");
    expect(a.key).toHaveLength(32);
  });

  test("an unresolved attachment can still carry a preview, and the tier defaults to empty", () => {
    const unresolved = describeMessage(
      sample({ f10: [media({ f2: "", f11: new Uint8Array(), f7: new Uint8Array([1]) })] }),
    ).attachments[0]!;
    expect(unresolved.mediaId).toBe("");
    expect(unresolved.previewBytes).toEqual(new Uint8Array([1]));
    const bare = describeMessage(sample({ f10: [media()] })).attachments[0]!;
    expect(bare.previewBytes).toHaveLength(0);
    expect(bare.thumbnailMediaId).toBe("");
    expect(bare.thumbnailKey).toHaveLength(0);
    expect(bare.thumbnailMimeType).toBe("image/jpeg");
    expect(bare.duration).toBe(0n);
  });

  test("a video's thumbnail block (field 15) wins over 9/12, and names its own MIME type", () => {
    // The 2026-09-18 reader: `f15.f15 || f9`, `f15.f16 || f12`, `f15.f17 ?? "image/jpeg"`.
    const blockKey = new Uint8Array(32).fill(7);
    const video = describeMessage(
      sample({
        f10: [
          media({
            f14: "video/mp4",
            f9: "legacy-thumb",
            f12: new Uint8Array(32).fill(1),
            f15: create(M_oBa_f15Schema, { f15: "block-thumb", f16: blockKey, f17: "image/webp" }),
          }),
        ],
      }),
    ).attachments[0]!;
    expect(video.thumbnailMediaId).toBe("block-thumb");
    expect(video.thumbnailKey).toEqual(blockKey);
    expect(video.thumbnailMimeType).toBe("image/webp");
  });

  test("an empty thumbnail block falls through to 9/12, exactly as Google's `||` does", () => {
    const legacyKey = new Uint8Array(32).fill(1);
    const a = describeMessage(
      sample({
        f10: [media({ f9: "legacy-thumb", f12: legacyKey, f15: create(M_oBa_f15Schema, {}) })],
      }),
    ).attachments[0]!;
    expect(a.thumbnailMediaId).toBe("legacy-thumb");
    expect(a.thumbnailKey).toEqual(legacyKey);
    expect(a.thumbnailMimeType).toBe("image/jpeg");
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
    // delivery that may not have happened, which is the one wrong answer that matters here. 14 has an
    // arm of its own in Google's table that nothing labels, so it stays unknown too.
    for (const code of [0, 14, 206, 229, 300, 999]) {
      expect(deliveryStateOf(code), String(code)).toBe("unknown");
    }
  });

  test("Google's groupings: every pending, sent and failed code lands in its class", () => {
    // The arms of Google's own status switch, verbatim. 6 used to read as unknown; it is in flight.
    expect([...STATUS_PENDING_CODES].sort((a, b) => a - b)).toEqual([3, 4, 5, 6, 7, 10]);
    expect([...STATUS_SENT_CODES].sort((a, b) => a - b)).toEqual([1, 15]);
    expect([...STATUS_FAILED_CODES].sort((a, b) => a - b)).toEqual([8, 9, 12, 13, 19, 21, 22, 24, 27, 114]);
    for (const code of STATUS_PENDING_CODES) expect(deliveryStateOf(code), String(code)).toBe("sending");
    for (const code of STATUS_SENT_CODES) expect(deliveryStateOf(code), String(code)).toBe("accepted");
    for (const code of STATUS_FAILED_CODES) expect(deliveryStateOf(code), String(code)).toBe("failed");
    // The three classes are disjoint from each other and from delivered/read.
    for (const code of STATUS_PENDING_CODES) expect(STATUS_SENT_CODES.has(code) || STATUS_FAILED_CODES.has(code)).toBe(false);
    expect(STATUS_FAILED_CODES.has(STATUS_RCS_DELIVERED)).toBe(false);
    expect(STATUS_FAILED_CODES.has(STATUS_RCS_DISPLAYED)).toBe(false);
  });

  test("a failure is terminal on SMS and RCS alike; the SMS cap only touches delivered/read", () => {
    expect(deliveryStateOf(8, CONVERSATION_TYPE_SMS)).toBe("failed");
    expect(deliveryStateOf(8, CONVERSATION_TYPE_RCS)).toBe("failed");
    // 114 is a failure by Google's table even though its NUMBER sits in the incoming range.
    expect(deliveryStateOf(114)).toBe("failed");
    expect(directionOf(114)).toBe("incoming");
  });

  test("failure reasons are Google's numeric indices, and only for codes it gives one", () => {
    expect(failureReasonOf(9)).toBe(0);
    expect(failureReasonOf(21)).toBe(10);
    expect(failureReasonOf(114)).toBe(7);
    // 8 is failed but has no arm in the reason switch; a non-failure has none either.
    expect(failureReasonOf(8)).toBeNull();
    expect(failureReasonOf(STATUS_SENDING)).toBeNull();
    expect(FAILURE_REASON_CODES.size).toBe(9);
    for (const code of FAILURE_REASON_CODES.keys()) expect(STATUS_FAILED_CODES.has(code), String(code)).toBe(true);
  });
});

describe("direction", () => {
  test("outgoing is [1, 100), the range Google's client derives its flag from", () => {
    for (const code of [1, 2, 5, 11, 15, 99]) expect(directionOf(code), String(code)).toBe("outgoing");
    expect(directionOf(0)).toBe("unknown");
  });

  test("incoming is the whole 1xx range, not just 100", () => {
    // An equality test against STATUS_INBOUND drops an inbound MMS in any other 1xx state.
    expect(directionOf(STATUS_INBOUND)).toBe("incoming");
    for (const code of [101, 105, 114, 150, 199]) expect(directionOf(code), String(code)).toBe("incoming");
    expect(directionOf(200)).not.toBe("incoming");
  });

  test("system rows are exactly Google's list; other 2xx and 300 are unknown", () => {
    for (const code of SYSTEM_STATUS_CODES) expect(directionOf(code), String(code)).toBe("system");
    // 200-211 and 217, plus the ten the 2026-12-18 build added to the same switch.
    expect([...SYSTEM_STATUS_CODES].sort((a, b) => a - b)).toEqual([
      200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 217,
      255, 256, 257, 258, 262, 263, 266, 267, 269, 270,
    ]);
    // 229 was seen live and is not in Google's list; 212-216, 259-261, 264, 265 and 268 are gaps in it.
    for (const code of [212, 216, 229, 254, 259, 260, 261, 264, 265, 268, 271, STATUS_DELETED, 999]) {
      expect(directionOf(code), String(code)).toBe("unknown");
    }
  });
});

describe("MMS download classes", () => {
  test("the three arms of Google's switch, named by its own class number", () => {
    for (const code of [102, 103, 104, 105]) expect(mmsDownloadStateOf(code), String(code)).toBe("class-9");
    for (const code of [101, 106, 110, 115]) expect(mmsDownloadStateOf(code), String(code)).toBe("class-10");
    for (const code of [107, 111, 112]) expect(mmsDownloadStateOf(code), String(code)).toBe("class-11");
  });

  test("anything outside those arms is null, including plain received and the gaps", () => {
    for (const code of [STATUS_INBOUND, 108, 109, 113, 114, 116, 5, 0]) {
      expect(mmsDownloadStateOf(code), String(code)).toBeNull();
    }
  });
});

describe("system rows", () => {
  const withStatus = (code: number) => sample({ f4: create(M_BzaSchema, { f2: code }) });

  test("a 2xx status in Google's list marks the row; field 16 marks it regardless of status", () => {
    expect(isSystemRow(withStatus(206))).toBe(true);
    expect(isSystemRow(withStatus(217))).toBe(true);
    expect(isSystemRow(sample({ f16: true }))).toBe(true); // status 5 + field 16
    expect(isSystemRow(withStatus(229))).toBe(false); // seen live, not in the list
    // The ten codes the 2026-12-18 build added, and the gaps between them.
    for (const code of [255, 256, 257, 258, 262, 263, 266, 267, 269, 270]) {
      expect(isSystemRow(withStatus(code)), String(code)).toBe(true);
      expect(describeMessage(withStatus(code)).isSystemRow, String(code)).toBe(true);
    }
    for (const code of [254, 259, 264, 268, 271]) expect(isSystemRow(withStatus(code)), String(code)).toBe(false);
    expect(isSystemRow(sample())).toBe(false);
    expect(isSystemRow(sample({ f4: undefined }))).toBe(false);
  });

  test("the answer rides on InboundMessage, and messagesOf still yields the row", () => {
    expect(describeMessage(withStatus(200)).isSystemRow).toBe(true);
    expect(describeMessage(sample()).isSystemRow).toBe(false);
    const push = create(ServerEventUnionSchema, {
      event: { case: "message", value: create(MessagePushSchema, { data: [withStatus(200), sample()] }) },
    });
    expect(messagesOf(push.event)).toHaveLength(2);
  });
});

describe("the not-ready filter", () => {
  const emptyPart = () => create(M_sBaSchema, {}); // no oneof case: an MMS still downloading
  const status = (code: number) => create(M_BzaSchema, { f2: code });

  test("a message whose every part has content renders", () => {
    expect(isRenderable(sample())).toBe(true);
    expect(describeMessage(sample()).isRenderable).toBe(true);
  });

  test("a part without content, or no parts at all, is not ready", () => {
    expect(isRenderable(sample({ f10: [emptyPart()] }))).toBe(false);
    expect(isRenderable(sample({ f10: [textPart("a"), emptyPart()] }))).toBe(false);
    expect(isRenderable(sample({ f10: [] }))).toBe(false);
    expect(describeMessage(sample({ f10: [emptyPart()] })).isRenderable).toBe(false);
  });

  test("deleted (300) always passes, whatever the parts", () => {
    expect(isRenderable(sample({ f10: [], f4: status(STATUS_DELETED) }))).toBe(true);
  });

  test("type 3 passes unless the status is 105, the one MMS code the predicate singles out", () => {
    expect(isRenderable(sample({ type: 3, f10: [], f4: status(STATUS_INBOUND) }))).toBe(true);
    expect(isRenderable(sample({ type: 3, f10: [], f4: status(105) }))).toBe(false);
    // With content, 105 on type 3 still passes by the third test.
    expect(isRenderable(sample({ type: 3, f4: status(105) }))).toBe(true);
    // Another type with no content and a non-105 status does not get the type-3 pass.
    expect(isRenderable(sample({ type: 2, f10: [], f4: status(STATUS_INBOUND) }))).toBe(false);
  });

  test("the message type is surfaced raw", () => {
    expect(describeMessage(sample({ type: 3 })).messageType).toBe(3);
    expect(describeMessage(sample()).messageType).toBe(0);
  });
});

describe("the seen-code record", () => {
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

  describe("same-status re-pushes with new content are updates, not duplicates", () => {
    const mediaPart = (id: string) =>
      create(M_sBaSchema, {
        value: { case: "f3", value: create(M_oBaSchema, { f1: 1, f2: id, f4: "a.jpg", f14: "image/jpeg" }) },
      });
    const inbound = (over: Parameters<typeof sample>[0] = {}) =>
      describeMessage(sample({ f1: "M", f4: create(M_BzaSchema, { f2: STATUS_INBOUND }), ...over }));

    test("a media id appearing on a re-push is an `update` carrying the previous sighting", () => {
      // The resolution case: the first push has the part with no id; action 36 (or the phone) fills it in.
      const track = createMessageTracker();
      expect(track(inbound({ f10: [mediaPart("")] }))?.type).toBe("message");
      const event = track(inbound({ f10: [mediaPart("media-1")] }));
      expect(event).toMatchObject({ type: "update" });
      if (event?.type !== "update") throw new Error("expected update");
      expect(event.previous.attachments[0]!.mediaId).toBe("");
      expect(event.message.attachments[0]!.mediaId).toBe("media-1");
      // And the exact same content again is once more a duplicate.
      expect(track(inbound({ f10: [mediaPart("media-1")] }))).toBeNull();
    });

    test("a reaction added, or the text edited, is an `update` too", () => {
      const track = createMessageTracker();
      expect(track(inbound())?.type).toBe("message");
      const reacted = inbound({
        f19: [create(M_HBaSchema, { f1: create(M_DBaSchema, { f1: "\u{1F44D}", type: 1 }) })],
      });
      expect(track(reacted)?.type).toBe("update");
      expect(track(reacted)).toBeNull();
      expect(track(inbound({ f10: [textPart("hello, edited")] }))?.type).toBe("update");
    });

    test("a status move wins over a content change on the same push", () => {
      // Google's client would render both; here the delivery event is the one emitted, and the message
      // it carries has the new content, so nothing is lost — it is just not reported twice.
      const track = createMessageTracker();
      track(describeMessage(sample({ f1: "S", f10: [mediaPart("")] })));
      const event = track(
        describeMessage(sample({ f1: "S", f4: create(M_BzaSchema, { f2: STATUS_SMS_COMPLETE }), f10: [mediaPart("m")] })),
      );
      expect(event?.type).toBe("delivery");
      expect(event?.message.attachments[0]!.mediaId).toBe("m");
    });

    test("an update keeps the id in the bounded memory without re-inserting it", () => {
      const track = createMessageTracker({ maxIds: 2 });
      track(describeMessage(sample({ f1: "A" }))); // seen: A
      track(describeMessage(sample({ f1: "B" }))); // seen: A, B
      expect(track(describeMessage(sample({ f1: "A", f10: [textPart("edited")] })))?.type).toBe("update");
      track(describeMessage(sample({ f1: "C" }))); // seen: B, C — A, updated but still oldest, is evicted
      expect(track(describeMessage(sample({ f1: "A", f10: [textPart("edited")] })))?.type).toBe("message");
    });
  });
});
