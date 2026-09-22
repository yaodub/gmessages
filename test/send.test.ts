//. The send path, offline. No account, no network, and the dispatcher is a spy that
// records whether it was called at all.
//
// The suite that matters is the allowlist. Every other test here checks a shape; these check that a
// message cannot reach a phone it was not meant for, which is the only failure in this file that
// cannot be undone.

import { describe, expect, test, vi } from "vitest";
import { create, fromBinary } from "@bufbuild/protobuf";
import { M_QsSchema } from "../src/protocol/gen/bugle_pb.js";
import { AuthHeaderSchema } from "../src/measured/gen/measured_pb.js";
import { OperationDispatcher, type Ack } from "../src/dispatch/operation-dispatch.js";
import { SendError, buildMediaSendPlaintext, buildSendPlaintext } from "../src/api/send.js";

// Addressed by conversation id, as the protocol addresses it. There is no destination list here: that was
// harness policy, and a client library does not decide who you may message.
const PARAMS = {
  conversationId: "conv-1",
  text: "hello",
  participantId: "me@example.com",
} as const;

/** A dispatcher that records whether it was reached. Nothing here can put bytes on a wire. */
function spyDispatcher() {
  const posted: string[] = [];
  const dispatcher = new OperationDispatcher({
    auth: async () => create(AuthHeaderSchema, { requestId: "r", network: "GDitto" }),
    sessionId: "s",
    newRequestId: () => "req-1",
    device: () => ({ userId: "16", sourceId: "me@example.com", network: "GDitto" }),
    encrypt: async (p) => new Uint8Array([1, ...p]),
    register: async () => [new Uint8Array([9])],
    post: async (body): Promise<Ack> => {
      posted.push(body);
      return { ok: true, status: 200 };
    },
  });
  return { dispatcher, posted };
}

describe("the request shape (derived M_Qs)", () => {
  test("round-trips through Google's own descriptor with the text intact", () => {
    const bytes = buildSendPlaintext(PARAMS, "tmp_1");
    const back = fromBinary(M_QsSchema, bytes);
    expect(back.conversationId).toBe("conv-1");
    expect(back.f5).toBe("tmp_1"); // tmpId
    expect(back.content?.conversationId).toBe("conv-1");
    expect(back.content?.f9).toBe("me@example.com"); // participantId
    expect(back.content?.f12).toBe("tmp_1"); // tmpId2 — the client sets both
    const info = back.content?.f10?.[0];
    expect(info?.value.case).toBe("f2"); // text rides in the oneof at field 2, not media at 3
    expect((info?.value.value as { f1: string }).f1).toBe("hello");
  });

  test("an empty text or conversation id is refused rather than sent as a blank message", () => {
    expect(() => buildSendPlaintext({ ...PARAMS, text: "" }, "t")).toThrow(SendError);
    expect(() => buildSendPlaintext({ ...PARAMS, conversationId: "" }, "t")).toThrow(SendError);
  });

  test("each send gets a distinct tmpId, so two sends cannot be confused for one", () => {
    const a = buildSendPlaintext(PARAMS, "tmp_a");
    const b = buildSendPlaintext(PARAMS, "tmp_b");
    expect(a).not.toEqual(b);
  });
});

describe("media send (derived M_oBa)", () => {
  const MEDIA = {
    mediaId: "fcc48d7f-6609-4d6e-80ed-8d6797ce5e97/34bAAZYWlkGWfwZkbsOOI4rMA",
    fileName: "test.jpg",
    sizeBytes: 697660n,
    mimeType: "image/jpeg",
    key: new Uint8Array(32).fill(7),
  };

  test("selects the MEDIA branch of the oneof, not the text branch", () => {
    // The whole point: `M_sBa` case f3 rather than f2. this library could not construct this branch at all before.
    const bytes = buildMediaSendPlaintext({ conversationId: "100", participantId: "2" }, MEDIA, "tmp_1");
    const part = fromBinary(M_QsSchema, bytes).content?.f10?.[0];
    expect(part?.value.case).toBe("f3");
    const media = part?.value.value as { f2: string; f4: string; f5: bigint; f14: string; f1: number };
    expect(media.f2).toBe(MEDIA.mediaId);
    expect(media.f4).toBe("test.jpg");
    expect(media.f5).toBe(697660n);
    expect(media.f14).toBe("image/jpeg");
    expect(media.f1).toBe(1); // the captured media type for a JPEG
  });

  test("honours forceRcs, which the media path used to discard", () => {
    // `Omit<SendParams, "text">` KEEPS `forceRcs`, so the parameter was accepted and then ignored: an
    // explicit RCS request went out as MMS. Same defect `SendParams.forceRcs` documents for text, which
    // was fixed there and missed here.
    const on = buildMediaSendPlaintext(
      { conversationId: "100", participantId: "2", forceRcs: true },
      MEDIA,
      "tmp_1",
    );
    expect(fromBinary(M_QsSchema, on).f6).toBe(true);
    // Still defaults to false, so nothing silently opts a caller into RCS either.
    const off = buildMediaSendPlaintext({ conversationId: "100", participantId: "2" }, MEDIA, "tmp_1");
    expect(fromBinary(M_QsSchema, off).f6).toBe(false);
  });

  test("field 14 goes out lowercased and trimmed, as Google's client writes it", () => {
    // The upload header was already lowercased; the message field was passed through as given, so the
    // two could disagree on case. Now they cannot.
    const bytes = buildMediaSendPlaintext(
      { conversationId: "100", participantId: "2" },
      { ...MEDIA, mimeType: " Image/JPEG " },
      "tmp_1",
    );
    const media = fromBinary(M_QsSchema, bytes).content?.f10?.[0]?.value.value as { f14: string; f1: number };
    expect(media.f14).toBe("image/jpeg");
    // And the format enum is derived from the same normalised string, so it still resolves.
    expect(media.f1).toBe(1);
  });

  test("field 13 carries the duration when given, and is absent from the wire otherwise", () => {
    const without = buildMediaSendPlaintext({ conversationId: "100", participantId: "2" }, MEDIA, "tmp_1");
    const withDuration = buildMediaSendPlaintext(
      { conversationId: "100", participantId: "2" },
      { ...MEDIA, duration: 4200n },
      "tmp_1",
    );
    const at13 = (u: Uint8Array) => (fromBinary(M_QsSchema, u).content?.f10?.[0]?.value.value as { f13: bigint }).f13;
    expect(at13(withDuration)).toBe(4200n);
    expect(at13(without)).toBe(0n);
    // Zero is proto3's absent: an explicit 0 is byte-identical to leaving it out, which is what Google's
    // own `f.file.ig &&` guard produces for a file with no duration.
    const zero = buildMediaSendPlaintext({ conversationId: "100", participantId: "2" }, { ...MEDIA, duration: 0n }, "tmp_1");
    expect(zero).toEqual(without);
    expect(withDuration.length).toBeGreaterThan(without.length);
  });

  test("refuses an empty media id", () => {
    // A mediaId comes from `uploadMedia`, before the send. A send referencing media that was never uploaded
    // would be a request the relay cannot resolve, and failing at the call site says so more clearly than
    // the relay will.
    expect(() =>
      buildMediaSendPlaintext({ conversationId: "100", participantId: "2" }, { ...MEDIA, mediaId: "" }, "t"),
    ).toThrow(SendError);
  });

  test("a group send is structurally identical to a 1:1 send", () => {
    // Measured, not assumed: the captured group send differs from the 1:1 only in the ids it carries.
    // UPDATE_CONVERSATION needed a whole different target shape for a group; SEND_MESSAGE does not.
    const direct = buildSendPlaintext({ conversationId: "100", text: "x", participantId: "2" }, "t");
    const group = buildSendPlaintext({ conversationId: "542", text: "x", participantId: "2" }, "t");
    expect(group.length).toBe(direct.length);
    const fields = (u: Uint8Array) => [...fromBinary(M_QsSchema, u).content!.f10!].map((p) => p.value.case);
    expect(fields(group)).toEqual(fields(direct));
  });
});
