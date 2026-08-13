// The domain types the read API returns.
//
// What these pin is the mapping, not the shapes: the shapes are the descriptor oracle's job. The reason
// each assertion exists is that a caller now relies on a NAME, and a name that silently starts describing
// a different field is worse than no name at all.

import { describe, expect, test } from "vitest";
import { create } from "@bufbuild/protobuf";
import { ConversationSchema } from "../src/protocol/gen/bugle_pb.js";
import { conversationKind, toConversationSummary } from "../src/api/types.js";
import { participantsOf } from "../src/api/reads.js";
import { CONVERSATION_TYPE_RCS, CONVERSATION_TYPE_SMS, reportsDelivery } from "../src/api/inbound.js";

/** A listing record. `f2` is a placeholder in the schema, so it is set through the message. */
const record = (fields: { id?: string; type?: number; participants?: string }) =>
  create(ConversationSchema, {
    conversationId: fields.id ?? "conv-1",
    type: fields.type ?? CONVERSATION_TYPE_SMS,
    ...(fields.participants !== undefined ? { f2: fields.participants } : {}),
  } as Parameters<typeof create<typeof ConversationSchema>>[1]);

describe("a conversation summary", () => {
  test("carries the two fields a surviving accessor names", () => {
    const summary = toConversationSummary(record({ id: "abc", type: CONVERSATION_TYPE_RCS }));
    expect(summary.conversationId).toBe("abc");
    expect(summary.type).toBe(CONVERSATION_TYPE_RCS);
    expect(summary.kind).toBe("rcs");
    // The type is what tells a caller whether waiting for a delivery receipt is futile.
    expect(reportsDelivery(summary.type)).toBe(true);
  });

  test("an unrecognised type reports `unknown` rather than being forced into a bucket", () => {
    // Google declares the field int32 and only two values have been observed, so the set is open. A third
    // value must not silently read as SMS or RCS — a caller switching on `kind` sees that it does not know.
    expect(toConversationSummary(record({ type: 7 })).kind).toBe("unknown");
    expect(toConversationSummary(record({ type: 7 })).type).toBe(7);
    expect(conversationKind(CONVERSATION_TYPE_SMS)).toBe("sms");
    expect(conversationKind(0)).toBe("unknown");
  });

  test("splits the comma-joined participant string", () => {
    expect(toConversationSummary(record({ participants: "Alice, Bob" })).participants).toEqual([
      "Alice",
      "Bob",
    ]);
  });

  test("a trailing comma does not produce an empty participant", () => {
    // The listing has been seen with one, and an empty string in this array would read as a nameless
    // participant rather than as an artefact of the format.
    expect(toConversationSummary(record({ participants: "Alice," })).participants).toEqual(["Alice"]);
    expect(toConversationSummary(record({ participants: " , " })).participants).toEqual([]);
  });

  test("a record with no participant field yields an empty list, not a crash", () => {
    expect(toConversationSummary(record({})).participants).toEqual([]);
  });

  test("the decoded message stays reachable", () => {
    // The ceiling this type would otherwise impose: thirty-four fields have no established name, and a
    // caller that needs one must still be able to reach it.
    const original = record({ id: "keep-me" });
    expect(toConversationSummary(original).raw).toBe(original);
  });
});

describe("a conversation's participant roster", () => {
  test("maps the named fields, with participantId as the message join key", () => {
    const conv = create(ConversationSchema, {
      conversationId: "c1",
      participants: [
        {
          id: { participantId: "p7", number: "+15550001111" },
          firstName: "Alice",
          fullName: "Alice Chen",
          formattedNumber: "+1 555-000-1111",
          isMe: false,
        },
        {
          id: { participantId: "p1" },
          isMe: true,
        },
      ],
    });
    const roster = participantsOf(conv);
    expect(roster).toHaveLength(2);
    expect(roster[0]).toEqual({
      participantId: "p7",
      number: "+15550001111",
      firstName: "Alice",
      fullName: "Alice Chen",
      formattedNumber: "+1 555-000-1111",
      isMe: false,
    });
    // An unsaved contact carries no names — every field still reads as a
    // string, so a renderer's fallback chain (fullName → formattedNumber →
    // id) needs no undefined-guards.
    expect(roster[1]).toEqual({
      participantId: "p1",
      number: "",
      firstName: "",
      fullName: "",
      formattedNumber: "",
      isMe: true,
    });
  });

  test("a record with no roster maps to an empty array, not a throw", () => {
    expect(participantsOf(create(ConversationSchema, { conversationId: "c2" }))).toEqual([]);
  });
});
