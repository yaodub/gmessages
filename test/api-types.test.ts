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

  test("the id falls back to the identity block when field 1 is absent, as the relay now sends it", () => {
    // Measured 2026-12-03: every record arrived without field 1 and with the id only at f31.f1. Before this
    // fallback every summary's id read "", and a caller keyed on it found nothing.
    const identityOnly = create(ConversationSchema, {
      type: CONVERSATION_TYPE_RCS,
      f31: { f1: "42", f2: { f1: "group-id" } },
    } as Parameters<typeof create<typeof ConversationSchema>>[1]);
    expect(toConversationSummary(identityOnly).conversationId).toBe("42");
    // Field 1 wins where both are present, so an older record reads exactly as before.
    const both = create(ConversationSchema, {
      conversationId: "from-field-1",
      f31: { f1: "from-identity" },
    } as Parameters<typeof create<typeof ConversationSchema>>[1]);
    expect(toConversationSummary(both).conversationId).toBe("from-field-1");
    expect(toConversationSummary(create(ConversationSchema, {})).conversationId).toBe("");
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

  test("field 2 is the NAME, verbatim; `participants` is that name split, which a group shows is wrong", () => {
    // Google's own model reads field 2 as `name`. A named group is one string with no commas in it, so
    // the split yields one "participant" — the compatibility field stays, the honest one is `name`.
    const group = toConversationSummary(record({ participants: "Weekend plans" }));
    expect(group.name).toBe("Weekend plans");
    expect(group.participants).toEqual(["Weekend plans"]);
    // Verbatim means untrimmed and unsplit.
    expect(toConversationSummary(record({ participants: " Alice, Bob " })).name).toBe(" Alice, Bob ");
    expect(toConversationSummary(record({})).name).toBe("");
  });

  test("a field-20 roster on the record is mapped the same way `participantsOf` maps it", () => {
    const conv = create(ConversationSchema, {
      conversationId: "c1",
      f2: "Alice Chen",
      participants: [
        { id: { participantId: "p7", number: "+15550001111" }, firstName: "Alice", fullName: "Alice Chen", formattedNumber: "+1 555-000-1111" },
        { id: { participantId: "p1" }, isMe: true },
      ],
    });
    const summary = toConversationSummary(conv);
    expect(summary.roster).toEqual(participantsOf(conv));
    expect(summary.roster.map((p) => p.participantId)).toEqual(["p7", "p1"]);
    // The roster does not feed `participants`, which stays the name split.
    expect(summary.participants).toEqual(["Alice Chen"]);
  });

  test("no roster on the record is an empty array, the usual listing case", () => {
    expect(toConversationSummary(record({})).roster).toEqual([]);
  });

  test("the group flag is field 10, as Google's model reads it, and defaults to false", () => {
    expect(toConversationSummary(create(ConversationSchema, { conversationId: "g", f10: true })).isGroup).toBe(true);
    expect(toConversationSummary(create(ConversationSchema, { conversationId: "g", f10: false })).isGroup).toBe(false);
    expect(toConversationSummary(record({})).isGroup).toBe(false);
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
