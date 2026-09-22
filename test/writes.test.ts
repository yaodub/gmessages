//, 033. Reactions, mark-read, typing and conversation actions, offline. The dispatcher is a
// spy that records whether it was reached, so nothing here can put bytes on a wire.

import { describe, expect, test } from "vitest";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  Action15ResponseSchema,
  Action3ResponseSchema,
  M_FDaSchema,
  M_gEaSchema,
  M_oEaSchema,
  M_uEaSchema,
  M_WzaSchema,
  M_zEaSchema,
} from "../src/protocol/gen/bugle_pb.js";
import { AuthHeaderSchema, NotifyActivityRequestSchema } from "../src/measured/gen/measured_pb.js";
import { OperationDispatcher, type Ack } from "../src/dispatch/operation-dispatch.js";
import { REACTIONS, REACTION_WIRE_CODE_UNLISTED, reactionWireCode } from "../src/protocol/reactions.js";
import { OPERATIONS } from "../src/protocol/operations.js";
import {
  buildActivityPlaintext,
  buildDeletePlaintext,
  buildFullSizeMediaPlaintext,
  deleteMessage,
  notifyActivity,
  parseDeleteReply,
} from "../src/api/writes-measured.js";
import {
  ACCEPTED_BUT_NO_EFFECT,
  CONVERSATION_ARCHIVE,
  CONVERSATION_BLOCK,
  CONVERSATION_UNBLOCK,
  CONVERSATION_MARK_UNREAD,
  CONVERSATION_UNARCHIVE,
  DELIBERATELY_UNIMPLEMENTED,
  REACTABLE_EMOJI,
  REACTION_ADD,
  REACTION_REMOVE,
  SEND_STATUS_SUCCESS,
  UNDERIVED_WRITES,
  WriteError,
  buildConversationActionPlaintext,
  buildMarkReadPlaintext,
  buildReactionPlaintext,
  buildTypingPlaintext,
  markRead,
  parseConversationUpdateReply,
  parseReactionReply,
  parseSendReply,
  sendReaction,
  updateConversation,
} from "../src/api/writes.js";

function spyDispatcher(reply: Uint8Array = new Uint8Array([0x08, 0x01])) {
  const posted: string[] = [];
  const registered: string[] = [];
  const dispatcher = new OperationDispatcher({
    auth: async () => create(AuthHeaderSchema, { requestId: "r", network: "GDitto" }),
    sessionId: "s",
    newRequestId: () => "req-1",
    device: () => ({ userId: "16", sourceId: "me", network: "GDitto" }),
    encrypt: async (p) => new Uint8Array([1, ...p]),
    register: async (id) => {
      registered.push(id);
      return [reply];
    },
    post: async (body): Promise<Ack> => {
      posted.push(body);
      return { ok: true, status: 200 };
    },
  });
  return { dispatcher, posted, registered };
}


/** protobuf field header + length + payload, derived so a changed constant cannot desync the expectation. */
const h = (v: string) => Buffer.from(v, "utf8").toString("hex");
const ln = (v: string) => v.length.toString(16).padStart(2, "0");
const strField = (fieldTag: string, v: string) => fieldTag + ln(v) + h(v);

describe("reactions (derived M_gEa)", () => {
  test("round-trips through Google's own descriptor with the emoji and its code", () => {
    const bytes = buildReactionPlaintext({ messageId: "m-1", emoji: "\u{1F44D}" });
    const back = fromBinary(M_gEaSchema, bytes);
    expect(back.f1).toBe("m-1");
    expect(back.f2?.f1).toBe("\u{1F44D}");
    expect(back.f2?.type).toBe(1); // the code the bundle's own map keys 👍 by
    expect(back.f3).toBe(REACTION_ADD);
  });

  test("EVERY emoji in the bundle's table builds, and carries that table's code mapped to the wire", () => {
    // The shape and the emoji table are two independent extractions from the same bundle. This is
    // the assertion that they agree for all ten entries, not just the one a happy path would use.
    expect(REACTABLE_EMOJI).toHaveLength(REACTIONS.size);
    for (const [emoji] of REACTIONS) {
      const back = fromBinary(M_gEaSchema, buildReactionPlaintext({ messageId: "m", emoji }));
      expect(back.f2?.type, emoji).toBe(reactionWireCode(emoji));
      expect(back.f2?.f1, emoji).toBe(emoji);
    }
  });

  test("the three glyphs the Cab bimap remaps go out under their WIRE code, pinned by number", () => {
    // `Cab` pairs [12,10], [10,11], [11,12] read through the REVERSE map (`_.iy` = `ka.get`,
    // mw_b:36386): display 10 → 12, 11 → 10, 12 → 11. Pinned as literals
    // so that deleting the remap — which would send the display code — turns all three red.
    const wire = (emoji: string) =>
      fromBinary(M_gEaSchema, buildReactionPlaintext({ messageId: "m", emoji })).f2?.type;
    expect(REACTIONS.get("\u2764\uFE0F")).toBe(10); // ❤️ display
    expect(wire("\u2764\uFE0F")).toBe(12); //           ❤️ wire
    expect(REACTIONS.get("\u{1F622}")).toBe(11); //  😢 display
    expect(wire("\u{1F622}")).toBe(10); //            😢 wire
    expect(REACTIONS.get("\u{1F621}")).toBe(12); //  😡 display
    expect(wire("\u{1F621}")).toBe(11); //            😡 wire
  });

  test("the other seven are identity under the bimap, and an unlisted glyph would be 8", () => {
    const remapped = new Set([10, 11, 12]);
    for (const [emoji, display] of REACTIONS) {
      if (remapped.has(display)) continue;
      expect(reactionWireCode(emoji), emoji).toBe(display);
    }
    expect(new Set([...REACTIONS.values()].map((d) => (remapped.has(d) ? 0 : d))).size).toBe(8); // 7 + the 0 sentinel
    // `Mbb`'s fallback (mw_b:57798). The builder refuses these; the code is still what Google would send.
    expect(reactionWireCode("\u{1F480}")).toBe(REACTION_WIRE_CODE_UNLISTED);
    expect(REACTION_WIRE_CODE_UNLISTED).toBe(8);
  });

  test("an emoji outside the table is refused rather than sent with an invented code", () => {
    for (const rogue of ["\u{1F480}", "x", "", "\u{1F44D}\u{1F44D}"]) {
      expect(() => buildReactionPlaintext({ messageId: "m", emoji: rogue }), rogue).toThrow(WriteError);
    }
  });

  test("the heart's variation selector is part of the identifier, not decoration", () => {
    // ❤️ is U+2764 plus VS16. The bare U+2764 is a different string and is not in the table.
    expect(() => buildReactionPlaintext({ messageId: "m", emoji: "❤" })).toThrow(WriteError);
    expect(() => buildReactionPlaintext({ messageId: "m", emoji: "❤️" })).not.toThrow();
  });

  test("an empty message id is refused", () => {
    expect(() => buildReactionPlaintext({ messageId: "", emoji: "\u{1F44D}" })).toThrow(WriteError);
  });

  test("REMOVE differs from ADD on the wire", () => {
    const add = buildReactionPlaintext({ messageId: "m", emoji: "\u{1F44D}", action: REACTION_ADD });
    const remove = buildReactionPlaintext({ messageId: "m", emoji: "\u{1F44D}", action: REACTION_REMOVE });
    expect(add).not.toEqual(remove);
    expect(fromBinary(M_gEaSchema, remove).f3).toBe(REACTION_REMOVE);
  });
});

describe("mark-read (derived M_FDa)", () => {
  test("carries the conversation id at the RECOVERED field name", () => {
    const back = fromBinary(M_FDaSchema, buildMarkReadPlaintext({ conversationId: "c-1" }));
    expect(back.conversationId).toBe("c-1");
    expect(back.f3).toBe(""); // omitted when the caller does not supply one
  });

  test("includes the message id when given", () => {
    const back = fromBinary(M_FDaSchema, buildMarkReadPlaintext({ conversationId: "c", messageId: "m" }));
    expect(back.f3).toBe("m");
  });

  test("an empty conversation id is refused", () => {
    expect(() => buildMarkReadPlaintext({ conversationId: "" })).toThrow(WriteError);
  });
});

describe("typing (derived M_uEa, located inner M_tCa)", () => {
  test("carries the conversation id at field 1 and the flag at field 3 of the inner message", () => {
    const back = fromBinary(M_uEaSchema, buildTypingPlaintext({ conversationId: "100", typing: true }));
    expect(back.f2?.f1).toBe("100");
    expect(back.f2?.f3).toBe(true);
    expect(back.f3).toBeUndefined(); // SIM payload omitted; the reaction request is accepted without it
  });

  test("typing false differs on the wire from typing true", () => {
    const on = buildTypingPlaintext({ conversationId: "c", typing: true });
    const off = buildTypingPlaintext({ conversationId: "c", typing: false });
    expect(on).not.toEqual(off);
    expect(fromBinary(M_uEaSchema, off).f2?.f3).toBe(false);
  });

  test("an empty conversation id is refused", () => {
    expect(() => buildTypingPlaintext({ conversationId: "", typing: true })).toThrow(WriteError);
  });
});

describe("archive (M_zEa, rebuilt from a captured request)", () => {
  const CONV = "100";
  const PARTICIPANT = "+15550001234";

  /**
   * The EXACT bytes Google's own client sent, reconstructed from the decoded capture:
   *
   *     field 2 varint 4                          10 04
   *     field 3 "100"                             1a 03 <conv hex>
   *     field 6 { 1: "100", 3: "+15550001234" }   32 13 0a 03 <conv hex> 1a 0c <participant hex>
   *
   * A golden test rather than a shape test. The previous implementation passed every shape assertion
   * anyone thought to write and still did nothing on the wire, because it filled the WRONG branch of a
   * oneof. Only the real client's bytes could have caught that.
   */
  const CAPTURED_HEX =
    "1004" +
    strField("1a", CONV) +
    "32" + (2 + CONV.length + 2 + PARTICIPANT.length).toString(16).padStart(2, "0") +
    strField("0a", CONV) + strField("1a", PARTICIPANT);

  test("archive is byte-for-byte the captured request", () => {
    const bytes = buildConversationActionPlaintext({
      conversationId: CONV,
      target: { kind: "participant", address: PARTICIPANT },
      action: CONVERSATION_ARCHIVE,
    });
    expect(Buffer.from(bytes).toString("hex")).toBe(CAPTURED_HEX);
    expect(bytes.length).toBe(28); // the capture's plaintext length, independently
  });

  test("unarchive differs from archive in exactly one byte, the action", () => {
    const archive = buildConversationActionPlaintext({
      conversationId: CONV, target: { kind: "participant", address: PARTICIPANT }, action: CONVERSATION_ARCHIVE,
    });
    const restore = buildConversationActionPlaintext({
      conversationId: CONV, target: { kind: "participant", address: PARTICIPANT }, action: CONVERSATION_UNARCHIVE,
    });
    expect(restore.length).toBe(archive.length);
    const diff = [...archive].filter((b, i) => b !== restore[i]);
    expect(diff).toEqual([CONVERSATION_ARCHIVE]);
  });

  test("field 1 is NEVER set: it is the other branch of the oneof and filling it does nothing", () => {
    // The exact bug this replaced. Field 1's tag would be 0x0a at the start of the message.
    const bytes = buildConversationActionPlaintext({
      conversationId: CONV, target: { kind: "participant", address: PARTICIPANT }, action: CONVERSATION_ARCHIVE,
    });
    expect(bytes[0]).not.toBe(0x0a);
    expect(fromBinary(M_zEaSchema, bytes).f1).toBeUndefined();
  });

  test("the participant address is required, since the captured request carries it", () => {
    expect(() =>
      buildConversationActionPlaintext({ conversationId: CONV, target: { kind: "participant", address: "" }, action: CONVERSATION_ARCHIVE }),
    ).toThrow(WriteError);
  });

  test("an unmeasured action value is refused, so a typo cannot become a delete", () => {
      // 2 and 7 left this list once captures of block and unblock established them. 1 is a delete and
      // stays refused: it is the one value in this field with no undo.
    for (const action of [0, 1, 5, 8, 9, 99]) {
      expect(() =>
        buildConversationActionPlaintext({ conversationId: CONV, target: { kind: "participant", address: PARTICIPANT }, action }),
        String(action),
      ).toThrow(WriteError);
    }
  });

  test("an empty conversation id is refused", () => {
    expect(() =>
      buildConversationActionPlaintext({ conversationId: "", target: { kind: "participant", address: PARTICIPANT }, action: CONVERSATION_ARCHIVE }),
    ).toThrow(WriteError);
  });

  /**
   * A GROUP thread names itself differently, and this is the captured proof:
   *
   *     field 2 varint 4                                    10 04
   *     field 3 "200"                                       1a 03 343134
   *     field 6 { 1: "200", 2: { 1: "C4CF…24BA" } }         32 2d 0a 03 343134 12 26 0a 24 <36 chars>
   *
   * No field 3 inside field 6 at all. An implementation that always wrote the participant address would
   * have produced a well-formed request for a group and archived nothing, which is the same failure
   * shape as the original oneof bug.
   */
  test("a GROUP thread is byte-for-byte the captured group request", () => {
    // A SYNTHETIC group id, same 36-character shape as the captured one. The real value identifies one of
    // the operator's actual group conversations and has no business in a repo that ships. The assertion
    // only depends on the length and layout, so nothing is lost by substituting it.
    const GROUP = "00000000-0000-4000-8000-000000000000";
    const bytes = buildConversationActionPlaintext({
      conversationId: "200",
      target: { kind: "group", groupId: GROUP },
      action: CONVERSATION_ARCHIVE,
    });
    const expected =
      "1004" + strField("1a", "200") +
      "32" + (2 + 3 + 2 + 2 + GROUP.length).toString(16).padStart(2, "0") +
      strField("0a", "200") + "12" + (2 + GROUP.length).toString(16).padStart(2, "0") + strField("0a", GROUP);
    expect(Buffer.from(bytes).toString("hex")).toBe(expected);
    expect(bytes.length).toBe(54); // the captured group plaintext length
  });

  test("a group request carries NO participant address, and a 1:1 carries no group id", () => {
    const group = fromBinary(M_zEaSchema, buildConversationActionPlaintext({
      conversationId: "200", target: { kind: "group", groupId: "G" }, action: CONVERSATION_ARCHIVE,
    }));
    expect(group.f6?.f3).toBe("");
    expect(group.f6?.f2?.f1).toBe("G");
    const direct = fromBinary(M_zEaSchema, buildConversationActionPlaintext({
      conversationId: CONV, target: { kind: "participant", address: PARTICIPANT }, action: CONVERSATION_ARCHIVE,
    }));
    expect(direct.f6?.f2).toBeUndefined();
    expect(direct.f6?.f3).toBe(PARTICIPANT);
  });

  test("mark-unread is the same request with action 14", () => {
    const bytes = buildConversationActionPlaintext({
      conversationId: CONV,
      target: { kind: "participant", address: PARTICIPANT },
      action: CONVERSATION_MARK_UNREAD,
    });
    expect(Buffer.from(bytes).toString("hex")).toBe(CAPTURED_HEX.replace(/^1004/, "100e"));
    expect(bytes.length).toBe(28);
  });

  test("an empty group id is refused", () => {
    expect(() =>
      buildConversationActionPlaintext({ conversationId: "200", target: { kind: "group", groupId: "" }, action: CONVERSATION_ARCHIVE }),
    ).toThrow(WriteError);
  });
});

describe("the writes issue when called", () => {
  test("a reaction and a mark-read each reach the wire with no ceremony", async () => {
    const h = spyDispatcher();
    await expect(sendReaction(h.dispatcher, { messageId: "m", emoji: "\u{1F44D}" })).resolves.toBeDefined();
    await expect(markRead(h.dispatcher, { conversationId: "c" })).resolves.toBeUndefined();
    expect(h.posted).toHaveLength(2);
  });

  test("mark-read and notify-activity are ONE-WAY: posted, never registered", async () => {
    // Google passes no response parser for 10 or 22, so no waiter exists; the zero-byte reply MARK_READ
    // was measured answering live is dropped as unmatched. A reaction, by contrast, waits.
    const h = spyDispatcher();
    await markRead(h.dispatcher, { conversationId: "c" });
    await notifyActivity(h.dispatcher, true);
    expect(h.posted).toHaveLength(2);
    expect(h.registered).toEqual([]);
    await sendReaction(h.dispatcher, { messageId: "m", emoji: "\u{1F44D}" });
    expect(h.registered).toEqual(["req-1"]);
  });
});

describe("reply decoding — the typed results keep the raw bytes reachable", () => {
  test("the send reply measured live (`18 01`) decodes to status 1 with no message id", () => {
    // Measured live: field 3 alone, value 1.
    const reply = parseSendReply(new Uint8Array([0x18, 0x01]));
    expect(reply.status).toBe(SEND_STATUS_SUCCESS);
    expect(reply.messageId).toBe("");
    expect(reply.raw).toEqual(new Uint8Array([0x18, 0x01]));
  });

  test("a send reply carrying field 2 yields the server's message id; field 3 passes through 1-4 (`dva`)", () => {
    for (const status of [1, 2, 3, 4]) {
      const raw = toBinary(Action3ResponseSchema, create(Action3ResponseSchema, { f2: "srv-9", f3: status }));
      expect(parseSendReply(raw)).toMatchObject({ messageId: "srv-9", status });
    }
  });

  test("a reaction reply is one enum at field 1; zero bytes read as 0", async () => {
    expect(parseReactionReply(new Uint8Array([0x08, 0x01])).status).toBe(1);
    expect(parseReactionReply(new Uint8Array([0x08, 0x02])).status).toBe(2);
    expect(parseReactionReply(new Uint8Array([])).status).toBe(0);
    const h = spyDispatcher(new Uint8Array([0x08, 0x01]));
    const result = await sendReaction(h.dispatcher, { messageId: "m", emoji: "\u{1F44D}" });
    expect(result.status).toBe(1);
    expect(result.raw).toEqual(new Uint8Array([0x08, 0x01]));
  });

  test("a delete reply is `{2: bool}`; zero bytes read as not successful", async () => {
    expect(parseDeleteReply(new Uint8Array([0x10, 0x01])).success).toBe(true);
    expect(parseDeleteReply(new Uint8Array([])).success).toBe(false);
    const h = spyDispatcher(new Uint8Array([0x10, 0x01]));
    await expect(deleteMessage(h.dispatcher, "m")).resolves.toMatchObject({ success: true });
  });

  test("an update-conversation reply: success at 1, and the oneof's error (4) or undo context (3)", async () => {
    const failed = toBinary(Action15ResponseSchema, create(Action15ResponseSchema, {
      f1: false,
      value: { case: "f4", value: create(M_WzaSchema, { f1: 3 }) },
    }));
    expect(parseConversationUpdateReply(failed)).toMatchObject({ success: false, error: 3, context: null });

    const blocked = toBinary(Action15ResponseSchema, create(Action15ResponseSchema, {
      f1: true,
      value: { case: "f3", value: create(M_oEaSchema, { f2: 2 }) },
    }));
    const result = parseConversationUpdateReply(blocked);
    expect(result.success).toBe(true);
    expect(result.error).toBeNull();
    expect(result.context?.f2).toBe(2);

    expect(parseConversationUpdateReply(new Uint8Array([]))).toMatchObject({ success: false, error: null, context: null });
    const h = spyDispatcher(new Uint8Array([0x08, 0x01]));
    await expect(
      updateConversation(h.dispatcher, {
        conversationId: "c", target: { kind: "participant", address: "+15550001234" }, action: CONVERSATION_ARCHIVE,
      }),
    ).resolves.toMatchObject({ success: true });
  });
});

describe("notify-activity (measured `{2: 1}`, field 2 an enum)", () => {
  test("active is the captured two bytes", () => {
    expect(Buffer.from(buildActivityPlaintext(true)).toString("hex")).toBe("1001");
  });

  test("inactive is `{2: 2}` — NOT an empty payload, which is what a bool at field 2 encoded it as", () => {
    // `IDa(2)` via the enum setter `_.ko(b, 2, a)`, mw_b:18147-18150, 61995. The regression this pins:
    // a proto3 bool drops false, so "inactive" went out as zero bytes.
    const off = buildActivityPlaintext(false);
    expect(off.length).toBeGreaterThan(0);
    expect(Buffer.from(off).toString("hex")).toBe("1002");
    expect(fromBinary(NotifyActivityRequestSchema, off).state).toBe(2);
  });

  test("the inactive notice carries field 3 only when the caller sets it, and active never does", () => {
    // `_.mo(b, 3, a.G2)` on the inactive path only, mw_b:61996.
    expect(Buffer.from(buildActivityPlaintext(false, { f3: true })).toString("hex")).toBe("1002" + "1801");
    expect(Buffer.from(buildActivityPlaintext(false, { f3: false })).toString("hex")).toBe("1002");
    expect(Buffer.from(buildActivityPlaintext(true, { f3: true })).toString("hex")).toBe("1001");
  });
});

describe("the underived writes are declared, not guessed at", () => {
  test("the underived list is derived from the operations table, not from invented names", () => {
    // Every listed action must REALLY be a WRITE with no recovered request shape. The list once read
    // ["RESEND_MESSAGE"] — a name that appears nowhere in the table, so nothing could check it. Numbers
    // can be checked, and this is the check.
    for (const action of UNDERIVED_WRITES) {
      const op = OPERATIONS.find((o) => o.action === action && o.direction === "WRITE");
      expect(op, `action ${action}`).toBeDefined();
      expect(op!.request, `action ${action} request`).toBeNull();
    }
    // And it must be COMPLETE: every underived WRITE that this library does not implement is listed.
    // An implemented one must not linger claiming to be absent, which is the stale claim that stood
    // here for four operations at once.
    const implemented = new Set([9, 15, 22, 23, 44, 45]);
    const shouldBeListed = OPERATIONS.filter(
      (o) => o.direction === "WRITE" && o.request === null && !implemented.has(o.action),
    ).map((o) => o.action);
    expect([...UNDERIVED_WRITES].sort((a, b) => a - b)).toEqual(shouldBeListed.sort((a, b) => a - b));
  });

  test("the deliberately-withheld list holds only operations with no implementation", () => {
    expect(DELIBERATELY_UNIMPLEMENTED).toContain("UNPAIR_GAIA_PAIRING");
    // Each of these IS implemented — delete from a capture, and the GAIA client-init/finished actions
    // (44/45) by `pairFromCookies`, which is the library's headline entry point — so none belongs in a
    // "deliberately not implemented" list.
    for (const implemented of [
      "DELETE_MESSAGE",
      "CREATE_GAIA_PAIRING_CLIENT_INIT",
      "CREATE_GAIA_PAIRING_CLIENT_FINISHED",
    ]) {
      expect(DELIBERATELY_UNIMPLEMENTED).not.toContain(implemented);
    }
    expect(ACCEPTED_BUT_NO_EFFECT).toEqual([]);
  });
});

describe("delete and full-size image (measured shapes)", () => {
  test("delete is byte-for-byte the captured request", () => {
    // field 2 "90012"  ->  12 05 3139343337
    expect(Buffer.from(buildDeletePlaintext("90012")).toString("hex")).toBe(strField("12", "90012"));
    expect(buildDeletePlaintext("90012").length).toBe(7); // the captured plaintext length
  });

  test("full-size media is byte-for-byte the captured request", () => {
    // field 1 message id "19370", field 2 part id "16495" — the second is no longer unidentified"
    expect(Buffer.from(buildFullSizeMediaPlaintext("19370", "16495")).toString("hex")).toBe(
      strField("0a", "19370") + strField("12", "16495"),
    );
    expect(buildFullSizeMediaPlaintext("19370", "16495").length).toBe(14);
  });

  test("both refuse empty ids rather than sending a request about nothing", () => {
    expect(() => buildDeletePlaintext("")).toThrow(WriteError);
    expect(() => buildFullSizeMediaPlaintext("", "1")).toThrow(WriteError);
    expect(() => buildFullSizeMediaPlaintext("1", "")).toThrow(WriteError);
  });
});

describe("mark-read, now measured rather than guessed", () => {
  test("is byte-for-byte the captured request, confirming field 3 is the message id", () => {
    // field 2 "100", field 3 "90010" — 12 bytes, exactly the captured plaintext.
    const bytes = buildMarkReadPlaintext({ conversationId: "100", messageId: "90010" });
    expect(Buffer.from(bytes).toString("hex")).toBe(strField("12", "100") + strField("1a", "90010"));
    expect(bytes.length).toBe(12);
  });
});

describe("block and unblock", () => {
  const CONV = "541";
  const NUM = "+11111111";

  test("block carries field 5, and unblock does not", () => {
    // Captured: block is 29 bytes with {5: {2: 1}}, unblock is 25 bytes without it. The 4-byte
    // difference is exactly that field, so its presence is per-action rather than an envelope constant.
    const block = buildConversationActionPlaintext({
      conversationId: CONV, target: { kind: "participant", address: NUM }, action: CONVERSATION_BLOCK,
    });
    const unblock = buildConversationActionPlaintext({
      conversationId: CONV, target: { kind: "participant", address: NUM }, action: CONVERSATION_UNBLOCK,
    });
    expect(block.length).toBe(29);
    expect(unblock.length).toBe(25);
    expect(fromBinary(M_zEaSchema, block).value.case).toBe("f5");
    expect(fromBinary(M_zEaSchema, block).value.value).toMatchObject({ f2: 1 });
    expect(fromBinary(M_zEaSchema, unblock).value.case).toBeUndefined();
  });

  test("both are byte-for-byte the captured requests", () => {
    // Field-number order, which is what protobuf-es emits: 2 (action), 3 (id), 5 (block only), 6 (target).
    const id = strField("1a", CONV);
    const target =
      "32" + (2 + CONV.length + 2 + NUM.length).toString(16).padStart(2, "0") +
      strField("0a", CONV) + strField("1a", NUM);
    expect(
      Buffer.from(buildConversationActionPlaintext({
        conversationId: CONV, target: { kind: "participant", address: NUM }, action: CONVERSATION_UNBLOCK,
      })).toString("hex"),
    ).toBe("1002" + id + target);
    expect(
      Buffer.from(buildConversationActionPlaintext({
        conversationId: CONV, target: { kind: "participant", address: NUM }, action: CONVERSATION_BLOCK,
      })).toString("hex"),
    ).toBe("1007" + id + "2a02" + "1001" + target);
  });

  test("block and unblock are 7 and 2, each from its own capture", () => {
      // Each of these two was confirmed by its own capture, at these numbers.
    expect(CONVERSATION_BLOCK).toBe(7);
    expect(CONVERSATION_UNBLOCK).toBe(2);
  });
});
