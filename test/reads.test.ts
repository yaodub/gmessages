// The active reads, offline over a fake dispatcher.
//
// The part that matters most is the FIELD NUMBERS. proto3 silently ignores a field it does not know, so a
// wrong number is not an error, it is an empty result that looks like "no data". These tests pin every
// number the requests claim, so a regeneration that moves one fails here instead of on a live account.
// They cannot prove a number is RIGHT, which only a round-trip can; they prove this sends what it means to.

import { describe, expect, test } from "vitest";
import { fromBinary, toBinary, create } from "@bufbuild/protobuf";
import {
  Action1ResponseSchema,
  Action29ResponseSchema,
  Action2ResponseSchema,
  Action31ResponseSchema,
  Action6ResponseSchema,
  ConversationSchema,
  M_aBaSchema,
  M_cDaSchema,
  M_dBaSchema,
  M_qDaSchema,
  M_XrSchema,
  M_ZAa_f1Schema,
} from "../src/protocol/gen/bugle_pb.js";
import {
  CursorSchema,
  ListContactsRequestSchema,
  ListConversationsRequestSchema,
  ListMessagesRequestSchema,
} from "../src/measured/gen/measured_pb.js";
import { operationByAction, operationByName } from "../src/dispatch/operation-names.js";
import { OperationDispatcher, type Ack } from "../src/dispatch/operation-dispatch.js";
import { create as createMsg } from "@bufbuild/protobuf";
import { AuthHeaderSchema } from "../src/measured/gen/measured_pb.js";
import {
  FOLDER_INBOX,
  ReadError,
  cursor,
  getConversation,
  getConversationType,
  getFullSizeMedia,
  getParticipantThumbnails,
  isDefaultSmsApp,
  listContacts,
  listConversations,
  listConversationsPage,
  listMessages,
  listMessagesPage,
  listTopContacts,
} from "../src/api/reads.js";

/** Read field numbers straight off encoded bytes — independent of the schema that wrote them. */
function fieldNumbers(bytes: Uint8Array): number[] {
  const out: number[] = [];
  let i = 0;
  const varint = (): number => {
    let r = 0, shift = 0;
    for (;;) {
      const b = bytes[i++]!;
      r |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return r;
      shift += 7;
    }
  };
  while (i < bytes.length) {
    const tag = varint();
    const field = tag >>> 3, wire = tag & 7;
    out.push(field);
    if (wire === 2) {
      // `i += varint` would be WRONG: `+=` reads `i` BEFORE varint advances it past the length
      // bytes, so the skip lands short and every later tag is misread. Separate statements.
      const len = varint();
      i += len;
    } else if (wire === 0) {
      varint();
    } else break;
  }
  return out;
}

/** A dispatcher that captures the plaintext instead of sending it, and answers with the given reply blocks. */
function fakeDispatcher(replies: Uint8Array[] = [new Uint8Array([])]) {
  const sent: Uint8Array[] = [];
  const dispatcher = new OperationDispatcher({
    auth: async () => createMsg(AuthHeaderSchema, { requestId: "r", network: "GDitto" }),
    //: a data-plane action without a device identity is refused before the wire.
    device: () => ({ userId: "16", sourceId: "fake@example.com", network: "GDitto" }),
    sessionId: "s",
    newRequestId: () => "req-1",
    encrypt: async (p) => {
      sent.push(p); // capture the PLAINTEXT before encryption
      return new Uint8Array([1, ...p]);
    },
    // Echo back valid encodings of the operation's own response schema, so decode succeeds. An empty
    // block is a valid (empty) message for every schema.
    register: async () => replies,
    post: async (): Promise<Ack> => ({ ok: true, status: 200 }),
  });
  return { dispatcher, sent };
}

describe("measured and derived request field numbers", () => {
  test("LIST_CONVERSATIONS: count=2, folder=4 — NOT count=1", () => {
    const bytes = toBinary(
      ListConversationsRequestSchema,
      create(ListConversationsRequestSchema, { count: 25, folder: FOLDER_INBOX }),
    );
    expect(fieldNumbers(bytes).sort()).toEqual([2, 4]);
  });

  test("LIST_MESSAGES: conversationId=2, count=3", () => {
    const bytes = toBinary(
      ListMessagesRequestSchema,
      create(ListMessagesRequestSchema, { conversationId: "c1", count: 25n }),
    );
    expect(fieldNumbers(bytes).sort()).toEqual([2, 3]);
  });

  test("LIST_CONTACTS: the three opaque ints are 5, 6, 7", () => {
    const bytes = toBinary(
      ListContactsRequestSchema,
      create(ListContactsRequestSchema, { f5: 1, f6: 350, f7: 50 }),
    );
    expect(fieldNumbers(bytes).sort()).toEqual([5, 6, 7]);
  });

  test("the GET_CONVERSATION / GET_CONVERSATION_TYPE asymmetry is real and preserved", () => {
    // The single most likely silent failure: same concept, different field number. Now asserted against
      // the generated shapes, and a capture of each confirmed the asymmetry on the wire: action 43 sends
      // field 1, action 21 sends field 2.
    const byId = toBinary(M_aBaSchema, create(M_aBaSchema, { conversationId: "c" }));
    const byType = toBinary(M_dBaSchema, create(M_dBaSchema, { conversationId: "c" }));
    expect(fieldNumbers(byId)).toEqual([1]);
    expect(fieldNumbers(byType)).toEqual([2]);
  });

  test("a cursor round-trips through the request", () => {
    const req = create(ListConversationsRequestSchema, {
      count: 5,
      cursor: cursor("last-id", 1700000000000n),
    });
    const back = fromBinary(ListConversationsRequestSchema, toBinary(ListConversationsRequestSchema, req));
    expect(back.cursor?.lastItemId).toBe("last-id");
    expect(back.cursor?.lastItemTimestampMillis).toBe(1700000000000n);
  });
});

describe("the reads issue the right operation", () => {
  test("each read maps to its named READ action", () => {
    expect(operationByName("LIST_CONVERSATIONS").action).toBe(1);
    expect(operationByName("LIST_MESSAGES").action).toBe(2);
    expect(operationByName("LIST_CONTACTS").action).toBe(6);
    expect(operationByName("GET_CONVERSATION_TYPE").action).toBe(21);
    expect(operationByName("LIST_TOP_CONTACTS").action).toBe(28);
    expect(operationByName("GET_CONVERSATION").action).toBe(43);
    // Action 31 has no name: this library ran it, got `true`, and cannot say what the boolean means. It
    // is dispatched by number, so it is asserted by number.
    expect(operationByAction(31).semantic).toBeNull();
    for (const n of [
      "LIST_CONVERSATIONS", "LIST_MESSAGES", "LIST_CONTACTS",
      "GET_CONVERSATION_TYPE", "LIST_TOP_CONTACTS", "GET_CONVERSATION",
    ]) {
      expect(operationByName(n).direction).toBe("READ"); // all ungated
    }
    expect(operationByAction(31).direction).toBe("READ");
  });

  test("the plaintext that reaches the cipher is the encoded request", async () => {
    const h = fakeDispatcher();
    await listConversations(h.dispatcher, { count: 5 }).catch(() => {});
    expect(h.sent).toHaveLength(1);
    expect(fieldNumbers(h.sent[0]!).sort()).toEqual([2, 4]);
  });

  test("action 31 sends NO payload at all — an empty request has no field 5", async () => {
    // INVERTED 2026-08-05: the pad byte this used to assert produced a live HTTP 400 (field 0 /
    // wire 0 is not valid protobuf). An empty request is forwarded empty and the cipher is skipped,
    // so `sent` records nothing.
    const h = fakeDispatcher();
    await isDefaultSmsApp(h.dispatcher).catch(() => {});
    expect(h.sent).toEqual([]); // encrypt was never called
  });

  test("empty ids are refused before anything is built", async () => {
    const h = fakeDispatcher();
    await expect(listMessages(h.dispatcher, "")).rejects.toBeInstanceOf(ReadError);
    await expect(getConversation(h.dispatcher, "")).rejects.toBeInstanceOf(ReadError);
    await expect(getConversationType(h.dispatcher, "")).rejects.toBeInstanceOf(ReadError);
    // Its builder is shared with the write-side module, so without a read-side guard this one throws
    // `WriteError` — the wrong class for a read, and `code` is what callers match on.
    await expect(getFullSizeMedia(h.dispatcher, "", "p")).rejects.toBeInstanceOf(ReadError);
    await expect(getFullSizeMedia(h.dispatcher, "m", "")).rejects.toBeInstanceOf(ReadError);
    expect(h.sent).toEqual([]);
  });

  test("contacts reads carry the observed opaque constants unchanged", async () => {
    const h = fakeDispatcher();
    await listContacts(h.dispatcher).catch(() => {});
    await listTopContacts(h.dispatcher, 8).catch(() => {});
    expect(fieldNumbers(h.sent[0]!).sort()).toEqual([5, 6, 7]);
    expect(fieldNumbers(h.sent[1]!)).toEqual([1]);
  });
});

describe("multi-block listings", () => {
  const contactsBlock = (...ids: string[]) =>
    toBinary(Action6ResponseSchema, create(Action6ResponseSchema, {
      f2: ids.map((id) => create(M_XrSchema, { f1: id })),
    }));

  test("LIST_CONTACTS merges field 2 across every block, in block order — Google's `scan`, mw_b:61438", async () => {
    const h = fakeDispatcher([contactsBlock("a", "b"), contactsBlock("c"), contactsBlock()]);
    const contacts = await listContacts(h.dispatcher);
    expect(contacts.map((c) => c.f1)).toEqual(["a", "b", "c"]);
  });

  test("a single-block contact listing is unchanged by the merge", async () => {
    const h = fakeDispatcher([contactsBlock("only")]);
    expect((await listContacts(h.dispatcher)).map((c) => c.f1)).toEqual(["only"]);
  });
});

describe("list pages: cursor and total", () => {
  test("LIST_CONVERSATIONS page carries the reply's cursor (field 5) and total (field 4)", async () => {
    const reply = toBinary(Action1ResponseSchema, create(Action1ResponseSchema, {
      f2: [create(ConversationSchema, { conversationId: "c-1" })],
      f4: 40,
      f5: create(M_cDaSchema, { f1: "c-1", f2: 1_700_000_000_000n }),
    }));
    const page = await listConversationsPage(fakeDispatcher([reply]).dispatcher, { count: 1 });
    expect(page.items.map((c) => c.conversationId)).toEqual(["c-1"]);
    expect(page.total).toBe(40);
    expect(page.cursor?.lastItemId).toBe("c-1");
    expect(page.cursor?.lastItemTimestampMillis).toBe(1_700_000_000_000n);
    // The cursor it hands back is the one the next request takes, byte-for-byte.
    expect(toBinary(CursorSchema, page.cursor!)).toEqual(toBinary(CursorSchema, cursor("c-1", 1_700_000_000_000n)));
  });

  test("LIST_MESSAGES page carries the same envelope, and an empty reply yields null cursor and total", async () => {
    const reply = toBinary(Action2ResponseSchema, create(Action2ResponseSchema, {
      f4: 3,
      f5: create(M_qDaSchema, { f1: "m-9", f2: 1_700_000_000_001n }),
    }));
    const page = await listMessagesPage(fakeDispatcher([reply]).dispatcher, "c-1");
    expect(page.items).toEqual([]);
    expect(page.total).toBe(3);
    expect(page.cursor?.lastItemId).toBe("m-9");

    const empty = await listMessagesPage(fakeDispatcher([new Uint8Array([])]).dispatcher, "c-1");
    expect(empty).toEqual({ items: [], cursor: null, total: null });
    await expect(listMessagesPage(fakeDispatcher().dispatcher, "")).rejects.toBeInstanceOf(ReadError);
  });

  test("a page reads the FIRST block, as Google's `_.Wh()` (first) callers do — mw_b:61630, 61679", async () => {
    const block = (total: number) =>
      toBinary(Action1ResponseSchema, create(Action1ResponseSchema, { f4: total }));
    const page = await listConversationsPage(fakeDispatcher([block(1), block(2)]).dispatcher);
    expect(page.total).toBe(1);
  });
});

describe("participant thumbnails decode with the action-29 shape", () => {
  test("returns the list at field 1, the same shape as contact thumbnails", async () => {
    const reply = toBinary(Action29ResponseSchema, create(Action29ResponseSchema, {
      f1: [create(M_ZAa_f1Schema, { f1: "p-1" }), create(M_ZAa_f1Schema, { f1: "p-2" })],
    }));
    const h = fakeDispatcher([reply]);
    const thumbnails = await getParticipantThumbnails(h.dispatcher, ["p-1", "p-2"]);
    expect(thumbnails.map((t) => t.f1)).toEqual(["p-1", "p-2"]);
    expect(fieldNumbers(h.sent[0]!)).toEqual([1, 1]); // repeated string at field 1, one tag per id
    await expect(getParticipantThumbnails(h.dispatcher, [])).rejects.toBeInstanceOf(ReadError);
  });
});

describe("isDefaultSmsApp is action 31's boolean", () => {
  test("reads field 1, and an empty reply is false", async () => {
    const yes = toBinary(Action31ResponseSchema, create(Action31ResponseSchema, { f1: true }));
    await expect(isDefaultSmsApp(fakeDispatcher([yes]).dispatcher)).resolves.toBe(true);
    await expect(isDefaultSmsApp(fakeDispatcher().dispatcher)).resolves.toBe(false);
    // The action stays unnamed: the export is the reading, not a name for the number.
    expect(operationByAction(31).semantic).toBeNull();
  });
});

/**
 * Golden bytes from captured requests. The captures are what established these four shapes, so the
 * captures are the test.
 */

/** Derived, not pasted: a hardcoded hex silently survives a changed constant. */
const h = (v: string) => Buffer.from(v, "utf8").toString("hex");
const strField = (tag: string, v: string) => tag + v.length.toString(16).padStart(2, "0") + h(v);

describe("the list reads, byte-for-byte against captured requests", () => {
  test("LIST_CONVERSATIONS: count 25, inbox", () => {
    const bytes = toBinary(ListConversationsRequestSchema,
      create(ListConversationsRequestSchema, { count: 25, folder: 1 }));
    expect(Buffer.from(bytes).toString("hex")).toBe("1019" + "2001");
    expect(bytes.length).toBe(4); // the captured plaintext length
  });

  test("LIST_MESSAGES: conversation and count", () => {
    const bytes = toBinary(ListMessagesRequestSchema,
      create(ListMessagesRequestSchema, { conversationId: "100", count: 50n }));
    expect(Buffer.from(bytes).toString("hex")).toBe(strField("12", "100") + "1832");
  });

  test("LIST_MESSAGES with a cursor puts it at field 5", () => {
    // The captured paged request: {2:"700", 3:50, 5:{1:"19126", 2:1785342331524}}. A cursor at any other
    // field number is silently accepted by proto3 and simply never pages.
    const bytes = toBinary(ListMessagesRequestSchema, create(ListMessagesRequestSchema, {
      conversationId: "700", count: 50n,
      cursor: create(CursorSchema, { lastItemId: "19126", lastItemTimestampMillis: 1785342331524n }),
    }));
    const hex = Buffer.from(bytes).toString("hex");
    // The claim is WHERE the cursor rides, so assert that rather than recomputing its length: field 5's
    // tag (0x2a) immediately precedes a length byte and then the cursor's own field 1.
    expect(hex).toMatch(new RegExp("2a[0-9a-f]{2}" + strField("0a", "19126")));
    expect(hex.startsWith(strField("12", "700") + "1832")).toBe(true);
  });

  test("LIST_CONTACTS: the three opaque numbers sit at 5, 6 and 7", () => {
    const bytes = toBinary(ListContactsRequestSchema, create(ListContactsRequestSchema, { f5: 1, f6: 350, f7: 50 }));
    expect(Buffer.from(bytes).toString("hex")).toBe("2801" + "30de02" + "3832");
    expect(bytes.length).toBe(7); // the captured plaintext length
  });
});
