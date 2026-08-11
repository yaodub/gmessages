//. Starting a conversation, offline, against the captured bytes.

import { describe, expect, test } from "vitest";
import { fromBinary } from "@bufbuild/protobuf";
import { GetOrCreateConversationRequestSchema } from "../src/measured/gen/measured_pb.js";
import {
  CONTACT_NUMBER_F1,
  ConversationError,
  buildGetOrCreateConversationPlaintext,
} from "../src/api/conversations.js";

const NUMBER = "+15550005678";

describe("get-or-create-conversation", () => {
  test("is byte-for-byte the captured request", () => {
    // Captured: {2: {1: 7, 2: "+15550005678", 3: "+15550005678"}, 5: {1: 2, 2: 1}} in 38 bytes.
    const bytes = buildGetOrCreateConversationPlaintext([NUMBER]);
    const n = Buffer.from(NUMBER).toString("hex");
    expect(Buffer.from(bytes).toString("hex")).toBe(
      "12" + (2 + 2 + NUMBER.length + 2 + NUMBER.length).toString(16).padStart(2, "0") +
        "0807" + "12" + NUMBER.length.toString(16).padStart(2, "0") + n +
        "1a" + NUMBER.length.toString(16).padStart(2, "0") + n +
        "2a04" + "0802" + "1001",
    );
    expect(bytes.length).toBe(38);
  });

  test("both number fields carry the same value, as the capture did", () => {
    const back = fromBinary(GetOrCreateConversationRequestSchema, buildGetOrCreateConversationPlaintext([NUMBER]));
    expect(back.numbers[0]!.number).toBe(NUMBER);
    expect(back.numbers[0]!.numberAgain).toBe(NUMBER);
    expect(back.numbers[0]!.f1).toBe(CONTACT_NUMBER_F1);
    expect(back.numbers[0]!.f1).toBe(7); // the reference calls this `mysteriousInt`; 7 is what went out
  });

  test("a number that is not E.164 is refused rather than sent in a shape never observed", () => {
    // The pre-create search sends digits as typed; THIS step sends the normalised form. Passing the raw
    // digits here would be a request this library has never watched succeed.
    for (const bad of ["5550005678", "555-000-5678", "+1 555 000 5678", "", "+0123", "notanumber"]) {
      expect(() => buildGetOrCreateConversationPlaintext([bad]), bad).toThrow(ConversationError);
    }
  });

  test("no recipients is refused", () => {
    expect(() => buildGetOrCreateConversationPlaintext([])).toThrow(ConversationError);
  });

  test("several recipients become several ContactNumbers", () => {
    const back = fromBinary(
      GetOrCreateConversationRequestSchema,
      buildGetOrCreateConversationPlaintext([NUMBER, "+15550001234"]),
    );
    expect(back.numbers).toHaveLength(2);
    // NOT a claim that this creates a group: the reference models a separate group flag that the capture
    // never showed, so a multi-recipient request is untested.
    expect(back.numbers.map((x) => x.number)).toEqual([NUMBER, "+15550001234"]);
  });
});
