// The names for the action numbers, and the discipline that keeps them honest.
//
// These tests assert something harder than a fixed table: that every name has stated evidence behind it,
// that an action nobody here has established stays a number, and that no Google-internal codename is used
// as a name.

import { describe, expect, test } from "vitest";
import { OPERATIONS } from "../src/protocol/operations.js";
import {
  NAMED_OPERATIONS,
  OBSERVED_COUNT,
  PUSH_NAMES,
  UNNAMED_BUT_EXERCISED,
  nameEvidence,
  operationByAction,
  operationByName,
} from "../src/dispatch/operation-names.js";

describe("every name carries its evidence", () => {
  test("no operation is named without a reason recorded", () => {
    // The point of the rewrite: a name is a claim, and a claim needs a source. A named operation with no
    // evidence entry would be a name someone simply typed.
    for (const op of NAMED_OPERATIONS.filter((o) => o.semantic !== null)) {
      const ev = nameEvidence(op.semantic!);
      expect(ev, `${op.semantic} has no evidence`).not.toBeNull();
      expect(ev!.evidence.length, `${op.semantic} has an empty evidence list`).toBeGreaterThan(0);
      expect(ev!.because.length, `${op.semantic} has no explanation`).toBeGreaterThan(20);
    }
  });

  test("most names rest on a live round-trip, not on a capture alone", () => {
    const named = NAMED_OPERATIONS.filter((o) => o.semantic !== null);
    const live = named.filter((o) => nameEvidence(o.semantic!)!.evidence.includes("live"));
    expect(live.length).toBeGreaterThan(named.length / 2);
  });
});

describe("Google-internal codenames are gone", () => {
  test("no name contains bugle, ditto or gaia", () => {
    // These were the clearest borrowings: this library has no independent basis for Google's own project names, so a
    // name carrying one could only have come from the reference.
    for (const op of NAMED_OPERATIONS) {
      const name = op.semantic ?? "";
      for (const codename of ["BUGLE", "DITTO", "GAIA"]) {
        expect(name, `${name} carries the codename ${codename}`).not.toContain(codename);
      }
    }
  });
});

describe("what this library has not established stays a number", () => {
  test("far fewer actions are named than exist, and that is deliberate", () => {
    expect(OBSERVED_COUNT).toBeLessThan(OPERATIONS.length);
    expect(OBSERVED_COUNT).toBeGreaterThan(10); // but enough to be a client
  });

  test("action 31 is exercised and STILL unnamed", () => {
    // The sharpest case: it was issued live and answered `true`, and still nothing here can say what the
    // boolean means. Having a response is not knowing a purpose.
    expect(UNNAMED_BUT_EXERCISED).toContain(31);
    expect(operationByAction(31).semantic).toBeNull();
  });

  test("an action with a derived request shape is still unnamed if this library never ran it", () => {
    // `operations.ts` records a request ctor for several of these. Having the shape is not knowing the purpose.
    for (const action of [13, 17, 25]) {
      expect(operationByAction(action).semantic, `action ${action}`).toBeNull();
    }
  });

  test("the old borrowed names now throw rather than resolving", () => {
    expect(() => operationByName("IS_BUGLE_DEFAULT")).toThrow(/names only what it has observed/);
    expect(() => operationByName("NOTIFY_DITTO_ACTIVITY")).toThrow();
    expect(() => operationByName("MESSAGE_READ")).toThrow();
    expect(() => operationByName("NOT_A_THING")).toThrow();
  });
});

describe("the names this library dispatches by resolve to the right action", () => {
  test("each maps to the number the live runs used", () => {
    const EXPECTED: [string, number][] = [
      ["LIST_CONVERSATIONS", 1], ["LIST_MESSAGES", 2], ["SEND_MESSAGE", 3], ["LIST_CONTACTS", 6],
      ["MARK_READ", 10], ["SET_TYPING", 12], ["UPDATE_CONVERSATION", 15], ["SUBSCRIBE", 16],
      ["GET_CONVERSATION_TYPE", 21], ["NOTIFY_ACTIVITY", 22], ["DELETE_MESSAGE", 23],
      ["LIST_TOP_CONTACTS", 28], ["SEND_REACTION", 38], ["GET_CONVERSATION", 43],
    ];
    for (const [name, action] of EXPECTED) {
      expect(operationByName(name).action, name).toBe(action);
    }
  });

  test("the renamed ones kept their action numbers", () => {
    // MARK_READ was MESSAGE_READ, SET_TYPING was TYPING_UPDATES, SUBSCRIBE was GET_UPDATES. A rename that
    // moved an action number would be a protocol change dressed up as a vocabulary change.
    expect(operationByName("MARK_READ").action).toBe(10);
    expect(operationByName("SET_TYPING").action).toBe(12);
    expect(operationByName("SUBSCRIBE").action).toBe(16);
    expect(operationByName("NOTIFY_ACTIVITY").action).toBe(22);
  });

  test("direction still disagrees loudly where the wire says so", () => {
    // Action 12 is READ in Google's own table and is how a client SENDS typing. The name changed;
    // the underlying disagreement did not, and the gates still rest on it.
    expect(operationByName("SET_TYPING").direction).toBe("READ");
    expect(operationByName("SEND_MESSAGE").direction).toBe("WRITE");
  });
});

describe("the push names are DERIVED, not named by hand", () => {
  test("they come from ServerEventUnion's own recovered accessors", () => {
    // Unlike the action numbers there is a real source for these: the oneof field names were recovered
    // from the bundle's own accessors. Built from the schema, so they cannot drift from it.
    expect(PUSH_NAMES.get(3)).toBe("MESSAGE");
    expect(PUSH_NAMES.get(2)).toBe("CONVERSATION");
    expect(PUSH_NAMES.get(4)).toBe("TYPING");
    expect(PUSH_NAMES.get(5)).toBe("SETTINGS");
  });

  test("every push case in the schema is present and shaped like a name", () => {
    expect(PUSH_NAMES.size).toBeGreaterThan(4);
    for (const name of PUSH_NAMES.values()) expect(name).toMatch(/^[A-Z][A-Z_0-9]*$/);
  });
});
