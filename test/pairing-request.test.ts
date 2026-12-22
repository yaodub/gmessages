// The pairing request and the sign-in response reading, against what a live pairing showed.
//
// These facts came off the wire rather than out of a descriptor, so there is no oracle to probe: nothing
// in a descriptor says which channel action 44 travels on, or that the mobile identity has to be populated. What each assertion
// pins is a specific refusal that a real request earned, so a regression here reproduces a 403 or a 404
// rather than a type error.

import { describe, expect, test } from "vitest";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { Action44ResponseSchema, M_ctSchema, M_UEaSchema } from "../src/protocol/gen/bugle_pb.js";
import {
  buildPairingRequest,
  checkNegotiatedVersions,
  checkPairingResponse,
  DEFAULT_BROWSER_DETAILS,
  PAIRING_ATTESTATION_NOTICE,
  parsePairingResponse,
  PAIRING_FINISH_CHANNEL,
  PAIRING_INIT_CHANNEL,
  PAIRING_TTL_MICROS,
  PairingError,
  PROPOSED_KEY_DERIVATION_VERSION,
  PROPOSED_VERIFICATION_CODE_VERSION,
  SUPPORTED_ATTESTATION_REVISION,
  UnsupportedVerificationRevisionError,
} from "../src/pairing/request.js";
import { PAIRING_EMOJI_REVISIONS } from "../src/pairing/emoji-table.js";
import { BUILD, readCapture } from "./oracle-symbols.js";
import { mobileIdentity, parseSignInGaiaResponse, SignInError } from "../src/pairing/sign-in.js";
import { beginHandshake } from "../src/pairing/ukey2.js";

describe("the pairing request container", () => {
  test("init proposes both versions and finish omits them", async () => {
    const handshake = await beginHandshake();
    const common = { attemptId: "attempt-1", startedAtMs: 1_700_000_000_000 };

    const init = fromBinary(
      M_ctSchema,
      buildPairingRequest({ ...common, ukey2Message: handshake.clientInit, proposeVersions: true }),
    );
    expect(init.f5).toBe(2); // verification-code revision: Google's client proposes a fixed 2
    expect(init.f6).toBe(1);

    // Finish must not re-propose: the server already confirmed the versions on the init reply.
    const finish = fromBinary(
      M_ctSchema,
      buildPairingRequest({ ...common, ukey2Message: handshake.clientFinished, proposeVersions: false }),
    );
    expect(finish.f5).toBe(0);
    expect(finish.f6).toBe(0);
  });

  test("the UKEY2 envelope round-trips through the container unchanged", async () => {
    const handshake = await beginHandshake();
    const container = fromBinary(
      M_ctSchema,
      buildPairingRequest({
        attemptId: "attempt-2",
        startedAtMs: 1,
        ukey2Message: handshake.clientInit,
        proposeVersions: true,
      }),
    );
    // The handshake hands over bytes and the container holds a typed submessage; a re-encode that
    // differed would send a ClientInit whose commitment no longer matches the finished message.
    expect(Buffer.from(toBytes(container.f4)).toString("hex")).toBe(
      Buffer.from(handshake.clientInit).toString("hex"),
    );
  });

  test("the attempt id and timestamp are carried verbatim", () => {
    const container = fromBinary(
      M_ctSchema,
      buildPairingRequest({
        attemptId: "the-attempt",
        startedAtMs: 1_700_000_000_123,
        ukey2Message: new Uint8Array([8, 2]), // a minimal Ukey2Message: field 1 = 2
        proposeVersions: true,
      }),
    );
    expect(container.f1).toBe("the-attempt");
    expect(container.f3).toBe(1_700_000_000_123n);
    expect(container.f2?.f1).toBe(DEFAULT_BROWSER_DETAILS.userAgent);
  });

  test("finish carries the attestation at field 8, and init does not", async () => {
    // Since late August 2026 the relay refuses a finish without it: status 3, detail 32. The text is
    // Google's literal (`beb`, the bundle, L62775-62789), pinned here verbatim because a
    // paraphrase is a different attestation.
    expect(PAIRING_ATTESTATION_NOTICE).toBe(
      "This is an undocumented API. Use or access of undocumented Google APIs without express authorization " +
        "is prohibited per the Google API Terms of Service (https://developers.google.com/terms).",
    );
    const handshake = await beginHandshake();
    const common = { attemptId: "attempt-3", startedAtMs: 1 };

    const initBytes = buildPairingRequest({ ...common, ukey2Message: handshake.clientInit, proposeVersions: true });
    expect(fromBinary(M_ctSchema, initBytes).f8).toBe("");
    expect(fromBinary(M_ctSchema, initBytes).f7).toBe(0); // proposed 0, which the wire omits like Google's

    const finish = fromBinary(
      M_ctSchema,
      buildPairingRequest({
        ...common,
        ukey2Message: handshake.clientFinished,
        proposeVersions: false,
        attestationRevision: 0,
      }),
    );
    expect(finish.f8).toBe(PAIRING_ATTESTATION_NOTICE);
    // Google's switch maps any other revision to "", but a revision above 0 never gets this far:
    // `checkNegotiatedVersions` refuses it on the init reply.
    const other = buildPairingRequest({
      ...common,
      ukey2Message: handshake.clientFinished,
      proposeVersions: false,
      attestationRevision: 1,
    });
    expect(fromBinary(M_ctSchema, other).f8).toBe("");
  });

  test("the init reply's field 9 is read as the attestation revision", () => {
    const reply = (f9: number) =>
      parsePairingResponse(toBinary(Action44ResponseSchema, create(Action44ResponseSchema, { f4: "a", f9 })));
    expect(reply(0).attestationRevision).toBe(0);
    expect(reply(1).attestationRevision).toBe(1);
  });

  test("the two actions travel on different channels", () => {
    // Not cosmetic. Init on the message channel is accepted and never reaches the handset, which looks
    // exactly like a request the relay ignored.
    expect(PAIRING_INIT_CHANNEL).not.toBe(PAIRING_FINISH_CHANNEL);
    expect(PAIRING_TTL_MICROS).toBe(300_000_000n); // five minutes, for a human to compare a code
  });
});

describe("checking a pairing response", () => {
  const ok = { status: 0, errorDetail: 0, acknowledged: true, attemptId: "a" };

  test("a non-zero status fails at either stage", () => {
    const bad = { ...ok, status: 6, errorDetail: 19 };
    expect(() => checkPairingResponse(bad, "a", "init")).toThrow(PairingError);
    expect(() => checkPairingResponse(bad, "a", "finish")).toThrow(/status 6/);
  });

  test("a response for another attempt is refused", () => {
    expect(() => checkPairingResponse(ok, "different", "init")).toThrow(/different attempt/);
  });

  test("the acknowledged flag is required on INIT and ignored on FINISH", () => {
    const unacknowledged = { ...ok, acknowledged: false };
    expect(() => checkPairingResponse(unacknowledged, "a", "init")).toThrow(/did not acknowledge/);
    // The asymmetry that matters: requiring it here rejected a pairing the phone had already accepted.
    expect(() => checkPairingResponse(unacknowledged, "a", "finish")).not.toThrow();
  });

  test("an empty attempt id in the response is tolerated", () => {
    expect(() => checkPairingResponse({ ...ok, attemptId: "" }, "a", "finish")).not.toThrow();
  });

  test("a non-zero status is explained from the error DETAIL, on both legs alike", () => {
    // Google's own client switches on field 2 once field 1 is non-zero (`Ydb`), and runs the same switch
    // on the init reply and the finish reply: 5 is a wrong code chosen on the phone, 7 a cancel on the
    // phone, 2/3/6 a timeout. A caller must not have to parse message text to tell those apart.
    const thrownFor = (stage: "init" | "finish", errorDetail: number): PairingError => {
      try {
        checkPairingResponse({ ...ok, status: 1, errorDetail }, "a", stage);
      } catch (error) {
        return error as PairingError;
      }
      throw new Error("did not throw");
    };
    for (const stage of ["init", "finish"] as const) {
      expect(thrownFor(stage, 5).reason).toBe("wrong-code");
      expect(thrownFor(stage, 7).reason).toBe("cancelled");
      expect(thrownFor(stage, 2).reason).toBe("timed-out");
      expect(thrownFor(stage, 3).reason).toBe("timed-out");
      expect(thrownFor(stage, 6).reason).toBe("timed-out");
      // 32, 33 and 35 are the 2026-09-18 build's client-attestation refusals (none, mismatch, revision).
      expect(thrownFor(stage, 32).reason).toBe("attestation-required");
      expect(thrownFor(stage, 33).reason).toBe("attestation-required");
      expect(thrownFor(stage, 35).reason).toBe("attestation-required");
      expect(thrownFor(stage, 34).reason).toBe("unknown");
      // Codes Google leaves unnamed stay unnamed here, with the numbers kept for diagnosis.
      expect(thrownFor(stage, 1).reason).toBe("unknown");
      expect(thrownFor(stage, 19).reason).toBe("unknown");
    }
    const raw = thrownFor("finish", 19);
    expect(raw.status).toBe(1);
    expect(raw.errorDetail).toBe(19);
    expect(raw.code).toBe("PairingError");
    expect(raw.message).toMatch(/status 1 \(detail 19\)/);
    expect(thrownFor("finish", 5).message).toMatch(/wrong verification code/);
  });

  test("a failure that is not a relay status carries reason unknown and no numbers", () => {
    const error = new PairingError("anything else");
    expect(error.reason).toBe("unknown");
    expect(error.status).toBeNull();
    expect(error.errorDetail).toBeNull();
  });
});

describe("the versions the init reply confirms", () => {
  test("verification-code revisions 0, 1 and 2 are accepted, and key derivation 0 and 1", () => {
    // The relay may confirm less than was proposed; every revision up to the proposal is one this
    // build renders.
    for (const verificationCodeVersion of [0, 1, 2]) {
      for (const keyDerivationVersion of [0, 1]) {
        expect(() => checkNegotiatedVersions({ verificationCodeVersion, keyDerivationVersion })).not.toThrow();
      }
    }
  });

  test("the proposed revision is the newest one the emoji table carries", () => {
    // Two files, one fact: proposing a revision the table cannot render would be accepted by the check
    // above and then fail at the prompt.
    expect(PROPOSED_VERIFICATION_CODE_VERSION).toBe(PAIRING_EMOJI_REVISIONS.length);
  });

  test("the proposals and the ceilings are the ones Google's client carries", () => {
    // Read out of the captured bundle by structure, never by minified name. The init builder's three
    // fixed setters sit together, fields 5, 6 and 7; each ceiling is a clamp-and-throw function, tied
    // to its field by the one call that reads that field off the init reply.
    const bundle = readCapture(BUILD.base.replace(/^pretty\//, ""));
    const id = String.raw`[\w$]+`;
    const setter = (field: number): string =>
      String.raw`${id}=function\(a\)\{return _\.${id}\(a,${field},_\.${id}\((\d+)\),0\)\}`;
    const proposals = [...bundle.matchAll(new RegExp([setter(5), setter(6), setter(7)].join(String.raw`;\s*`), "g"))];
    expect(proposals).toHaveLength(1);
    expect(proposals[0]!.slice(1).map(Number)).toEqual([
      PROPOSED_VERIFICATION_CODE_VERSION,
      PROPOSED_KEY_DERIVATION_VERSION,
      SUPPORTED_ATTESTATION_REVISION,
    ]);

    const clamp = new RegExp(
      String.raw`(${id})=function\(a\)\{var b=Math\.min\(a,(\d+)\);if\(b<a\)throw new ${id};return b\}`,
      "g",
    );
    const ceilings = new Map<number, number>();
    for (const [, name, ceiling] of bundle.matchAll(clamp)) {
      const call = new RegExp(String.raw`[=,\s]${name!.replace(/\$/g, "\\$")}\(_\.${id}\(\w+,(\d+)\)\)`, "g");
      const fields = [...bundle.matchAll(call)].map((match) => Number(match[1]));
      expect(fields).toHaveLength(1);
      ceilings.set(fields[0]!, Number(ceiling));
    }
    // Reply field 6 is the verification-code revision, 7 key derivation, 9 the attestation revision.
    expect([...ceilings].sort(([a], [b]) => a - b)).toEqual([
      [6, PROPOSED_VERIFICATION_CODE_VERSION],
      [7, PROPOSED_KEY_DERIVATION_VERSION],
      [9, SUPPORTED_ATTESTATION_REVISION],
    ]);
  });

  test("a verification-code revision above 2 is a typed refusal carrying the revision", () => {
    // Google's client clamps to 2 and throws if it was higher — before any code is shown. Typed, so a
    // caller can tell "upgrade this library" from every other pairing failure without reading the message.
    let caught: unknown;
    try {
      checkNegotiatedVersions({ verificationCodeVersion: 3, keyDerivationVersion: 1 });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(UnsupportedVerificationRevisionError);
    expect(caught).toBeInstanceOf(PairingError); // still a pairing error to a catch-all
    const error = caught as UnsupportedVerificationRevisionError;
    expect(error.revision).toBe(3);
    expect(error.message).toMatch(/describes up to 2/);
    expect(error.code).toBe("UnsupportedVerificationRevisionError");
    expect(error.reason).toBe("unknown");
  });

  test("an attestation revision above 0 is refused on the init reply, before any code is shown", () => {
    // Google's `aeb`. There is no attestation this build could send for it, and sending none is refused
    // with detail 32 only after the person has confirmed on the handset.
    expect(() =>
      checkNegotiatedVersions({ verificationCodeVersion: 1, keyDerivationVersion: 1, attestationRevision: 0 }),
    ).not.toThrow();
    let caught: unknown;
    try {
      checkNegotiatedVersions({ verificationCodeVersion: 1, keyDerivationVersion: 1, attestationRevision: 1 });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(PairingError);
    expect((caught as PairingError).reason).toBe("attestation-required");
    expect((caught as PairingError).message).toMatch(/client-attestation revision 1/);
  });

  test("a key-derivation version above 1 is refused on the init reply, not after the person confirmed", () => {
    // Google's `$db`. This client otherwise consulted the version only when deriving keys after finish.
    expect(() =>
      checkNegotiatedVersions({ verificationCodeVersion: 1, keyDerivationVersion: 2 }),
    ).toThrow(PairingError);
    expect(() =>
      checkNegotiatedVersions({ verificationCodeVersion: 1, keyDerivationVersion: 2 }),
    ).toThrow(/key-derivation version 2/);
  });
});

describe("reading the sign-in response", () => {
  /** A response shaped as the live one: own device, registrations, then the token. */
  const response = (registrations: unknown[]) => [
    null,
    null,
    [[[16, "1234567890123456789", "GDitto"]], registrations, null, null],
    ["token-payload", "86400000000"],
  ];
  const b64 = (text: string) => Buffer.from(text, "utf8").toString("base64");

  test("the own device and the phone are read out", () => {
    const phoneId = "0f9c1b2a-3d4e-5f60-7182-93a4b5c6d7e8";
    const result = parseSignInGaiaResponse(
      response([
        [b64("other-registration"), null, null, 6],
        [b64(phoneId), null, null, 1], // role 1 marks the phone
        [b64("another"), null, null, 6],
      ]) as never,
    );
    expect(result.ownDevice).toEqual({ type: 16, sourceId: "1234567890123456789", network: "GDitto" });
    expect(result.phoneRegistrationId).toBe(phoneId);
    expect(result.tachyonToken).toBe("token-payload");
    expect(result.ttlMicros).toBe(86_400_000_000n);
  });

  test("no phone means null, not the first registration in the list", () => {
    // An account whose pairing was revoked reports no phone. Falling back to whatever else is present
    // would address a pairing request at the wrong entity, which the relay answers 404 to.
    const result = parseSignInGaiaResponse(
      response([
        [b64("a"), null, null, 6],
        [b64("b"), null, null, 6],
      ]) as never,
    );
    expect(result.phoneRegistrationId).toBeNull();
    expect(result.ownDevice).not.toBeNull();
  });

  test("the mobile identity is the own device with a lowercased source id", () => {
    // Sending an EMPTY mobile identity is refused HTTP 403 "The caller does not have permission", and
    // one sent with the lowercased source id is accepted. Both were measured.
    const own = { type: 16, sourceId: "AbCdEf123", network: "GDitto" };
    expect(mobileIdentity(own)).toEqual({ type: 16, sourceId: "abcdef123", network: "GDitto" });
  });

  test("a response with no token still refuses rather than yielding an empty credential", () => {
    expect(() => parseSignInGaiaResponse([null, null, null, null] as never)).toThrow(SignInError);
  });
});

/** Serialize a typed submessage back to bytes for comparison. */
function toBytes(message: unknown): Uint8Array {
  return toBinary(M_UEaSchema, message as never);
}
