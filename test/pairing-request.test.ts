// The pairing request and the sign-in response reading, against what a live pairing showed.
//
// These facts came off the wire rather than out of a descriptor, so there is no oracle to probe: nothing
// channel action 44 travels on, or that the mobile identity has to be populated. What each assertion
// pins is a specific refusal that a real request earned, so a regression here reproduces a 403 or a 404
// rather than a type error.

import { describe, expect, test } from "vitest";
import { fromBinary, toBinary } from "@bufbuild/protobuf";
import { M_ctSchema, M_UEaSchema } from "../src/protocol/gen/bugle_pb.js";
import {
  buildPairingRequest,
  checkPairingResponse,
  DEFAULT_BROWSER_DETAILS,
  PAIRING_FINISH_CHANNEL,
  PAIRING_INIT_CHANNEL,
  PAIRING_TTL_MICROS,
  PairingError,
} from "../src/pairing/request.js";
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
    expect(init.f5).toBe(1);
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
    // the lowercasing is what the reference does. Both were measured.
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
