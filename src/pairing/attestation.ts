// The browser attestation Google's web client attaches to `Registration/SignInGaia`.
//
// Since build 20261201 Google's client runs BotGuard, its in-browser anti-abuse program, and puts the
// result at field 39 of the sign-in's inner message. Since mid-December 2026 the relay refuses some
// accounts' sign-in without one: gRPC PERMISSION_DENIED with TachyonError 49.
//
// This library does not run BotGuard and cannot: the program inspects the browser it runs in. What it
// can do is CARRY an attestation a person produced in their own browser, signed in to the account being
// paired, and say so. Nothing here mints, replays or fabricates one. The shape below is read from
// Google's client (`_.aI`, the bundle, L61962-62018), which builds the same message.

import { GmessagesError } from "../errors.js";

/** An attestation in a shape this client cannot read or will not send. */
export class AttestationFormatError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "AttestationFormatError";
  }
}

/**
 * A BotGuard attestation produced in a real browser, and what that browser called itself.
 *
 * `snapshot` is opaque: it is whatever Google's program returned. `nonce` is the random string the
 * snapshot was bound to, sent beside it so the relay can recompute the binding. The browser identity is
 * here because the attestation describes one particular browser, and the request that carries it should
 * not claim to be a different one.
 */
export interface BrowserAttestation {
  readonly snapshot: string;
  readonly nonce: string;
  /** The minting browser's `navigator.userAgent`. */
  readonly userAgent?: string;
  /** The minting browser's client hints. Absent in browsers that have none (Firefox, Safari). */
  readonly clientHints?: BrowserClientHints;
}

/** `Sec-CH-UA*` values, already in header form. */
export interface BrowserClientHints {
  readonly secChUa?: string;
  readonly secChUaMobile?: string;
  readonly secChUaPlatform?: string;
}

/** `_.n(A, 1, x.v8)` — the snapshot string. */
const TOKEN_SNAPSHOT_FIELD = 1;
/** `_.Ps(N, 2, (new TextEncoder).encode(x.w8))` — the nonce, as UTF-8 bytes. */
const TOKEN_NONCE_FIELD = 2;
/** `_.jq(ea, 3, 1)` — unconditional. */
const TOKEN_KIND_FIELD = 3;
const TOKEN_KIND = 1;
/** `t.Vj && _.lq(qa, 4, !0)` — set only when this request answers a challenge. */
const TOKEN_RETRY_FIELD = 4;

/** Generous bounds. A snapshot is a few kilobytes; anything far past that is not one. */
const MAX_SNAPSHOT_CHARS = 65_536;
const MAX_NONCE_CHARS = 128;
const MAX_HEADER_CHARS = 1024;

/**
 * The attestation as the pblite message Google's client builds, for field 39 of the sign-in's inner
 * message.
 *
 * `retry` marks a request that answers a challenge. Google's client sets it on the attempt that follows
 * a TachyonError 49 and leaves it off the first.
 */
export function encodeAttestation(attestation: BrowserAttestation, retry: boolean): unknown[] {
  const message: unknown[] = [];
  message[TOKEN_SNAPSHOT_FIELD - 1] = attestation.snapshot;
  // A bytes field: pblite carries it base64.
  message[TOKEN_NONCE_FIELD - 1] = Buffer.from(attestation.nonce, "utf8").toString("base64");
  message[TOKEN_KIND_FIELD - 1] = TOKEN_KIND;
  // A bool is the NUMBER 1 in pblite, and a false one is absent.
  if (retry) message[TOKEN_RETRY_FIELD - 1] = 1;
  return message;
}

/**
 * The request headers that make the attested sign-in name the browser that minted the attestation.
 *
 * Only what the browser reported is set. A browser without client hints yields a user agent alone, and
 * the transport's own `sec-ch-ua*` defaults, if it has any, are left as they are.
 */
export function attestationHeaders(attestation: BrowserAttestation): Record<string, string> {
  const headers: Record<string, string> = {};
  if (attestation.userAgent) headers["user-agent"] = attestation.userAgent;
  const hints = attestation.clientHints;
  if (hints?.secChUa) headers["sec-ch-ua"] = hints.secChUa;
  if (hints?.secChUaMobile) headers["sec-ch-ua-mobile"] = hints.secChUaMobile;
  if (hints?.secChUaPlatform) headers["sec-ch-ua-platform"] = hints.secChUaPlatform;
  return headers;
}

function boundedString(value: unknown, name: string, max: number): string | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value !== "string") throw new AttestationFormatError(`attestation: ${name} is not a string`);
  if (value.length > max) throw new AttestationFormatError(`attestation: ${name} is longer than ${max}`);
  // Header values and the nonce are single-line by construction; a line break is a paste gone wrong.
  if (/[\r\n]/.test(value)) throw new AttestationFormatError(`attestation: ${name} contains a line break`);
  return value;
}

/**
 * Read the JSON the browser-side script prints into a {@link BrowserAttestation}.
 *
 * Accepts the object or its JSON text. A script that failed prints `{"error": "..."}`, which is reported
 * as itself rather than as a missing field.
 */
export function parseBrowserAttestation(input: unknown): BrowserAttestation {
  let value: unknown = input;
  if (typeof input === "string") {
    try {
      value = JSON.parse(input.trim());
    } catch {
      // The parse error is not chained: it would quote the pasted text.
      throw new AttestationFormatError("attestation: the pasted text is not JSON");
    }
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new AttestationFormatError("attestation: expected a JSON object");
  }
  const record = value as Record<string, unknown>;
  if (typeof record["error"] === "string" && record["error"] !== "") {
    throw new AttestationFormatError(`attestation: the browser script reported: ${record["error"].slice(0, 200)}`);
  }
  const snapshot = boundedString(record["snapshot"], "snapshot", MAX_SNAPSHOT_CHARS);
  const nonce = boundedString(record["nonce"], "nonce", MAX_NONCE_CHARS);
  if (snapshot === undefined) throw new AttestationFormatError("attestation: no snapshot");
  if (nonce === undefined) throw new AttestationFormatError("attestation: no nonce");

  const userAgent = boundedString(record["userAgent"], "userAgent", MAX_HEADER_CHARS);
  const rawHints = record["clientHints"];
  let clientHints: BrowserClientHints | undefined;
  if (typeof rawHints === "object" && rawHints !== null && !Array.isArray(rawHints)) {
    const hints = rawHints as Record<string, unknown>;
    const secChUa = boundedString(hints["secChUa"], "clientHints.secChUa", MAX_HEADER_CHARS);
    const secChUaMobile = boundedString(hints["secChUaMobile"], "clientHints.secChUaMobile", MAX_HEADER_CHARS);
    const secChUaPlatform = boundedString(hints["secChUaPlatform"], "clientHints.secChUaPlatform", MAX_HEADER_CHARS);
    if (secChUa !== undefined || secChUaMobile !== undefined || secChUaPlatform !== undefined) {
      clientHints = {
        ...(secChUa !== undefined ? { secChUa } : {}),
        ...(secChUaMobile !== undefined ? { secChUaMobile } : {}),
        ...(secChUaPlatform !== undefined ? { secChUaPlatform } : {}),
      };
    }
  }
  return {
    snapshot,
    nonce,
    ...(userAgent !== undefined ? { userAgent } : {}),
    ...(clientHints !== undefined ? { clientHints } : {}),
  };
}
