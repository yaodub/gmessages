import { GmessagesError } from "../errors.js";
import {
  PRESENTED_COOKIES,
  missingRequired,
  narrowJar,
  type CookieJar,
} from "./cookies.js";
import { readRefreshKey, refreshKeyFingerprint, type RefreshKeyEncoding } from "../crypto/keys.js";
import {
  payloadKeyFingerprint,
  readPayloadKeys,
  type PayloadKeyEncoding,
} from "../crypto/payload-keys.js";
import { parseSessionFile, type DeviceIdentity, type PairingState, type SessionFs, type SessionState } from "./persist.js";

/**
 * The session file, with the one narrowing this module is allowed to make: `pairing` is never null.
 *
 * `SessionStore` accepts a null pairing because a first run has none. A conversion that produced
 * one would have moved nothing, so the absence of pairing material here is a refusal, not a state.
 */
export interface SessionFileV1 {
  readonly version: 1;
  readonly jar: CookieJar;
  readonly pairing: PairingState;
  readonly lastSeen: string | null;
}

/** Why a legacy-session import was refused. Read `SessionImportError.kind` to branch on it. */
export type SessionImportErrorKind =
  /** The file is not JSON at all. */
  | "not-json"
  /** JSON, but not an object where one is required. */
  | "not-an-object"
  /** A required path is absent. There is no default for any of them. */
  | "missing"
  /** Present, and the wrong JSON type for what it maps to. */
  | "wrong-type"
  /** Present and empty. The schema refuses every one of these at `min(1)`. */
  | "empty"
  /** An identifier arrived as a JSON number: `JSON.parse` has already rounded it. */
  | "rounded-number"
  /** The jar lacks a cookie measured as required. Named, because names are structural. */
  | "missing-cookies"
  /** The jar is DBSC device-bound (`__Secure-1PSIDRTS`) and cannot be rotated off-device. */
  | "device-bound"
  /** `keys.ts` or `payload-keys.ts` refused the mapped key material. */
  | "key-refused"
  /** The converted file does not load through the session store. */
  | "not-loadable"
  /** The destination already exists. Overwriting a secrets file is not this tool's call. */
  | "destination-exists";

/**
 * Why a legacy session file could not be moved into the session-file shape.
 *
 * Carries the legacy path and the SHAPE of what sat there, never the value. The one
 * thing it does chain is another module's message, and only from `keys.ts`, `payload-keys.ts`
 * and `persist.ts` — all three are built to carry shape and never material, and that property is
 * tested in their own suites. A parser's own error is never chained: `JSON.parse` quotes its input,
 * which here is account-wide secrets (`persist.ts` drops a cause for the same reason).
 */
export class SessionImportError extends GmessagesError {
  readonly kind: SessionImportErrorKind;
  /** Dotted path in the LEGACY file, so the reader knows which field to go look at. */
  readonly path: string;
  readonly saw: string;

  constructor(kind: SessionImportErrorKind, path: string, summary: string, saw: string) {
    super(`import-session: ${path} ${summary} (saw ${saw})`);
    this.name = "SessionImportError";
    this.kind = kind;
    this.path = path;
    this.saw = saw;
  }
}

/** Where each of the five pairing fields comes from, and where the jar comes from. */
export const LEGACY_PATHS = {
  jar: "cookies",
  tachyonToken: "tachyon_token",
  ecdsaRefreshKey: "refresh_key",
  aesKey: "request_crypto.aes_key",
  hmacKey: "request_crypto.hmac_key",
  pairingId: "pairing_id",
} as const;

/** Legacy top-level keys this module reads. Everything else is reported as dropped, never guessed. */
const CONSUMED_TOP_LEVEL = new Set<string>(["cookies", "tachyon_token", "refresh_key", "request_crypto", "pairing_id", "mobile", "dest_reg_id"]);

export interface FieldReport {
  /** Path in the legacy file. */
  readonly path: string;
  /** Path in the session file. */
  readonly target: string;
  readonly found: boolean;
  /** Length and alphabet class, or a container's size. Never a value. */
  readonly shape: string;
}

export interface ImportReport {
  readonly fields: readonly FieldReport[];
  /** Cookie names in the source that are not presented, plus any that were empty. Names only. */
  readonly droppedCookies: readonly string[];
  /** Legacy top-level keys with no slot in the session file. Recorded so "this client ignored this" stays visible. */
  readonly ignoredFields: readonly string[];
  readonly encodings: {
    readonly refresh: RefreshKeyEncoding;
    readonly aes: PayloadKeyEncoding;
    readonly hmac: PayloadKeyEncoding;
  };
  /** Safe to log: a converted file carrying the same three fingerprints carries the same keys. */
  readonly fingerprints: {
    readonly refresh: string;
    readonly aes: string;
    readonly hmac: string;
  };
}

/** Inputs to `convertLegacySession` — the browser-established session file and how to read/write it. */
export interface ConvertOptions {
  /**
   * A jar from somewhere other than the legacy file: a flat name-to-value map, the same shape
   * `cookies` has. The legacy file's own jar is as old as its pairing, and a live run needs a
   * fresh one, so the alternative is the operator hand-editing a secrets file.
   */
  readonly jar?: unknown;
}

/**
 * Map a parsed legacy session file into the session-file shape, refusing anything that cannot be mapped.
 *
 * Nothing here is defaulted, coerced or guessed. Every field is either present with the type its
 * target requires, or a typed error naming the legacy path and the shape that sat there. The one
 * transformation applied is structural and stated: a `refresh_key` OBJECT is serialized to the JSON
 * string `keys.ts` reads as its `jwk` form.
 */
export function convertLegacySession(legacy: unknown, options: ConvertOptions = {}): SessionFileV1 {
  const root = requireObject(legacy, "$");

  const jarSource = options.jar ?? root[LEGACY_PATHS.jar];
  const jarPath = options.jar === undefined ? LEGACY_PATHS.jar : "$ (jar file)";
  const jar = readJar(jarSource, jarPath);

  const crypto = requireObject(requirePresent(root["request_crypto"], "request_crypto"), "request_crypto");

  const pairing: PairingState = {
    tachyonToken: requireNonEmptyString(root[LEGACY_PATHS.tachyonToken], LEGACY_PATHS.tachyonToken),
    ecdsaRefreshKey: readStoredRefreshKey(root[LEGACY_PATHS.ecdsaRefreshKey], LEGACY_PATHS.ecdsaRefreshKey),
    aesKey: requireNonEmptyString(crypto["aes_key"], LEGACY_PATHS.aesKey),
    hmacKey: requireNonEmptyString(crypto["hmac_key"], LEGACY_PATHS.hmacKey),
    pairingId: requireIdString(root[LEGACY_PATHS.pairingId], LEGACY_PATHS.pairingId),
    // The device identity and destination registration id. Carried when the legacy
    // file has them and simply absent when it does not: a session that predates them still loads and
    // still streams, it just cannot issue an active read. Optional rather than required so importing
    // an older file is not turned into a refusal for a capability it never had.
    ...readDevice(root["mobile"]),
    ...(typeof root["dest_reg_id"] === "string" && root["dest_reg_id"] !== ""
      ? { destRegistrationId: root["dest_reg_id"] }
      : {}),
  };

  // The mapped material has to be readable by the two modules that will read it at startup, and
  // they are the ones asked rather than a copy of their rules living here. A key that decodes here
  // and not there would be a file this library refuses to open, produced by the tool built to produce one.
  readKeyMaterial(pairing);

  // No legacy field is a stream cursor. Null is the store's "no cursor" state, which is what a
  // freshly opened store already holds; inventing a cursor would ask Google to resume from a point
  // this account never reached.
  return { version: 1, jar, pairing, lastSeen: null };
}

/** The three readings, or a `key-refused` naming which field and why. */
function readKeyMaterial(pairing: PairingState): {
  readonly refresh: RefreshKeyEncoding;
  readonly aes: PayloadKeyEncoding;
  readonly hmac: PayloadKeyEncoding;
  readonly fingerprints: { readonly refresh: string; readonly aes: string; readonly hmac: string };
} {
  const refresh = attempt(LEGACY_PATHS.ecdsaRefreshKey, () => readRefreshKey(pairing.ecdsaRefreshKey));
  const payload = attempt("request_crypto", () => readPayloadKeys(pairing));
  return {
    refresh: refresh.encoding,
    aes: payload.enc.encoding,
    hmac: payload.hmac.encoding,
    fingerprints: {
      refresh: refreshKeyFingerprint(refresh.privateKey),
      aes: payloadKeyFingerprint(payload.enc.key),
      hmac: payloadKeyFingerprint(payload.hmac.key),
    },
  };
}

function attempt<T>(path: string, run: () => T): T {
  try {
    return run();
  } catch (error) {
    // Safe to chain, and ONLY from these modules: `RefreshKeyError` and `PayloadKeyError` are built
    // to carry shape and per-candidate outcomes and never material, and their own suites assert it.
    const detail = error instanceof Error ? error.message : String(error);
    throw new SessionImportError("key-refused", path, "is not key material this library can read", detail);
  }
}

/**
 * Read a stored refresh key, from either form the field is known to take.
 *
 * A **string** passes through untouched: whatever encoding it is in, `keys.ts` owns the question,
 * and re-encoding it here would produce a second reading of something already readable.
 * An **object** is the JWK the legacy writer stored structurally, and `keys.ts` reads a JWK only as
 * a JSON string, so this is the one place a conversion happens. `x` and `y` are carried through
 * rather than trimmed to `d`: they are the only cross-check `keys.ts` gets on a stored key,
 * and a JWK reduced to its scalar silently gives that up.
 *
 * There is deliberately no object arm for `aes_key` / `hmac_key`, though `payload-keys.ts` would
 * read a stringified `jwk-oct` just as happily. Nothing has ever been observed to write one, and an
 * accepted form is a liability until something produces it.
 */
function readStoredRefreshKey(value: unknown, path: string): string {
  const present = requirePresent(value, path);
  if (typeof present === "string") {
    if (present.trim() === "") throw new SessionImportError("empty", path, "is empty", "0 chars");
    return present;
  }
  if (typeof present === "object" && !Array.isArray(present)) {
    return JSON.stringify(present);
  }
  throw new SessionImportError(
    "wrong-type",
    path,
    "is neither a stored key string nor a JWK object",
    describeShape(present),
  );
}

/**
 * The legacy `mobile` object as the `DeviceIdentity`, or nothing when it is absent or unusable.
 *
 * `userID` arrives as a JSON NUMBER in the legacy file, so it is stringified from the raw text the
 * lossless reader kept rather than from a rounded double — the same hazard `pairingId` has, and the
 * reason both are decimal strings in the session file. A malformed `mobile` is dropped rather
 * than half-mapped: a device identity missing its source id would be refused by the relay anyway,
 * and inventing a field here would be worse than not sending one.
 */
function readDevice(value: unknown): { device?: DeviceIdentity } {
  if (!isRecord(value)) return {};
  const source = value;
  const userId = source["userID"];
  const sourceId = source["sourceID"];
  const network = source["network"];
  if (typeof sourceId !== "string" || sourceId === "") return {};
  if (typeof network !== "string" || network === "") return {};
  const id =
    typeof userId === "string" ? userId : typeof userId === "number" ? String(userId) : null;
  if (id === null || id === "") return {};
  return { device: { userId: id, sourceId, network } };
}

function readJar(value: unknown, path: string): CookieJar {
  const source = requireObject(requirePresent(value, path), path);
  const raw: Record<string, string> = {};
  for (const [name, cookie] of Object.entries(source)) {
    if (typeof cookie !== "string") {
      throw new SessionImportError(
        "wrong-type",
        `${path}.${name}`,
        "is not a cookie value",
        describeShape(cookie),
      );
    }
    raw[name] = cookie;
  }

  // DBSC gate, on the RAW jar — narrowJar would drop the marker. `__Secure-1PSIDRTS` means Chrome
  // has device-bound the session to a TPM/Secure-Enclave key; rotation then lives at
  // /RotateBoundCookies and no off-device client can advance it. Such a jar
  // authenticates but dies at ~2h, so refuse it at import with the fix named, rather than let it
  // fail silently later. Re-export from a non-DBSC browser.
  if (raw["__Secure-1PSIDRTS"]) {
    throw new SessionImportError(
      "device-bound",
      path,
      "is a DBSC device-bound session (has __Secure-1PSIDRTS) and cannot be rotated off-device; re-export from a non-DBSC browser",
      `${Object.keys(source).length} names`,
    );
  }

  // The jar is narrowed at every boundary and this is one. A cookie that is not presented cannot go
  // stale, and one never written to disk cannot leak from it.
  const jar = narrowJar(raw);
  const missing = missingRequired(jar);
  if (missing.length > 0) {
    throw new SessionImportError(
      "missing-cookies",
      path,
      `lacks required cookies (${missing.join(", ")})`,
      `${Object.keys(source).length} names, ${Object.keys(jar).length} presented`,
    );
  }
  return jar;
}

/**
 * A JSON object, narrowed without a cast.
 *
 * A type predicate rather than an assertion at each site: the check and the type then have one definition,
 * so they cannot drift, and the four `as Record<string, unknown>` casts this replaces cannot come back one
 * at a time.
 */
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requirePresent(value: unknown, path: string): NonNullable<unknown> {
  if (value === undefined || value === null) {
    throw new SessionImportError("missing", path, "is absent, and there is no default for it", describeShape(value));
  }
  return value;
}

function requireObject(value: unknown, path: string): Record<string, unknown> {
  const present = requirePresent(value, path);
  if (!isRecord(present)) {
    throw new SessionImportError("not-an-object", path, "is not a JSON object", describeShape(present));
  }
  return present;
}

function requireNonEmptyString(value: unknown, path: string): string {
  const present = requirePresent(value, path);
  if (typeof present !== "string") {
    throw new SessionImportError("wrong-type", path, "is not a string", describeShape(present));
  }
  if (present.trim() === "") {
    throw new SessionImportError("empty", path, "is empty", "0 chars");
  }
  return present;
}

/**
 * An identifier that stores as a decimal string because it may exceed 2^53.
 *
 * A JSON **number** here is refused rather than stringified. By the time this module sees it
 * `JSON.parse` has already rounded it, so `String(value)` would emit a plausible, wrong, permanent
 * id — the exact hazard the module chose a string representation to dissolve. The original digits are
 * in the file and unrecoverable from the parsed value, so the fix belongs there and this says so.
 */
function requireIdString(value: unknown, path: string): string {
  const present = requirePresent(value, path);
  if (typeof present === "number") {
    throw new SessionImportError(
      "rounded-number",
      path,
      "is a JSON number, and JSON.parse has already rounded it — quote it in the source file",
      describeShape(present),
    );
  }
  return requireNonEmptyString(present, path);
}

const ALPHABETS = {
  standard: /^[A-Za-z0-9+/]*={0,2}$/,
  url: /^[A-Za-z0-9\-_]*={0,2}$/,
} as const;

/**
 * Everything an error or a report may say about a value: its size and its alphabet
 * class. The same disclosure `keys.ts` and `payload-keys.ts` already make, and no more.
 */
export function describeShape(value: unknown): string {
  if (value === undefined) return "nothing";
  if (value === null) return "null";
  if (typeof value === "boolean") return "a boolean";
  if (typeof value === "number") {
    const digits = `${Math.abs(value)}`.replace(/[^0-9]/g, "").length;
    return `a number of ${digits} digits`;
  }
  if (Array.isArray(value)) return `an array of ${value.length}`;
  if (typeof value === "object") return `an object with ${Object.keys(value).length} keys`;
  if (typeof value !== "string") return typeof value;

  const length = `${value.length} chars`;
  if (value.startsWith("{")) return `${length}, JSON-shaped`;
  if (/^[0-9]+$/.test(value)) return `${length}, decimal digits`;
  if (/^[0-9a-fA-F]+$/.test(value)) return `${length}, hex alphabet`;
  if (ALPHABETS.standard.test(value)) return `${length}, standard base64 alphabet`;
  if (ALPHABETS.url.test(value)) return `${length}, base64url alphabet`;
  return `${length}, no recognised alphabet`;
}

/**
 * What is in the legacy file, per field, without converting anything and without throwing.
 *
 * This is the dry run, and it is the only thing safe to point at a real session file: it reports
 * presence and shape and nothing else, so it answers "will this convert" without any value
 * reaching a terminal, a log or a scrollback buffer.
 */
export function inspectLegacySession(legacy: unknown): readonly FieldReport[] {
  const root: Record<string, unknown> = isRecord(legacy) ? legacy : {};
  const crypto: Record<string, unknown> = isRecord(root["request_crypto"]) ? root["request_crypto"] : {};

  const at = (value: unknown, path: string, target: string): FieldReport => ({
    path,
    target,
    found: value !== undefined && value !== null,
    shape: describeShape(value),
  });

  return [
    at(root[LEGACY_PATHS.jar], LEGACY_PATHS.jar, "jar"),
    at(root[LEGACY_PATHS.tachyonToken], LEGACY_PATHS.tachyonToken, "pairing.tachyonToken"),
    at(root[LEGACY_PATHS.ecdsaRefreshKey], LEGACY_PATHS.ecdsaRefreshKey, "pairing.ecdsaRefreshKey"),
    at(crypto["aes_key"], LEGACY_PATHS.aesKey, "pairing.aesKey"),
    at(crypto["hmac_key"], LEGACY_PATHS.hmacKey, "pairing.hmacKey"),
    at(root[LEGACY_PATHS.pairingId], LEGACY_PATHS.pairingId, "pairing.pairingId"),
  ];
}

/** The session file's on-disk rendering: two-space JSON, one trailing newline. */
export function serializeSessionFile(file: SessionFileV1): string {
  return `${JSON.stringify(file, null, 2)}\n`;
}

/**
 * Prove the converted text loads through the real parser, so the check is the consumer's own schema
 * rather than a second copy of it. A converter that emits a blob this library would refuse has failed.
 * `parseSessionFile` keeps its errors to issue paths and codes (never file contents), so the detail is
 * safe to chain where a raw parser's would not be.
 */
export function assertLoadsThroughStore(text: string): SessionFileV1 {
  let state: SessionState;
  try {
    state = parseSessionFile(text);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new SessionImportError("not-loadable", "$", "does not load through the session parser", detail);
  }

  if (state.pairing === null) {
    throw new SessionImportError("not-loadable", "$", "round-tripped without a pairing", "pairing null");
  }
  return { version: 1, jar: state.jar, pairing: state.pairing, lastSeen: state.lastSeen };
}

export interface ImportOptions {
  readonly fs: SessionFs;
  /** The legacy file. Read, never written. */
  readonly from: string;
  /** The session file to write. Refused if it already exists. */
  readonly to: string;
  /** Optional flat name-to-value jar, replacing the legacy file's own. */
  readonly jarPath?: string;
  /** Convert and validate, write nothing. */
  readonly dryRun?: boolean;
}

export interface ImportResult {
  readonly report: ImportReport;
  readonly file: SessionFileV1;
  readonly written: boolean;
}

/**
 * Read a legacy session file, map it, prove the result loads, and write it out.
 *
 * The write is atomic: a temp file and a rename, because a torn secrets file costs a manual
 * re-auth. An existing destination is refused outright rather than overwritten behind a
 * flag: the file being replaced may hold the only copy of a pairing, and "remove it yourself" is a
 * decision that belongs to whoever owns the account.
 */
export async function importSession(options: ImportOptions): Promise<ImportResult> {
  const legacy = await readJsonFile(options.fs, options.from, "the legacy session file");
  const jar =
    options.jarPath === undefined
      ? undefined
      : await readJsonFile(options.fs, options.jarPath, "the jar file");

  const converted = convertLegacySession(legacy, jar === undefined ? {} : { jar });
  const text = serializeSessionFile(converted);
  // The RESULT is what the store read back, not what this module built. That makes the
  // validation load-bearing by construction: a later edit cannot drop the check without the
  // compiler noticing, which is the lesson about constants nothing reads.
  const file = assertLoadsThroughStore(text);

  const source = requireObject(legacy, "$");
  const material = readKeyMaterial(file.pairing);
  const jarSource = jar ?? source[LEGACY_PATHS.jar];
  const sourceJarNames =
    typeof jarSource === "object" && jarSource !== null ? Object.keys(jarSource) : [];

  const report: ImportReport = {
    fields: inspectLegacySession(legacy),
    droppedCookies: sourceJarNames.filter((name) => file.jar[name] === undefined),
    ignoredFields: Object.keys(source).filter((key) => !CONSUMED_TOP_LEVEL.has(key)),
    encodings: { refresh: material.refresh, aes: material.aes, hmac: material.hmac },
    fingerprints: material.fingerprints,
  };

  if (options.dryRun === true) return { report, file, written: false };

  if ((await options.fs.readFile(options.to)) !== null) {
    throw new SessionImportError(
      "destination-exists",
      options.to,
      "already exists — remove it yourself if you mean to replace it",
      "a file",
    );
  }
  const temp = `${options.to}.tmp`;
  await options.fs.writeFile(temp, text);
  await options.fs.rename(temp, options.to);
  return { report, file, written: true };
}

async function readJsonFile(fs: SessionFs, path: string, what: string): Promise<unknown> {
  const raw = await fs.readFile(path);
  if (raw === null) {
    throw new SessionImportError("missing", path, `is ${what}, and it does not exist`, "no such file");
  }
  try {
    return JSON.parse(raw);
  } catch {
    // The cause is dropped on purpose: V8's JSON.parse error embeds a snippet of its input, and
    // this input is account-wide secrets.
    throw new SessionImportError("not-json", path, "is not valid JSON", `${raw.length} chars`);
  }
}

/**
 * The report as lines, and the only rendering of it that exists.
 *
 * Presence, shape, encoding and the two safe fingerprints. Never a cookie value, never a token,
 * never key material, and never a legacy field's contents — a converter whose whole subject is
 * secrets has exactly one job at the terminal, which is to not print them.
 */
export function describeImport(report: ImportReport, withFingerprints = true): readonly string[] {
  const lines = report.fields.map(
    (field) =>
      `${field.found ? "found  " : "ABSENT "} ${field.path} -> ${field.target}: ${field.shape}`,
  );
  lines.push(
    `encodings: refresh=${report.encodings.refresh} aes=${report.encodings.aes} hmac=${report.encodings.hmac}`,
  );
  if (withFingerprints) {
    lines.push(
      `fingerprints: refresh=${report.fingerprints.refresh} aes=${report.fingerprints.aes} hmac=${report.fingerprints.hmac}`,
    );
  }
  lines.push(`cookies dropped (not presented, or empty): ${report.droppedCookies.join(", ") || "none"}`);
  lines.push(`legacy fields with no slot in 006: ${report.ignoredFields.join(", ") || "none"}`);
  lines.push(`presented cookie names 001 expects: ${PRESENTED_COOKIES.length}`);
  return lines;
}
