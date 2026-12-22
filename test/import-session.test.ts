// Verified offline: an injected filesystem, no network, no account.
//
// EVERY fixture here is synthetic and obviously so. The three pieces of key material are byte
// patterns (0x11 / 0x22 / 0x33), which makes an aes/hmac swap visible as a value comparison rather
// than something only a phone could notice, and the pairing id is 2^53 + 1 so a converter that lets
// it pass through JSON as a number rounds it where a test can see. No value from any real session
// file appears in this tree.

import { describe, expect, test } from "vitest";
import { p256 } from "@noble/curves/nist.js";
import { hexToBytes } from "@noble/hashes/utils.js";
import { PRESENTED_COOKIES } from "../src/session/cookies.js";
import {
  LEGACY_PATHS,
  SessionImportError,
  assertLoadsThroughStore,
  convertLegacySession,
  describeImport,
  describeShape,
  importSession,
  inspectLegacySession,
  serializeSessionFile,
  type SessionImportErrorKind,
} from "../src/session/import.js";
import { readRefreshKey, refreshKeyFingerprint } from "../src/crypto/keys.js";
import { payloadKeyFingerprint, readPayloadKeys } from "../src/crypto/payload-keys.js";
import type { SessionFs } from "../src/session/persist.js";

const REFRESH_SCALAR = hexToBytes("11".repeat(32));
const AES_BYTES = hexToBytes("22".repeat(32));
const HMAC_BYTES = hexToBytes("33".repeat(32));

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");
const b64url = (bytes: Uint8Array): string =>
  Buffer.from(bytes).toString("base64url").replace(/=+$/, "");

const PUBLIC_POINT = p256.getPublicKey(REFRESH_SCALAR, false);
const REFRESH_JWK = {
  kty: "EC",
  crv: "P-256",
  d: b64url(REFRESH_SCALAR),
  x: b64url(PUBLIC_POINT.slice(1, 33)),
  y: b64url(PUBLIC_POINT.slice(33, 65)),
};

/** 2^53 + 1: the value that proves the id never became a JS number on the way through. */
const PAIRING_ID = "9007199254740993";
const TOKEN = Buffer.from("synthetic-tachyon-token-not-a-real-one").toString("base64");

const COOKIE_VALUES: Record<string, string> = Object.fromEntries(
  PRESENTED_COOKIES.map((name) => [name, `synthetic-${name}-value`]),
);

interface Legacy {
  [key: string]: unknown;
}

function legacyFile(): Legacy {
  return {
    request_crypto: { aes_key: b64(AES_BYTES), hmac_key: b64(HMAC_BYTES) },
    refresh_key: { ...REFRESH_JWK },
    browser: { userID: 42, sourceID: "synthetic-source-id", network: "fake" },
    mobile: { userID: 42, sourceID: "synthetic-source-id-2", network: "fake" },
    tachyon_token: TOKEN,
    tachyon_expiry: "2020-03-17T11:22:33Z",
    tachyon_ttl: 86412345678,
    session_id: "synthetic-session-id",
    dest_reg_id: "synthetic-dest-reg-id",
    pairing_id: PAIRING_ID,
    cookies: { ...COOKIE_VALUES },
  };
}

/** Every synthetic secret, for the sweep that says no error message carries one. */
const SECRETS = [
  b64(AES_BYTES),
  b64(HMAC_BYTES),
  REFRESH_JWK.d,
  REFRESH_JWK.x,
  REFRESH_JWK.y,
  TOKEN,
  ...Object.values(COOKIE_VALUES),
];

class FakeFs implements SessionFs {
  files = new Map<string, string>();
  ops: string[] = [];

  async readFile(path: string): Promise<string | null> {
    return this.files.get(path) ?? null;
  }

  async writeFile(path: string, data: string): Promise<void> {
    this.ops.push(`write ${path}`);
    this.files.set(path, data);
  }

  async rename(from: string, to: string): Promise<void> {
    this.ops.push(`rename ${from} -> ${to}`);
    const data = this.files.get(from);
    if (data === undefined) throw new Error(`injected fs: rename of missing ${from}`);
    this.files.delete(from);
    this.files.set(to, data);
  }
}

function refusal(run: () => unknown): SessionImportError {
  let caught: unknown;
  try {
    run();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(SessionImportError);
  return caught as SessionImportError;
}

async function refusalAsync(run: () => Promise<unknown>): Promise<SessionImportError> {
  let caught: unknown;
  try {
    await run();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(SessionImportError);
  return caught as SessionImportError;
}

function expectKind(error: SessionImportError, kind: SessionImportErrorKind, path: string): void {
  expect(error.kind).toBe(kind);
  expect(error.path).toBe(path);
}

describe("the mapping", () => {
  test("a complete legacy file converts into the session store's shape", () => {
    const file = convertLegacySession(legacyFile());
    expect(file.version).toBe(1);
    expect(file.lastSeen).toBeNull();
    expect(Object.keys(file)).toEqual(["version", "jar", "pairing", "lastSeen"]);
    // The device identity and the destination registration id are both optional.
    expect(Object.keys(file.pairing).sort()).toEqual([
      "aesKey",
      "destRegistrationId",
      "device",
      "ecdsaRefreshKey",
      "hmacKey",
      "pairingId",
      "tachyonToken",
    ]);
  });

  test("the token and the pairing id are carried across verbatim", () => {
    const file = convertLegacySession(legacyFile());
    expect(file.pairing.tachyonToken).toBe(TOKEN);
    expect(file.pairing.pairingId).toBe(PAIRING_ID);
  });

  test("aes_key and hmac_key land in their OWN slots, which a round trip could not tell", () => {
    // The two byte patterns differ, so a converter that swapped the fields would fail here rather
    // than only on the phone.
    const file = convertLegacySession(legacyFile());
    const keys = readPayloadKeys(file.pairing);
    expect(Buffer.from(keys.enc.key).toString("hex")).toBe("22".repeat(32));
    expect(Buffer.from(keys.hmac.key).toString("hex")).toBe("33".repeat(32));
  });

  test("a refresh_key OBJECT becomes the JSON string keys.ts reads as a jwk", () => {
    const file = convertLegacySession(legacyFile());
    expect(file.pairing.ecdsaRefreshKey.startsWith("{")).toBe(true);
    const reading = readRefreshKey(file.pairing.ecdsaRefreshKey);
    expect(reading.encoding).toBe("jwk");
    expect(Buffer.from(reading.privateKey).toString("hex")).toBe("11".repeat(32));
  });

  test("the converted JWK keeps x and y, the only cross-check keys.ts gets", () => {
    const file = convertLegacySession(legacyFile());
    const jwk = JSON.parse(file.pairing.ecdsaRefreshKey) as Record<string, unknown>;
    expect(jwk["x"]).toBe(REFRESH_JWK.x);
    expect(jwk["y"]).toBe(REFRESH_JWK.y);
    expect(jwk["crv"]).toBe("P-256");
  });

  test("a refresh_key STRING passes through untouched, never re-encoded", () => {
    const legacy = legacyFile();
    const stored = Buffer.from(REFRESH_SCALAR).toString("hex");
    legacy["refresh_key"] = stored;
    const file = convertLegacySession(legacy);
    expect(file.pairing.ecdsaRefreshKey).toBe(stored);
    expect(readRefreshKey(file.pairing.ecdsaRefreshKey).encoding).toBe("hex");
  });

  test("lastSeen is null: no legacy field is a stream cursor", () => {
    const legacy = legacyFile();
    legacy["last_seen"] = "123456789";
    expect(convertLegacySession(legacy).lastSeen).toBeNull();
  });

  test("the jar is narrowed to the cookies the jar presents", () => {
    const legacy = legacyFile();
    (legacy["cookies"] as Record<string, string>)["NID"] = "synthetic-NID-value";
    (legacy["cookies"] as Record<string, string>)["__Secure-3PSIDCC"] = "synthetic-sidcc";
    const file = convertLegacySession(legacy);
    expect(Object.keys(file.jar).sort()).toEqual([...PRESENTED_COOKIES].sort());
  });

  test("a jar override replaces the cookies and leaves the pairing alone", () => {
    const fresh = Object.fromEntries(
      PRESENTED_COOKIES.map((name) => [name, `fresh-${name}-value`]),
    );
    const file = convertLegacySession(legacyFile(), { jar: fresh });
    expect(file.jar["SAPISID"]).toBe("fresh-SAPISID-value");
    expect(file.pairing.pairingId).toBe(PAIRING_ID);
  });
});

describe("refusals — a field that cannot be mapped is named, never defaulted", () => {
  test("a pairing_id that arrived as a JSON number is refused, not stringified", () => {
    const legacy = legacyFile();
    legacy["pairing_id"] = 9007199254740993;
    const error = refusal(() => convertLegacySession(legacy));
    expectKind(error, "rounded-number", "pairing_id");
    expect(error.message).toContain("already rounded");
  });

  // Every required path, absent, asserted for the KIND as well as the path. Without the kind,
  // an absent refresh_key defaulted to a placeholder is refused downstream as
  // `key-refused`, which sends the reader hunting an encoding problem in a field that is not there.
  const ABSENT: Array<[string, string, (legacy: Legacy) => void]> = [
    ["cookies", LEGACY_PATHS.jar, (l) => delete l["cookies"]],
    ["tachyon_token", LEGACY_PATHS.tachyonToken, (l) => delete l["tachyon_token"]],
    ["refresh_key", LEGACY_PATHS.ecdsaRefreshKey, (l) => delete l["refresh_key"]],
    ["pairing_id", LEGACY_PATHS.pairingId, (l) => delete l["pairing_id"]],
    ["request_crypto", "request_crypto", (l) => delete l["request_crypto"]],
    ["aes_key", LEGACY_PATHS.aesKey, (l) => {
      delete (l["request_crypto"] as Record<string, unknown>)["aes_key"];
    }],
    ["hmac_key", LEGACY_PATHS.hmacKey, (l) => {
      delete (l["request_crypto"] as Record<string, unknown>)["hmac_key"];
    }],
  ];

  for (const [name, path, remove] of ABSENT) {
    test(`an absent ${name} is refused as missing, at its own path`, () => {
      const legacy = legacyFile();
      remove(legacy);
      expectKind(refusal(() => convertLegacySession(legacy)), "missing", path);
    });

    test(`a null ${name} is refused as missing, not read as a value`, () => {
      const legacy = legacyFile();
      remove(legacy);
      const [head, ...rest] = path.split(".");
      const target = rest.length === 0 ? legacy : (legacy[head!] as Record<string, unknown>);
      target[rest.length === 0 ? head! : rest[0]!] = null;
      expectKind(refusal(() => convertLegacySession(legacy)), "missing", path);
    });
  }

  test("an absent request_crypto is refused by name", () => {
    const legacy = legacyFile();
    delete legacy["request_crypto"];
    expectKind(refusal(() => convertLegacySession(legacy)), "missing", "request_crypto");
  });

  test("an absent aes_key is refused by its dotted legacy path", () => {
    const legacy = legacyFile();
    delete (legacy["request_crypto"] as Record<string, unknown>)["aes_key"];
    expectKind(refusal(() => convertLegacySession(legacy)), "missing", LEGACY_PATHS.aesKey);
  });

  test("an empty hmac_key is refused as empty, not carried as a string the store would reject later", () => {
    const legacy = legacyFile();
    (legacy["request_crypto"] as Record<string, unknown>)["hmac_key"] = "";
    expectKind(refusal(() => convertLegacySession(legacy)), "empty", LEGACY_PATHS.hmacKey);
  });

  test("an empty tachyon_token is refused", () => {
    const legacy = legacyFile();
    legacy["tachyon_token"] = "";
    expectKind(refusal(() => convertLegacySession(legacy)), "empty", LEGACY_PATHS.tachyonToken);
  });

  test("a numeric tachyon_token is a type error, naming the shape", () => {
    const legacy = legacyFile();
    legacy["tachyon_token"] = 12345;
    const error = refusal(() => convertLegacySession(legacy));
    expectKind(error, "wrong-type", LEGACY_PATHS.tachyonToken);
    expect(error.saw).toBe("a number of 5 digits");
  });

  test("a refresh_key that is neither a string nor an object is a type error", () => {
    const legacy = legacyFile();
    legacy["refresh_key"] = [1, 2, 3];
    const error = refusal(() => convertLegacySession(legacy));
    expectKind(error, "wrong-type", LEGACY_PATHS.ecdsaRefreshKey);
    expect(error.saw).toBe("an array of 3");
  });

  test("an absent cookies map is refused", () => {
    const legacy = legacyFile();
    delete legacy["cookies"];
    expectKind(refusal(() => convertLegacySession(legacy)), "missing", LEGACY_PATHS.jar);
  });

  test("a jar missing a required cookie is refused, and the NAMES are reported", () => {
    const legacy = legacyFile();
    delete (legacy["cookies"] as Record<string, string>)["__Secure-1PSIDTS"];
    const error = refusal(() => convertLegacySession(legacy));
    expectKind(error, "missing-cookies", LEGACY_PATHS.jar);
    expect(error.message).toContain("__Secure-1PSIDTS");
  });

  test("a DBSC device-bound jar is refused at import, naming the fix", () => {
    // `__Secure-1PSIDRTS` means Chrome bound the session to a device key; rotation moved to
    // /RotateBoundCookies and no off-device client can advance it. It would
    // authenticate and then die at ~2h, so refuse it up front. `narrowJar` drops the marker, so this has
    // to be caught on the RAW jar.
    const legacy = legacyFile();
    (legacy["cookies"] as Record<string, string>)["__Secure-1PSIDRTS"] = "sidts-CjYB-device-bound";
    const error = refusal(() => convertLegacySession(legacy));
    expectKind(error, "device-bound", LEGACY_PATHS.jar);
    expect(error.message).toMatch(/non-DBSC browser/);
  });

  test("a required cookie present but EMPTY counts as missing, not as a credential", () => {
    const legacy = legacyFile();
    (legacy["cookies"] as Record<string, string>)["SAPISID"] = "";
    const error = refusal(() => convertLegacySession(legacy));
    expectKind(error, "missing-cookies", LEGACY_PATHS.jar);
    expect(error.message).toContain("SAPISID");
  });

  test("a cookie whose value is not a string is refused by name", () => {
    const legacy = legacyFile();
    (legacy["cookies"] as Record<string, unknown>)["SID"] = { value: "x" };
    expectKind(refusal(() => convertLegacySession(legacy)), "wrong-type", "cookies.SID");
  });

  test("a top-level array is not a session file", () => {
    expectKind(refusal(() => convertLegacySession([1, 2, 3])), "not-an-object", "$");
  });

  test("a null legacy file is refused", () => {
    expectKind(refusal(() => convertLegacySession(null)), "missing", "$");
  });

  test("a jar override that is not an object is refused", () => {
    expectKind(
      refusal(() => convertLegacySession(legacyFile(), { jar: "SID=value" })),
      "not-an-object",
      "$ (jar file)",
    );
  });
});

describe("refusals — key material the consumers will not read", () => {
  test("a JWK whose d does not derive x/y is refused before the file is written", () => {
    const legacy = legacyFile();
    const other = p256.getPublicKey(AES_BYTES, false);
    legacy["refresh_key"] = {
      ...REFRESH_JWK,
      x: b64url(other.slice(1, 33)),
      y: b64url(other.slice(33, 65)),
    };
    const error = refusal(() => convertLegacySession(legacy));
    expectKind(error, "key-refused", LEGACY_PATHS.ecdsaRefreshKey);
  });

  test("a refresh key on another curve is refused", () => {
    const legacy = legacyFile();
    legacy["refresh_key"] = { ...REFRESH_JWK, crv: "P-384" };
    expectKind(refusal(() => convertLegacySession(legacy)), "key-refused", LEGACY_PATHS.ecdsaRefreshKey);
  });

  test("an aes_key that decodes to 16 bytes is refused, not accepted as AES-128", () => {
    const legacy = legacyFile();
    (legacy["request_crypto"] as Record<string, unknown>)["aes_key"] = b64(AES_BYTES.slice(0, 16));
    const error = refusal(() => convertLegacySession(legacy));
    expectKind(error, "key-refused", "request_crypto");
    expect(error.message).toContain("aesKey");
  });

  test("a non-canonical base64 hmac_key is refused rather than silently rounded", () => {
    const legacy = legacyFile();
    // Trailing bits that are not zero: `Buffer.from` rounds this, a canonical re-encode does not.
    (legacy["request_crypto"] as Record<string, unknown>)["hmac_key"] = `${b64(HMAC_BYTES).slice(0, -2)}zz`;
    const error = refusal(() => convertLegacySession(legacy));
    expectKind(error, "key-refused", "request_crypto");
    expect(error.message).toContain("hmacKey");
  });

  test("a refresh key that is a plausible string in no recognised encoding is refused", () => {
    const legacy = legacyFile();
    legacy["refresh_key"] = "not-a-key-in-any-encoding!!";
    expectKind(refusal(() => convertLegacySession(legacy)), "key-refused", LEGACY_PATHS.ecdsaRefreshKey);
  });
});

describe("round trip through the real session store", () => {
  test("every field survives the write and the load, byte for byte", async () => {
    const file = convertLegacySession(legacyFile());
    const reloaded = await assertLoadsThroughStore(serializeSessionFile(file));
    expect(reloaded).toEqual(file);
  });

  test("the 2^53 + 1 pairing id survives as an exact decimal string", async () => {
    const reloaded = await assertLoadsThroughStore(
      serializeSessionFile(convertLegacySession(legacyFile())),
    );
    expect(reloaded.pairing.pairingId).toBe(PAIRING_ID);
    // The falsifier, not a restatement: a value that ever became a JS number reloads as
    // "9007199254740992", one short, and every later request would carry the wrong pairing.
    expect(reloaded.pairing.pairingId).not.toBe(String(Number(PAIRING_ID)));
  });

  test("the key material reloads to the same bytes it went in as", async () => {
    const reloaded = await assertLoadsThroughStore(
      serializeSessionFile(convertLegacySession(legacyFile())),
    );
    const refresh = readRefreshKey(reloaded.pairing.ecdsaRefreshKey);
    const payload = readPayloadKeys(reloaded.pairing);
    expect(refreshKeyFingerprint(refresh.privateKey)).toBe(refreshKeyFingerprint(REFRESH_SCALAR));
    expect(payloadKeyFingerprint(payload.enc.key)).toBe(payloadKeyFingerprint(AES_BYTES));
    expect(payloadKeyFingerprint(payload.hmac.key)).toBe(payloadKeyFingerprint(HMAC_BYTES));
  });

  test("the jar reloads with every presented cookie intact", async () => {
    const reloaded = await assertLoadsThroughStore(
      serializeSessionFile(convertLegacySession(legacyFile())),
    );
    for (const name of PRESENTED_COOKIES) {
      expect(reloaded.jar[name]).toBe(COOKIE_VALUES[name]);
    }
  });

  test("the store's own loader is the authority: a file it refuses is reported as not-loadable", async () => {
    const error = await refusalAsync(async () =>
      assertLoadsThroughStore(JSON.stringify({ version: 2, jar: {}, pairing: null, lastSeen: null })),
    );
    expectKind(error, "not-loadable", "$");
  });

  test("a converted file that lost its pairing does not pass as loadable", async () => {
    const error = await refusalAsync(async () =>
      assertLoadsThroughStore(JSON.stringify({ version: 1, jar: {}, pairing: null, lastSeen: null })),
    );
    expectKind(error, "not-loadable", "$");
    expect(error.message).toContain("pairing");
  });

  test("the serialized form is the store's own: two-space JSON, one trailing newline", () => {
    const text = serializeSessionFile(convertLegacySession(legacyFile()));
    expect(text.endsWith("}\n")).toBe(true);
    expect(text).toContain('\n  "version": 1');
  });
});

describe("importSession", () => {
  const FROM = "/legacy/session.json";
  const TO = "/state/session.json";

  function withLegacy(overrides: Legacy = {}): FakeFs {
    const fs = new FakeFs();
    fs.files.set(FROM, JSON.stringify({ ...legacyFile(), ...overrides }, null, 2));
    return fs;
  }

  test("writes through a temp file and a rename, never in place", async () => {
    const fs = withLegacy();
    const result = await importSession({ fs, from: FROM, to: TO });
    expect(result.written).toBe(true);
    expect(fs.ops).toEqual([`write ${TO}.tmp`, `rename ${TO}.tmp -> ${TO}`]);
    expect(fs.files.has(`${TO}.tmp`)).toBe(false);
  });

  test("what it wrote is what the store loads", async () => {
    const fs = withLegacy();
    await importSession({ fs, from: FROM, to: TO });
    const reloaded = await assertLoadsThroughStore(fs.files.get(TO) ?? "");
    expect(reloaded.pairing.pairingId).toBe(PAIRING_ID);
  });

  test("an existing destination is refused, not overwritten", async () => {
    const fs = withLegacy();
    fs.files.set(TO, "{}");
    const error = await refusalAsync(() => importSession({ fs, from: FROM, to: TO }));
    expectKind(error, "destination-exists", TO);
    expect(fs.files.get(TO)).toBe("{}");
  });

  test("a dry run validates and writes nothing", async () => {
    const fs = withLegacy();
    const result = await importSession({ fs, from: FROM, to: TO, dryRun: true });
    expect(result.written).toBe(false);
    expect(fs.ops).toEqual([]);
    expect(fs.files.has(TO)).toBe(false);
  });

  test("a dry run still refuses a file that will not convert", async () => {
    const fs = withLegacy({ pairing_id: 9007199254740993 });
    const error = await refusalAsync(() =>
      importSession({ fs, from: FROM, to: TO, dryRun: true }),
    );
    expectKind(error, "rounded-number", "pairing_id");
  });

  test("a missing source file is named, not treated as an empty session", async () => {
    const fs = new FakeFs();
    const error = await refusalAsync(() => importSession({ fs, from: FROM, to: TO }));
    expectKind(error, "missing", FROM);
  });

  test("a source that is not JSON is refused without quoting it", async () => {
    const fs = new FakeFs();
    fs.files.set(FROM, "SID=synthetic-SID-value; not json at all");
    const error = await refusalAsync(() => importSession({ fs, from: FROM, to: TO }));
    expectKind(error, "not-json", FROM);
    expect(error.message).not.toContain("synthetic-SID-value");
  });

  test("a jar file replaces the legacy jar and the pairing survives", async () => {
    const fs = withLegacy();
    fs.files.set(
      "/jar/cookies.json",
      JSON.stringify(Object.fromEntries(PRESENTED_COOKIES.map((n) => [n, `fresh-${n}-value`]))),
    );
    const result = await importSession({
      fs,
      from: FROM,
      to: TO,
      jarPath: "/jar/cookies.json",
    });
    expect(result.file.jar["SAPISID"]).toBe("fresh-SAPISID-value");
    expect(result.file.pairing.tachyonToken).toBe(TOKEN);
  });

  test("the report names the dropped cookies and the legacy fields with no slot in the session file", async () => {
    const fs = withLegacy();
    const legacy = JSON.parse(fs.files.get(FROM) ?? "") as Legacy;
    (legacy["cookies"] as Record<string, string>)["NID"] = "synthetic-NID-value";
    fs.files.set(FROM, JSON.stringify(legacy));

    const { report } = await importSession({ fs, from: FROM, to: TO, dryRun: true });
    expect(report.droppedCookies).toEqual(["NID"]);
    // `mobile` and `dest_reg_id` are not in this list: the session file has slots for both, so they are
    // consumed rather than reported as ignored.
    expect([...report.ignoredFields].sort()).toEqual([
      "browser",
      "session_id",
      "tachyon_expiry",
      "tachyon_ttl",
    ]);
  });

  test("the report carries the encodings and the safe fingerprints of what it read", async () => {
    const fs = withLegacy();
    const { report } = await importSession({ fs, from: FROM, to: TO, dryRun: true });
    expect(report.encodings).toEqual({ refresh: "jwk", aes: "base64", hmac: "base64" });
    expect(report.fingerprints.refresh).toBe(refreshKeyFingerprint(REFRESH_SCALAR));
    expect(report.fingerprints.aes).toBe(payloadKeyFingerprint(AES_BYTES));
    expect(report.fingerprints.hmac).toBe(payloadKeyFingerprint(HMAC_BYTES));
  });
});

describe("the dry run reports presence and shape, and nothing else", () => {
  test("every field the session file needs is reported found, with a shape", () => {
    const fields = inspectLegacySession(legacyFile());
    expect(fields.map((f) => f.path)).toEqual([
      "cookies",
      "tachyon_token",
      "refresh_key",
      "request_crypto.aes_key",
      "request_crypto.hmac_key",
      "pairing_id",
    ]);
    expect(fields.every((f) => f.found)).toBe(true);
    expect(fields.map((f) => f.target)).toEqual([
      "jar",
      "pairing.tachyonToken",
      "pairing.ecdsaRefreshKey",
      "pairing.aesKey",
      "pairing.hmacKey",
      "pairing.pairingId",
    ]);
  });

  test("an absent field is reported absent rather than throwing", () => {
    const legacy = legacyFile();
    delete legacy["request_crypto"];
    delete legacy["pairing_id"];
    const fields = inspectLegacySession(legacy);
    expect(fields.filter((f) => !f.found).map((f) => f.path)).toEqual([
      "request_crypto.aes_key",
      "request_crypto.hmac_key",
      "pairing_id",
    ]);
  });

  test("inspecting rubbish reports six absent fields instead of throwing", () => {
    for (const input of [null, 42, "text", [1, 2]]) {
      const fields = inspectLegacySession(input);
      expect(fields).toHaveLength(6);
      expect(fields.some((f) => f.found)).toBe(false);
    }
  });

  test("no reported shape contains any part of the value it describes", () => {
    for (const field of inspectLegacySession(legacyFile())) {
      for (const secret of SECRETS) {
        expect(field.shape).not.toContain(secret);
        expect(field.shape).not.toContain(secret.slice(0, 8));
      }
    }
  });

  test("describeShape reports size and alphabet class only", () => {
    expect(describeShape(b64(AES_BYTES))).toBe("44 chars, standard base64 alphabet");
    expect(describeShape(PAIRING_ID)).toBe("16 chars, decimal digits");
    expect(describeShape(REFRESH_JWK)).toBe("an object with 5 keys");
    expect(describeShape(undefined)).toBe("nothing");
    expect(describeShape(null)).toBe("null");
  });

  test("the rendered report never prints a value", async () => {
    const fs = new FakeFs();
    fs.files.set("/legacy/session.json", JSON.stringify(legacyFile()));
    const { report } = await importSession({
      fs,
      from: "/legacy/session.json",
      to: "/state/session.json",
      dryRun: true,
    });
    const text = describeImport(report).join("\n");
    for (const secret of SECRETS) {
      expect(text).not.toContain(secret);
      expect(text).not.toContain(secret.slice(0, 8));
    }
    expect(text).toContain("found   cookies -> jar");
  });
});

describe("no error message carries key material", () => {
  const broken: Array<[string, () => unknown]> = [
    ["a swapped-in wrong-length aes key", () => {
      const legacy = legacyFile();
      (legacy["request_crypto"] as Record<string, unknown>)["aes_key"] = b64(AES_BYTES.slice(0, 16));
      return convertLegacySession(legacy);
    }],
    ["a JWK whose d disagrees with x/y", () => {
      const legacy = legacyFile();
      const other = p256.getPublicKey(HMAC_BYTES, false);
      legacy["refresh_key"] = {
        ...REFRESH_JWK,
        x: b64url(other.slice(1, 33)),
        y: b64url(other.slice(33, 65)),
      };
      return convertLegacySession(legacy);
    }],
    ["a refresh key in no recognised encoding", () => {
      const legacy = legacyFile();
      legacy["refresh_key"] = REFRESH_JWK.d.slice(0, 20);
      return convertLegacySession(legacy);
    }],
    ["a jar missing a required cookie", () => {
      const legacy = legacyFile();
      // SID is no longer required; delete one
      // that IS, or this case refuses nothing and the secret-sweep passes vacuously.
      delete (legacy["cookies"] as Record<string, string>)["__Secure-3PSID"];
      return convertLegacySession(legacy);
    }],
    ["a cookie value of the wrong type", () => {
      const legacy = legacyFile();
      (legacy["cookies"] as Record<string, unknown>)["SID"] = 1;
      return convertLegacySession(legacy);
    }],
    ["a non-canonical hmac key", () => {
      const legacy = legacyFile();
      (legacy["request_crypto"] as Record<string, unknown>)["hmac_key"] = `${b64(HMAC_BYTES).slice(0, -2)}zz`;
      return convertLegacySession(legacy);
    }],
  ];

  for (const [name, run] of broken) {
    test(`${name} is refused without quoting anything`, () => {
      const error = refusal(run);
      const text = `${error.message} ${error.saw}`;
      for (const secret of SECRETS) {
        expect(text).not.toContain(secret);
        // Eight characters is already enough of a key to be worth not printing.
        expect(text).not.toContain(secret.slice(0, 8));
      }
    });
  }

  test("a file whose store load fails does not surface the file's contents", async () => {
    const file = convertLegacySession(legacyFile());
    const text = serializeSessionFile({ ...file, version: 2 as unknown as 1 });
    const error = await refusalAsync(async () => assertLoadsThroughStore(text));
    for (const secret of SECRETS) {
      expect(error.message).not.toContain(secret);
    }
  });
});
