// The pairing handshake's shapes, checked against Google's own binary serializer.
//
// Same probe as `descriptor-oracle.test.ts` — plant one type-appropriate value in one slot, ask
// Google to serialize, read the tag back — applied to the UKEY2 messages the pairing exchange is
// built from. It lives in its own file for one reason: these descriptors are reached differently.
//
// The main suite drives off `proto/manifest.json`, whose every entry names a descriptor ARRAY. Two
// of the pairing messages have no such name: Closure inlined their descriptor directly into the
// `Ctor.prototype.ha = Ad([...])` call, so there is no variable to look up. What those classes do
// have is `ha()` itself, the serializer built from that inline descriptor, which is if anything the
// stronger oracle — it is the function the client actually serializes with, not a reconstruction.
//
// So a root here is either a descriptor array or a class, and the class route calls `ha()` (the
// serializer method's name in 20260730; `serializeMethod` per build). Both end in protobuf bytes
// carrying a tag per field, which is the only thing the assertions read.
//
// Nothing in this file implements pairing. It establishes what the shapes ARE, so that the
// implementation in `src/pairing/` is checked against Google rather than against a single capture.
//
// Coordinates: every root below, the message base and the serializer factory are minified names into
// one build and move whenever Google rebuilds; oracle-symbols.ts names them per build. A failure to
// resolve one means re-point the name; it is not evidence the protocol changed.

import { existsSync, readFileSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { runInNewContext } from "node:vm";
import { describe, expect, test } from "vitest";
import { PAIRING_EMOJI, PAIRING_EMOJI_REVISIONS } from "../src/pairing/emoji-table.js";
import { emojiVerificationCode, pairingEmojiTable } from "../src/pairing/verification.js";
import { loadOracle } from "./js-oracle.js";
import { BUILD, capturePath, S } from "./oracle-symbols.js";

const VARINT = 0;
const DELIMITED = 2;

/** What planting each probe value should produce, per declared wire type. */
const EXPECT: Record<string, { probe: string; wt: number }> = {
  bytes: { probe: "delimited", wt: DELIMITED },
  string: { probe: "delimited", wt: DELIMITED },
  bool: { probe: "varint", wt: VARINT },
  int32: { probe: "varint", wt: VARINT },
  int64: { probe: "varint", wt: VARINT },
  enum: { probe: "varint", wt: VARINT },
  message: { probe: "message", wt: DELIMITED },
  "repeated message": { probe: "rep-message", wt: DELIMITED },
};

// Factories, not constants: Google's kernel stamps state flags onto a nested array it serializes,
// so a shared literal comes back marked and every later probe reusing it emits nothing.
const PROBES: [string, () => unknown][] = [
  ["varint", () => 1],
  ["delimited", () => "s"],
  ["message", () => []],
  ["rep-message", () => [[]]],
];

interface Tag {
  num: number;
  wt: number;
  body?: Uint8Array;
}

function readTags(b: Uint8Array): Tag[] {
  const out: Tag[] = [];
  let i = 0;
  const varint = (): number => {
    let shift = 0;
    let value = 0;
    for (;;) {
      const byte = b[i++];
      if (byte === undefined) return value;
      value += (byte & 0x7f) * 2 ** shift;
      if (!(byte & 0x80)) return value;
      shift += 7;
    }
  };
  while (i < b.length) {
    const tag = varint();
    const num = Math.floor(tag / 8);
    const wt = tag % 8;
    if (wt === VARINT) {
      varint();
      out.push({ num, wt });
    } else if (wt === 1) {
      i += 8;
      out.push({ num, wt });
    } else if (wt === 5) {
      i += 4;
      out.push({ num, wt });
    } else if (wt === DELIMITED) {
      const len = varint();
      out.push({ num, wt, body: b.slice(i, i + len) });
      i += len;
    } else {
      break;
    }
  }
  return out;
}

/**
 * The UKEY2 messages the pairing exchange sends, and the shape recovered for each.
 *
 * `root` is a descriptor array name, or `class:Name` to serialize through that class's own `ha()`.
 * `hops` walks into an inlined submessage descriptor, with `repeatedHops` naming the hops whose
 * parent field is repeated — a repeated slot holds a LIST, so planting a bare submessage there
 * makes Google read the nested field 1 as the whole first element and the probe reports a mismatch
 * that is its own fault.
 */
interface PairingMessage {
  name: string;
  root: string;
  hops?: number[];
  repeatedHops?: number[];
  fields: Record<number, string>;
}

const MESSAGES: PairingMessage[] = [
  // The outer container, and the only message in this file that a request actually sends whole.
  // Actions 44 and 45 both send it; only 44 populates fields 5 and 6, the two version
  // proposals: the verification-code revision, which the client proposes as 2, and the key-derivation
  // version, pinned to 1.
  {
    name: "GaiaPairingRequestContainer",
    root: S.gaiaPairingRequestContainer,
    fields: { 1: "string", 2: "message", 3: "int64", 4: "message", 5: "int32", 6: "int32", 7: "int32", 8: "string" },
  },

  // The wrapper every handshake message travels in. Type 2 is CLIENT_INIT and 4 is CLIENT_FINISH,
  // which is how actions 44 and 45 are told apart on the wire.
  { name: "Ukey2Message", root: S.ukey2Message, fields: { 1: "enum", 2: "bytes" } },

  // Two messages from the sign-in call that PRECEDES the handshake. That call is what mints a token
  // from cookies alone, so it is the real entry point to pairing rather than the handshake itself.
  //
  // The request message it wraps these in has NO binary descriptor and serializes through `toJSON()`,
  // which means the sign-in body travels as pblite rather than protobuf. So only the parts with real
  // descriptors are checkable here, and the outer request is not one of them.
  { name: "SignIn.DeviceId", root: S.signInDeviceIdDescriptor, fields: { 1: "int32", 2: "string" } },
  { name: "SignIn.Nonce", root: S.signInNonceDescriptor, fields: { 1: "bool", 2: "int64", 3: "bytes", 4: "bool" } },

  // Action 44's inner message. The client's own builder plants exactly these: version 1, a 32-byte
  // random, and the literal "AES_256_CBC-HMAC_SHA256" — with field 3 carrying the commitment.
  {
    name: "Ukey2ClientInit",
    root: `class:${S.ukey2ClientInitClass}`,
    fields: { 1: "int32", 2: "bytes", 3: "repeated message", 4: "string" },
  },
  { name: "Ukey2ClientInit.CipherCommitment", root: `class:${S.ukey2ClientInitClass}`, hops: [3], repeatedHops: [3], fields: { 1: "enum", 2: "bytes" } },

  // The reply. The client REFUSES it unless field 1 is 1, field 2 is 32 bytes and field 3 is 100,
  // so those constants are pinned by Google's own validator rather than by observation.
  { name: "Ukey2ServerInit", root: S.ukey2ServerInit, fields: { 1: "int32", 2: "bytes", 3: "enum", 4: "bytes" } },

  // Action 45's inner message: the client's public key, and nothing else.
  { name: "Ukey2ClientFinished", root: `class:${S.ukey2ClientFinishedClass}`, fields: { 1: "bytes" } },

  // The key itself. Only field 2 is ever populated here, since the handshake cipher is P-256.
  // Field 5 (a message of two bytes fields) is in the descriptor from build 20261218 on; no client code
  // reads or writes it. On an older build it must NOT serialize, which the probe past the last field checks.
  {
    name: "GenericPublicKey",
    root: S.genericPublicKey,
    fields: { 1: "enum", 2: "message", 3: "message", 4: "message", ...(BUILD.clientVersion >= "20261218" ? { 5: "message" } : {}) },
  },
  { name: "EcP256PublicKey", root: S.genericPublicKey, hops: [2], fields: { 1: "bytes", 2: "bytes" } },
];

interface Finding {
  message: string;
  detail: string;
}

function runProbes(): { checked: number; findings: Finding[] } {
  const oracle = loadOracle();
  const Base = oracle.get<new (a: unknown[]) => unknown>(S.messageBase);
  const serializerFor = oracle.get<(d: unknown) => (m: unknown) => Uint8Array>(S.serializerFactory);

  const findings: Finding[] = [];
  let checked = 0;

  for (const entry of MESSAGES) {
    const hops = entry.hops ?? [];
    const repeated = new Set(entry.repeatedHops ?? []);

    let serialize: (backing: unknown[]) => Uint8Array;
    if (entry.root.startsWith("class:")) {
      const name = entry.root.slice("class:".length);
      const Ctor = oracle.local<{ prototype: Record<string, () => Uint8Array> }>(name);
      const toBinary = Ctor.prototype[S.serializeMethod];
      if (typeof toBinary !== "function") {
        findings.push({ message: entry.name, detail: `class ${name} has no '${S.serializeMethod}' serializer` });
        continue;
      }
      serialize = (backing) => toBinary.call(new (Ctor as unknown as new (a: unknown[]) => object)(backing));
    } else {
      // A descriptor may be an export or a module-local, and the `_.` prefix is how the bundle's own
      // source distinguishes them. Stripping it and trying exports first mirrors the main suite.
      const bare = entry.root.startsWith("_.") ? entry.root.slice(2) : entry.root;
      let descriptor: unknown;
      try {
        descriptor = (oracle.exports as Record<string, unknown>)[bare] ?? oracle.local<unknown>(bare);
      } catch {
        descriptor = undefined;
      }
      if (!Array.isArray(descriptor)) {
        findings.push({ message: entry.name, detail: `descriptor '${entry.root}' is not an array` });
        continue;
      }
      const fn = serializerFor(descriptor);
      serialize = (backing) => fn(new Base(backing));
    }

    const probeAt = (field: number, value: unknown): Tag[] => {
      let level: unknown[] = [];
      level[field - 1] = value;
      for (let i = hops.length - 1; i >= 0; i--) {
        const outer: unknown[] = [];
        outer[hops[i]! - 1] = repeated.has(hops[i]!) ? [level] : level;
        level = outer;
      }
      let bytes: Uint8Array;
      try {
        bytes = serialize(level);
      } catch {
        return [];
      }
      let tags = readTags(bytes);
      for (const hop of hops) {
        const found = tags.find((t) => t.num === hop);
        if (!found?.body) return [];
        tags = readTags(found.body);
      }
      return tags;
    };

    const observe = (field: number): { probe: string; wt: number } | null => {
      for (const [label, make] of PROBES) {
        const tags = probeAt(field, make());
        if (!tags.length || !tags.every((t) => t.num === field)) continue;
        return { probe: label, wt: tags[0]!.wt };
      }
      return null;
    };

    const nums = Object.keys(entry.fields).map(Number);
    const highest = Math.max(...nums);
    // Past the highest recovered field too, so "these are all the fields there are" is under test
    // rather than assumed.
    for (let field = 1; field <= highest + 3; field++) {
      const wire = entry.fields[field];
      const expected = wire === undefined ? undefined : EXPECT[wire];
      if (wire !== undefined && expected === undefined) {
        findings.push({ message: entry.name, detail: `field ${field}: '${wire}' is not a wire type this probe knows` });
        continue;
      }
      const seen = observe(field);
      if (expected === undefined) {
        if (seen) {
          findings.push({
            message: entry.name,
            detail: `field ${field}: not recovered, but Google serializes it as ${seen.probe}/wt${seen.wt}`,
          });
        }
        continue;
      }
      checked++;
      if (!seen) {
        findings.push({ message: entry.name, detail: `field ${field}: recovered as ${wire}, Google serializes nothing` });
      } else if (seen.probe !== expected.probe || seen.wt !== expected.wt) {
        findings.push({
          message: entry.name,
          detail:
            `field ${field}: recovered as ${wire} (expected ${expected.probe}/wt${expected.wt}), ` +
            `Google says ${seen.probe}/wt${seen.wt}`,
        });
      }
    }
  }
  return { checked, findings };
}

describe("the pairing handshake's shapes against Google's binary serializer", () => {
  const result = runProbes();

  // eslint-disable-next-line no-console
  console.log(
    `[pairing-oracle] messages=${MESSAGES.length} fields=${result.checked} ` +
      `mismatched=${result.findings.length}`,
  );

  test("every recovered pairing field agrees with Google on number and wire type", () => {
    expect(result.findings.map((f) => `${f.message} ${f.detail}`)).toEqual([]);
  });

  test("the probe reaches every pairing message", () => {
    expect(result.checked).toBeGreaterThanOrEqual(31);
  });

  test("the client's own builder plants what the wire showed", () => {
    // Independent of the probe: run Google's ClientInit constructor and read what it produced. It
    // is the same message action 44 carried, so agreement here ties the recovered shape to a live
    // capture without either being derived from the other.
    const oracle = loadOracle();
    const clientInit = oracle.local<() => Record<string, () => Uint8Array>>(S.clientInitBuilder)();
    const tags = readTags(clientInit[S.serializeMethod]!());
    const shape = tags.map((t) => `${t.num}:${t.wt}`).join(",");
    expect(shape).toBe("1:0,2:2,4:2"); // version varint, random bytes, next_protocol string
    const random = tags.find((t) => t.num === 2)?.body;
    expect(random?.length).toBe(32);
    const nextProtocol = tags.find((t) => t.num === 4)?.body;
    expect(Buffer.from(nextProtocol!).toString("utf8")).toBe("AES_256_CBC-HMAC_SHA256");
  });

  test("the probe is sensitive to a wrong field number and a wrong wire type", () => {
    // Non-vacuousness against the pairing descriptors themselves. ServerInit field 1 is int32,
    // field 2 is bytes, and field 5 does not exist; if the probe could not tell these apart every
    // assertion above would pass for free.
    const oracle = loadOracle();
    const Base = oracle.get<new (a: unknown[]) => unknown>(S.messageBase);
    const serialize = oracle.get<(d: unknown) => (m: unknown) => Uint8Array>(S.serializerFactory)(
      oracle.local<unknown[]>(S.ukey2ServerInit),
    );
    const at = (field: number, value: unknown): string => {
      const arr: unknown[] = [];
      arr[field - 1] = value;
      return readTags(serialize(new Base(arr)))
        .map((t) => `${t.num}:${t.wt}`)
        .join(",");
    };
    expect(at(1, 1)).toBe("1:0"); // version -> varint
    expect(at(2, "s")).toBe("2:2"); // random -> length-delimited
    expect(at(2, 1)).toBe(""); // a bytes slot is not a varint
    expect(at(5, 1)).toBe(""); // field 5 is not declared
  });
});

/**
 * The module holding the emoji tables, as text.
 *
 * It is not one of the layers the suites load. It is read from the capture directory when it is
 * there, and otherwise from the directory that holds the base bundle file.
 */
function readEmojiModule(): string {
  const direct = capturePath(BUILD.pairingEmoji.file);
  if (existsSync(direct)) return readFileSync(direct, "utf8");
  const beside = resolve(dirname(realpathSync(capturePath(BUILD.base.replace(/^pretty\//, "")))), BUILD.pairingEmoji.file);
  if (existsSync(beside)) return readFileSync(beside, "utf8");
  throw new Error(`pairing-oracle: ${BUILD.pairingEmoji.file} is in neither ${direct} nor ${beside}`);
}

/** Google's tables, produced by Google's own statements: the base array and the revision map. */
function googleEmojiTables(): { base: string[]; revisions: Map<number, string[]>; lookup: string } {
  const source = readEmojiModule();
  const id = String.raw`[\w$]+`;
  // The revision tables are built at module scope, starting at a Set over the base table's first entry
  // and ending at the map the pairing view looks a revision up in. Everything between is evaluated as
  // Google wrote it, so the order of its adds and deletes is Google's and not this file's reading of it.
  const start = source.search(new RegExp(String.raw`${id},${id}=new Set\("\\ud83d\\ude01 `));
  expect(start).toBeGreaterThan(-1);
  const map = new RegExp(String.raw`var (${id})=new Map\(\[(?:\[\d+,${id}\],?)+\]\)`).exec(source.slice(start));
  expect(map).not.toBeNull();
  const statements = source.slice(start, start + map!.index + map![0].length);
  expect(statements.length).toBeLessThan(20_000); // the tables and nothing else
  const evaluated = runInNewContext(`var ${statements}; Array.from(${map![1]})`) as [number, string[]][];
  const revisions = new Map(evaluated.map(([revision, table]) => [revision, Array.from(table)]));

  // The lookup, anchored on the two log strings either side of it: a revision of 1 or more reads the
  // map and throws when the map has no such revision; anything else reads the base array.
  const from = source.indexOf("Use emoji verification code revision");
  const to = source.indexOf("Use emoji verification code original");
  expect(from).toBeGreaterThan(-1);
  expect(to).toBeGreaterThan(from);
  const lookup = source.slice(from - 80, to + 120);

  const baseProperty = new RegExp(String.raw`b=this\.(${id})\[b%this\.\1\.length\]`).exec(lookup);
  expect(baseProperty).not.toBeNull();
  const literal = new RegExp(String.raw`this\.${baseProperty![1]!.replace(/\$/g, "\\$")}=("(?:\\u[0-9a-f]{4}| )+")\.split\(" "\)`).exec(source);
  expect(literal).not.toBeNull();
  const base = (JSON.parse(literal![1]!) as string).split(" ");
  return { base, revisions, lookup: lookup.replace(/\s+/g, "") };
}

// The earlier builds apply their one revision inside a function, a different shape with nothing to
// evaluate at module scope; their tables were transcribed by hand from the coordinates in the build row.
describe.skipIf(BUILD.pairingEmoji.revisionCount < 2)("the verification emoji against Google's own tables", () => {
  const google = googleEmojiTables();
  const keyFor = (n: number): Uint8Array => {
    const key = new Uint8Array(32);
    new DataView(key.buffer).setUint32(0, n);
    return key;
  };

  test("the base table is Google's, entry for entry", () => {
    expect(google.base).toHaveLength(305);
    expect(pairingEmojiTable(0)).toEqual(google.base);
    expect(PAIRING_EMOJI).toEqual(google.base);
  });

  test("this build carries exactly the revisions Google's map does", () => {
    expect([...google.revisions.keys()]).toEqual(PAIRING_EMOJI_REVISIONS.map((_, index) => index + 1));
    expect(google.revisions.size).toBe(BUILD.pairingEmoji.revisionCount);
  });

  test.each([1, 2])("revision %i is Google's table, entry for entry and in order", (revision) => {
    const theirs = google.revisions.get(revision);
    expect(theirs).toBeDefined();
    expect(theirs).toHaveLength([308, 307][revision - 1]!);
    expect(pairingEmojiTable(revision)).toEqual(theirs);
  });

  test("a code number selects the entry Google's lookup selects, at every revision", () => {
    // `c = map.get(revision); b = c[b % c.length]` for a revision of 1 or more, `base[b % base.length]`
    // otherwise, and a throw when the map has no such revision. Pinned as text so a change to the rule
    // is seen, then replayed over numbers that separate the three table lengths.
    expect(google.lookup).toMatch(
      /\(a=a\.[\w$]+\)&&a>=1\)\{.*?letc=[\w$]+\.get\(a\);if\(!c\)throwError\(.*?\);b=c\[b%c\.length\]\}else/,
    );
    for (const n of [0, 1, 121, 304, 305, 306, 307, 308, 1_000_003, 0x7fffffff, 0xffffffff]) {
      expect(emojiVerificationCode(keyFor(n), 0)).toBe(google.base[n % google.base.length]);
      for (const [revision, table] of google.revisions) {
        expect(emojiVerificationCode(keyFor(n), revision)).toBe(table[n % table.length]);
      }
    }
    expect(() => emojiVerificationCode(keyFor(1), google.revisions.size + 1)).toThrow();
  });
});
