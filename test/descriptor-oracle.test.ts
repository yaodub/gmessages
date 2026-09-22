// Every recovered descriptor, checked against Google's own BINARY serializer.
//
// (The minified names in this header — `$ba`, `Js`, `_.zd`, `Bda`, `ha` — are build 20260730's; the
// code reads each by role from oracle-symbols.ts, per build.)
//
// The pblite differential next door compares the codec's output with `toJSON()`, and that is a
// codec check, not a schema check: `$ba` walks the backing array structurally and rewrites `true`
// to `1` at EVERY position, declared bool or not. Probing it settles this — planting `true` in
// `Js` field 1, which is a string, still yields `1`. So a wrong field number or a wrong wire type
// is invisible to `toJSON()`, and the 30k slots it verifies say nothing about whether a synthesized
// shape is real.
//
// `_.zd(descriptor)` is a different animal. It returns `b => Bda(b, descriptor)`, and `Bda` runs
// `_.Xca(msg.Se, writer, _.dd(descriptor))` — the descriptor-DRIVEN binary writer, the same one
// `Ctor.prototype.ha` is built from. What comes out is protobuf, so every field carries a tag
// stating its number and wire type, from Google's compiler rather than from the reading of the
// text. That makes it an oracle for exactly the question pass 3c raises: is this shape real?
//
// The probe is: plant one type-appropriate value in one slot of an otherwise empty message, ask
// Google to serialize, and read the tag back.
//
//   plant 1 in Js:5     -> 28 01           field 5, varint          (int64)
//   plant "s" in Js:1   -> 0a 01 73        field 1, length-delim    (string)
//   plant [] in Js:3    -> 1a 00           field 3, submessage      (message)
//   plant [] in Js:1    -> (nothing)       a string slot is not a message
//   plant 1 in Js:2     -> (nothing)       field 2 is not declared
//
// Two directions, both asserted. A field the descriptor supplied must come back with the wire
// class this client recorded; a field number the descriptor never mentioned must come back empty. The
// second half is what catches a synthesized shape that invented a slot.
//
// Coordinates: `messageBase`, `serializerFactory` and `domainMessage` (oracle-symbols.ts, per build),
// and the descriptor array names in the build's proto manifest, all move on a Google rebuild. A
// failure to resolve one means re-point the name, not that the protocol changed.

import { describe, expect, test } from "vitest";
import { loadOracle } from "./js-oracle.js";
import { BUILD, S, protoManifestPath, requireProtoManifest } from "./oracle-symbols.js";

interface ManifestEntry {
  package: string;
  name: string;
  descriptorPath?: (string | number)[];
  descriptorFields?: Record<string, string>;
  opaqueFields?: number[];
  overriddenFields?: number[];
  synthesizedFrom?: string;
}

type Manifest = { messages: Record<string, ManifestEntry> };
/** The manifest keyed to this build, or `null` when none is yet; the manifest tests then fail naming it. */
const manifest: Manifest | null = protoManifestPath() === null ? null : requireProtoManifest<Manifest>();

/** Protobuf wire types, as they appear in a tag. */
const VARINT = 0;
const FIXED64 = 1;
const DELIMITED = 2;
const FIXED32 = 5;

/**
 * What planting each probe value should produce, per recovered wire string.
 *
 * `null` means the recovery did not pin the type down — a bare `repeated` with no element type,
 * an unknown marker symbol — so there is nothing to assert and the field is counted as unchecked
 * rather than quietly passed.
 */
const EXPECT: Record<string, { probe: string; wt: number } | null> = {
  string: { probe: "delimited", wt: DELIMITED },
  bytes: { probe: "delimited", wt: DELIMITED },
  bool: { probe: "varint", wt: VARINT },
  int32: { probe: "varint", wt: VARINT },
  int64: { probe: "varint", wt: VARINT },
  uint32: { probe: "varint", wt: VARINT },
  uint64: { probe: "varint", wt: VARINT },
  enum: { probe: "varint", wt: VARINT },
  double: { probe: "varint", wt: FIXED64 },
  sfixed32: { probe: "varint", wt: FIXED32 },
  fixed32: { probe: "varint", wt: FIXED32 },
  float: { probe: "varint", wt: FIXED32 },
  message: { probe: "message", wt: DELIMITED },
  "repeated message": { probe: "rep-message", wt: DELIMITED },
  "repeated string": { probe: "rep-delimited", wt: DELIMITED },
  repeated: null,
  unknown: null,
};

// Probe values, in the order a field is tried. First one Google emits wins.
//
// FACTORIES, not constants, and that is load-bearing. Google's kernel takes ownership of a nested
// array it serializes and stamps its state flags onto it in place, so a shared `[]` literal comes
// back marked and every later probe that reuses it silently emits nothing. Reusing the literals
// made 273 real message fields read as "Google serializes nothing", which looks exactly like a
// wrong recovery and was not.
const PROBES: [string, () => unknown][] = [
  ["varint", () => 1],
  ["delimited", () => "s"],
  ["message", () => []],
  ["rep-message", () => [[]]],
  ["rep-varint", () => [1, 1]],
  ["rep-delimited", () => ["s", "s"]],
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
    } else if (wt === FIXED64) {
      i += 8;
      out.push({ num, wt });
    } else if (wt === FIXED32) {
      i += 4;
      out.push({ num, wt });
    } else if (wt === DELIMITED) {
      const len = varint();
      out.push({ num, wt, body: b.slice(i, i + len) });
      i += len;
    } else {
      break; // groups: not emitted by this compiler, and not something to guess at
    }
  }
  return out;
}

interface Observation {
  probe: string;
  wt: number;
}

interface ProbeResult {
  checked: number;
  messages: number;
  unchecked: number;
  unreachable: string[];
  mismatches: string[];
}

function runProbes(manifest: Manifest): ProbeResult {
  const oracle = loadOracle();
  const Base = oracle.get<new (a: unknown[]) => unknown>(S.messageBase);
  const serializerFor = oracle.get<(d: unknown) => (m: unknown) => Uint8Array>(S.serializerFactory);

  const result = {
    checked: 0,
    messages: 0,
    unchecked: 0,
    unreachable: [] as string[],
    mismatches: [] as string[],
  };

  // Messages by the descriptor path they sit at, so a hop into an inline literal can ask the
  // message it hops OUT OF whether that field is repeated. It matters: a repeated field's backing
  // slot holds a LIST of submessages, so planting one submessage there makes Google read the
  // nested field 1 as the whole first element. That reads as a shape mismatch and is a probe bug.
  const byPath = new Map<string, ManifestEntry>();
  for (const e of Object.values(manifest.messages)) {
    if (e.descriptorPath) byPath.set(e.descriptorPath.join(" "), e);
  }

  for (const [symbol, entry] of Object.entries(manifest.messages)) {
    const path = entry.descriptorPath;
    const declared = entry.descriptorFields;
    if (!path || !declared) continue;

    const [root, ...hops] = path as [string, ...number[]];
    let rootDescriptor: unknown;
    try {
      const bare = root.startsWith("_.") ? root.slice(2) : root;
      rootDescriptor =
        (oracle.exports as Record<string, unknown>)[bare] ?? oracle.local<unknown>(bare);
    } catch {
      rootDescriptor = undefined;
    }
    if (!Array.isArray(rootDescriptor)) {
      result.unreachable.push(`${entry.package}.${entry.name} (${path.join("/")})`);
      continue;
    }
    const serialize = serializerFor(rootDescriptor);

    // Is hop `i` a repeated field of the message it hops out of?
    const hopRepeats = hops.map((hop, i) => {
      const parent = byPath.get([root, ...hops.slice(0, i)].join(" "));
      return String(parent?.descriptorFields?.[String(hop)] ?? "").startsWith("repeated");
    });

    /** Plant `value` at `field` of the message this path points at, and read its tags back. */
    const probeAt = (field: number, value: unknown): Tag[] => {
      let level: unknown[] = [];
      level[field - 1] = value;
      for (let i = hops.length - 1; i >= 0; i--) {
        const outer: unknown[] = [];
        outer[hops[i]! - 1] = hopRepeats[i] ? [level] : level;
        level = outer;
      }
      let bytes: Uint8Array;
      try {
        bytes = serialize(new Base(level));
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

    const observe = (field: number): Observation | null => {
      for (const [label, make] of PROBES) {
        const tags = probeAt(field, make());
        if (!tags.length || !tags.every((t) => t.num === field)) continue;
        return { probe: label, wt: tags[0]!.wt };
      }
      return null;
    };

    // Slots the generator deliberately does not report faithfully: an opaque slot is a message
    // declared `bytes`, and an override is a declared divergence. Both are recorded elsewhere and
    // neither is evidence about the descriptor.
    const excluded = new Set([...(entry.opaqueFields ?? []), ...(entry.overriddenFields ?? [])]);
    const nums = Object.keys(declared).map(Number);
    const highest = nums.length ? Math.max(...nums) : 0;
    result.messages++;

    // Past the highest declared field as well, so "this client recovered every field there is" is under
    // test and not merely assumed.
    for (let field = 1; field <= highest + 3; field++) {
      if (excluded.has(field)) continue;
      const wire = declared[String(field)];
      const expected = wire === undefined ? undefined : EXPECT[wire];
      if (expected === null) {
        result.unchecked++;
        continue;
      }
      const seen = observe(field);
      if (expected === undefined) {
        // Not in the descriptor. Google must not serialize it.
        if (seen) {
          result.mismatches.push(
            `${entry.package}.${entry.name} field ${field}: not recovered, but Google serializes ` +
              `it as ${seen.probe}/wt${seen.wt}`,
          );
        }
        continue;
      }
      result.checked++;
      if (!seen) {
        result.mismatches.push(
          `${entry.package}.${entry.name} field ${field}: recovered as ${wire}, Google serializes nothing`,
        );
      } else if (seen.probe !== expected.probe || seen.wt !== expected.wt) {
        result.mismatches.push(
          `${entry.package}.${entry.name} field ${field}: recovered as ${wire} ` +
            `(expected ${expected.probe}/wt${expected.wt}), Google says ${seen.probe}/wt${seen.wt}`,
        );
      }
    }
  }
  return result;
}

describe("recovered descriptors against Google's binary serializer", () => {
  const probed = manifest === null ? null : runProbes(manifest);
  /** The manifest half needs a manifest keyed to this build; without one it fails, and says so. */
  const result = (): ProbeResult => probed ?? requireProtoManifest<never>();

  if (probed) {
    // eslint-disable-next-line no-console
    console.log(
      `[descriptor-oracle] messages=${probed.messages} fields=${probed.checked} ` +
        `mismatched=${probed.mismatches.length} unchecked(no wire type)=${probed.unchecked} ` +
        `unreachable(symbol not in a loaded module)=${probed.unreachable.length}`,
    );
  }

  test("every recovered field agrees with Google on number and wire type", () => {
    expect(result().mismatches).toEqual([]);
  });

  test("the probe reaches enough of the schema to mean something", () => {
    // Per build: the schema's size is a fact about the build (see `floors` in oracle-symbols.ts).
    expect(result().messages).toBeGreaterThanOrEqual(BUILD.floors.descriptorMessages);
    expect(result().checked).toBeGreaterThanOrEqual(BUILD.floors.descriptorFields);
  });

  test("the probe is sensitive to a wrong field number and a wrong wire type", () => {
    // Non-vacuousness, against the live oracle rather than by assertion. `domainMessage` is the
    // domain Message: field 5 is int64, field 1 is string, field 3 is a submessage, field 2 does not
    // exist. If the probe could not tell these apart, everything above would pass for free.
    const oracle = loadOracle();
    const Base = oracle.get<new (a: unknown[]) => unknown>(S.messageBase);
    const serialize = oracle.get<(d: unknown) => (m: unknown) => Uint8Array>(S.serializerFactory)(
      oracle.local<unknown[]>(S.domainMessage),
    );
    const at = (field: number, value: unknown): string => {
      const arr: unknown[] = [];
      arr[field - 1] = value;
      return readTags(serialize(new Base(arr)))
        .map((t) => `${t.num}:${t.wt}`)
        .join(",");
    };
    expect(at(5, 1)).toBe("5:0"); // int64 -> varint
    expect(at(1, "s")).toBe("1:2"); // string -> length-delimited
    expect(at(3, [])).toBe("3:2"); // message -> length-delimited
    expect(at(1, [])).toBe(""); // a string slot is not a message
    expect(at(3, "s")).toBe(""); // a message slot is not a string
    expect(at(2, 1)).toBe(""); // field 2 is not declared
  });
});
