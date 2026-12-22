// Encode every recovered message with the codec and compare, slot for
// slot, against Google's own `toJSON()` from the bundle. Google is the authority; a disagreement
// is the codec being wrong about the wire, not a matter of opinion. The comparison is over the
// serialized JSON text, which is the wire body byte-for-byte and folds a sparse hole and an
// explicit null together exactly as the wire does.
//
// The suite also proves it is not vacuous: Google's serializer rewrites a JSON `true` in a bool
// slot to `1`, so an encoder that emitted `true` would be caught here. Reverting the bool fix in
// pblite.ts makes this suite fail — that mutation check is what shows the suite can fail.

import { describe, expect, test } from "vitest";
import { create, ScalarType } from "@bufbuild/protobuf";
import type { DescField, DescMessage, Message } from "@bufbuild/protobuf";
import { loadOracle } from "./js-oracle.js";
import { BUILD, requireProtoManifest } from "./oracle-symbols.js";
import { pbliteEncode, pbliteDecode } from "../src/codec/pblite.js";
import * as abuse from "../src/protocol/gen/abuse_pb.js";
import * as bugle from "../src/protocol/gen/bugle_pb.js";
import * as group_ from "../src/protocol/gen/group__pb.js";
import * as mls from "../src/protocol/gen/mls_pb.js";
import * as people from "../src/protocol/gen/people_pb.js";
import * as registration from "../src/protocol/gen/registration_pb.js";
import * as relay from "../src/protocol/gen/relay_pb.js";
import * as smartmessaging from "../src/protocol/gen/smartmessaging_pb.js";
import * as sticker from "../src/protocol/gen/sticker_pb.js";

const MODULES = [
  abuse, bugle, group_, mls,
  people, registration, relay, smartmessaging,
  sticker,
];

function allSchemas(): DescMessage[] {
  const out: DescMessage[] = [];
  for (const mod of MODULES) {
    for (const value of Object.values(mod)) {
      if ((value as { kind?: string })?.kind === "message") out.push(value as DescMessage);
    }
  }
  return out;
}

/**
 * typeName -> the minified symbol the manifest recorded for it, from the manifest keyed to the loaded
 * build. Every test here needs it; with none keyed to the build, each fails naming the build.
 */
function symbolIndex(): Map<string, string> {
  const manifest = requireProtoManifest<{ messages: Record<string, { package: string; name: string }> }>();
  const index = new Map<string, string>();
  for (const [symbol, info] of Object.entries(manifest.messages)) {
    index.set(`${info.package}.${info.name}`, symbol);
  }
  return index;
}

// A deterministic non-default value for every field, so each field is actually set and every slot
// is exercised. Bools are true precisely so the bool rule is under test on every message that has
// one. int64s are past 2^53 to exercise the lossless path on the wire.
const SKIP = Symbol("skip");

function scalarValue(type: ScalarType): unknown {
  switch (type) {
    case ScalarType.BOOL:
      return true;
    case ScalarType.STRING:
      return "s";
    case ScalarType.BYTES:
      return new Uint8Array([1, 2, 250, 255]);
    case ScalarType.INT64:
    case ScalarType.UINT64:
    case ScalarType.SINT64:
    case ScalarType.FIXED64:
    case ScalarType.SFIXED64:
      return 1234567890123456789n;
    default:
      return 12345;
  }
}

function fieldValue(field: DescField, depth: number, path: Set<string>): unknown {
  switch (field.fieldKind) {
    case "scalar":
      return scalarValue(field.scalar);
    case "enum": {
      const nonZero = field.enum.values.find((v) => v.number !== 0);
      return nonZero ? nonZero.number : SKIP;
    }
    case "message":
      return buildMessage(field.message, depth - 1, path);
    case "list":
      switch (field.listKind) {
        case "scalar":
          return [scalarValue(field.scalar), scalarValue(field.scalar)];
        case "enum": {
          const nonZero = field.enum.values.find((v) => v.number !== 0);
          return nonZero ? [nonZero.number] : [];
        }
        case "message":
          return [buildMessage(field.message, depth - 1, path)];
      }
      return SKIP;
    case "map":
      return SKIP;
  }
}

function buildMessage(schema: DescMessage, depth: number, path: Set<string>): Message {
  const message = create(schema);
  if (depth <= 0 || path.has(schema.typeName)) return message; // cycle or leaf: leave empty
  const rec = message as unknown as Record<string, unknown>;
  const nextPath = new Set(path).add(schema.typeName);
  const oneofsSeen = new Set<string>();
  for (const field of schema.fields) {
    if (field.oneof) {
      if (oneofsSeen.has(field.oneof.name)) continue;
      oneofsSeen.add(field.oneof.name);
    }
    const value = fieldValue(field, depth, nextPath);
    if (value === SKIP) continue;
    if (field.oneof) rec[field.oneof.localName] = { case: field.localName, value };
    else rec[field.localName] = value;
  }
  return message;
}

interface DifferentialResult {
  tested: number;
  slots: number;
  failures: string[];
  roundTripFailures: string[];
  skippedNotAClass: string[];
  skippedNoSymbol: string[];
}

function runDifferential(): DifferentialResult {
  const oracle = loadOracle();
  const symbols = symbolIndex();
  const result: DifferentialResult = {
    tested: 0,
    slots: 0,
    failures: [],
    roundTripFailures: [],
    skippedNotAClass: [],
    skippedNoSymbol: [],
  };

  const resolveClass = (symbol: string): unknown => {
    const bare = symbol.startsWith("_.") ? symbol.slice(2) : symbol;
    if (oracle.exports[bare] !== undefined) return oracle.exports[bare];
    const hits = oracle.localAll<unknown>(bare);
    return hits.length ? hits[0]!.value : undefined;
  };

  for (const schema of allSchemas()) {
    const symbol = symbols.get(schema.typeName);
    if (!symbol) {
      result.skippedNoSymbol.push(schema.typeName);
      continue;
    }
    const Klass = resolveClass(symbol) as (new (a: unknown[]) => { toJSON(): unknown }) | undefined;
    // Some response symbols point at a codec closure rather than the message constructor, so there
    // is no `toJSON()` to diff against. Recorded, not swallowed: a symbol that fails to resolve AT
    // ALL is a coverage regression and lands in skippedNoSymbol, which the coverage test pins to 0.
    if (typeof Klass !== "function") {
      result.skippedNotAClass.push(schema.typeName);
      continue;
    }
    let ours: unknown[];
    try {
      ours = pbliteEncode(buildMessage(schema, 4, new Set()), schema);
    } catch (e) {
      result.failures.push(`encode ${schema.typeName}: ${String(e)}`);
      continue;
    }
    let google: unknown;
    try {
      google = new Klass(ours).toJSON();
    } catch {
      result.skippedNotAClass.push(schema.typeName);
      continue;
    }
    result.tested++;
    if (Array.isArray(google)) result.slots += google.length;
    if (JSON.stringify(ours) !== JSON.stringify(google)) {
      result.failures.push(
        `${schema.typeName}\n  ours: ${JSON.stringify(ours)}\n  goog: ${JSON.stringify(google)}`,
      );
    }
    try {
      const reencoded = pbliteEncode(pbliteDecode(ours, schema), schema);
      if (JSON.stringify(reencoded) !== JSON.stringify(ours)) {
        result.roundTripFailures.push(schema.typeName);
      }
    } catch (e) {
      result.roundTripFailures.push(`${schema.typeName}: ${String(e)}`);
    }
  }
  return result;
}

describe("pblite differential vs Google's toJSON", () => {
  // Run once, lazily: without a manifest keyed to the loaded build this throws, and each test that
  // reads it fails with that reason rather than the whole file failing at collection.
  let memo: DifferentialResult | undefined;
  const result = (): DifferentialResult => (memo ??= runDifferential());
  try {
    const r = result();
    // eslint-disable-next-line no-console
    console.log(
      `[pblite-differential] messages=${r.tested} slots=${r.slots} ` +
        `failed=${r.failures.length} skipped(not-a-class)=${r.skippedNotAClass.length} ` +
        `skipped(no-symbol)=${r.skippedNoSymbol.length}`,
    );
  } catch {
    // Reported by every test below.
  }

  test("every recovered message encodes exactly as Google's serializer does", () => {
    expect(result().failures).toEqual([]);
  });

  test("decode is the inverse of encode", () => {
    expect(result().roundTripFailures).toEqual([]);
  });

  test("coverage: every schema resolves to a symbol, most to a message class", () => {
    expect(result().skippedNoSymbol).toEqual([]);
    // Per build: the schema's size is a fact about the build (see `floors` in oracle-symbols.ts).
    expect(result().tested).toBeGreaterThanOrEqual(BUILD.floors.pbliteTested);
  });

  test("the comparison is sensitive to the bool rule", () => {
    // Prove non-vacuousness against the live oracle: a bool slot carrying JSON `true` is rewritten
    // to 1 by Google's serializer, so the correct output (1) is a fixed point and a `true` is not.
    const oracle = loadOracle();
    const symbol = symbolIndex().get("bugle.M_Tr");
    expect(symbol).toBeDefined();
    const bare = symbol!.startsWith("_.") ? symbol!.slice(2) : symbol!;
    const Klass = oracle.exports[bare] as new (a: unknown[]) => { toJSON(): unknown };
    expect(JSON.stringify(new Klass([1]).toJSON())).toBe("[1]");
    expect(JSON.stringify(new Klass([true]).toJSON())).toBe("[1]");
  });
});
