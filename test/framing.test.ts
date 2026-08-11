// Verifies the framer's framing claims. The trailer suite comes first because it is the entry's
// falsifier: a framer that treats the first `]` as end-of-stream passes every happy-path test and
// silently discards the gRPC-web trailer, which is where the server reports failure.

import { describe, expect, test } from "vitest";
import {
  BLOCK_BATCH_CLOSE,
  BLOCK_BATCH_OPEN,
  BLOCK_DATA,
  BLOCK_HEARTBEAT,
  FramingError,
  StreamFramer,
  classifyBlock,
  type RawFrame,
} from "../src/codec/framing.js";

const DATA_BLOCK = '[null,[["msg-payload"],42]]'; // oneof case 2
const HEARTBEAT = "[null,null,[]]"; // case 3
const BATCH_OPEN = "[null,null,null,1]"; // case 4
const BATCH_CLOSE = "[null,null,null,null,1]"; // case 5
const STATUS = '[16,"UNAUTHENTICATED",[["detail-bytes"]]]';

/** Feed chunks through a framer, collecting frames; end unless told not to. */
function collect(chunks: Array<string | Uint8Array>, opts: { end?: boolean } = {}): RawFrame[] {
  const frames: RawFrame[] = [];
  const framer = new StreamFramer((frame) => frames.push(frame));
  for (const chunk of chunks) framer.push(chunk);
  if (opts.end !== false) framer.end();
  return frames;
}

/** Like collect, but captures the terminal error so frames-before-error stay observable. */
function collectLoose(chunks: Uint8Array[]): { frames: RawFrame[]; error: string | null } {
  const frames: RawFrame[] = [];
  const framer = new StreamFramer((frame) => frames.push(frame));
  try {
    for (const chunk of chunks) framer.push(chunk);
    framer.end();
    return { frames, error: null };
  } catch (err) {
    if (!(err instanceof FramingError)) throw err;
    return { frames, error: err.message };
  }
}

describe("status trailer survives the inner ]", () => {
  test("the trailer after the data array is delivered, not discarded", () => {
    const frames = collect([`[[${DATA_BLOCK}],${STATUS}]`]);
    expect(frames).toEqual([
      { kind: "data", raw: DATA_BLOCK },
      { kind: "status", raw: STATUS },
    ]);
  });

  test("a failing status reaches the caller when the data array is empty", () => {
    expect(collect([`[[],${STATUS}]`])).toEqual([{ kind: "status", raw: STATUS }]);
  });

  test("a failing status reaches the caller when the data array is null", () => {
    expect(collect([`[null,${STATUS}]`])).toEqual([{ kind: "status", raw: STATUS }]);
  });
});

describe("stream shapes", () => {
  test("a normal [[block,block],[status]] stream yields two data blocks and one status", () => {
    const frames = collect([`[[${DATA_BLOCK},${HEARTBEAT}],${STATUS}]`]);
    expect(frames).toEqual([
      { kind: "data", raw: DATA_BLOCK },
      { kind: "data", raw: HEARTBEAT },
      { kind: "status", raw: STATUS },
    ]);
  });

  test("a null trailer yields data frames and no status, and ends cleanly", () => {
    expect(collect([`[[${DATA_BLOCK}],null]`])).toEqual([{ kind: "data", raw: DATA_BLOCK }]);
  });

  test("null in both top-level positions yields no frames and ends cleanly", () => {
    expect(collect(["[null,null]"])).toEqual([]);
  });

  test("an omitted trailer ends cleanly after the data array", () => {
    expect(collect([`[[${DATA_BLOCK}]]`])).toEqual([{ kind: "data", raw: DATA_BLOCK }]);
  });

  test("the empty stream [] ends cleanly from state 1", () => {
    expect(collect(["[]"])).toEqual([]);
  });

  test("whitespace between structural tokens is tolerated, including after stream end", () => {
    const frames = collect([` [ \n [ ${DATA_BLOCK} , ${HEARTBEAT} ] ,\n ${STATUS} ] \r\n`]);
    expect(frames).toHaveLength(3);
  });

  test("frames are delivered as they complete, before the stream ends", () => {
    const frames: RawFrame[] = [];
    const framer = new StreamFramer((frame) => frames.push(frame));
    framer.push(`[[${DATA_BLOCK},`);
    expect(frames).toEqual([{ kind: "data", raw: DATA_BLOCK }]); // long poll: no waiting for the trailer
    framer.push(`${HEARTBEAT}],${STATUS}]`);
    framer.end();
    expect(frames).toHaveLength(3);
  });

  test("null elements inside the data array frame nothing", () => {
    expect(collect([`[[null,${DATA_BLOCK},null],${STATUS}]`])).toEqual([
      { kind: "data", raw: DATA_BLOCK },
      { kind: "status", raw: STATUS },
    ]);
  });
});

describe("frames are raw text, never materialized", () => {
  test("64-bit integers survive verbatim where JSON.parse would round them", () => {
    const big = "9007199254740993"; // 2^53 + 1
    const frames = collect([`[[[null,[${big}]]],null]`]);
    expect(frames[0]?.raw).toBe(`[null,[${big}]]`);
    expect(String(JSON.parse(big))).not.toBe(big); // the hazard the raw form avoids
  });

  test("element text is preserved exactly, including inner whitespace", () => {
    const block = '[null,[ "a" , 1 ]]';
    expect(collect([`[[${block}]]`])).toEqual([{ kind: "data", raw: block }]);
  });
});

describe("errors", () => {
  test("input not starting with [ raises unexpected input token", () => {
    expect(() => collect(["x"])).toThrow(new FramingError("unexpected input token"));
  });

  test("[null] with no trailer is an input error, as in the bundle", () => {
    expect(() => collect(["[null]"])).toThrow(new FramingError("unexpected input token"));
  });

  test("whitespace inside the null-comma lookahead is an input error, as in the bundle", () => {
    expect(() => collect([`[null ,${STATUS}]`])).toThrow(
      new FramingError("unexpected input token"),
    );
  });

  test("extra input after stream end is rejected", () => {
    expect(() => collect([`[[${DATA_BLOCK}],${STATUS}]x`])).toThrow(
      new FramingError("extra input after stream end"),
    );
    expect(() => collect(["[]]"])).toThrow(new FramingError("extra input after stream end"));
  });

  test("a second status element raises extra status, after the first was delivered", () => {
    const frames: RawFrame[] = [];
    const framer = new StreamFramer((frame) => frames.push(frame));
    expect(() => framer.push(`[[],${STATUS},${STATUS}]`)).toThrow(
      new FramingError("extra status"),
    );
    expect(frames).toEqual([{ kind: "status", raw: STATUS }]);
  });

  test("extra status is raised across separate pushes too", () => {
    const framer = new StreamFramer(() => {});
    framer.push(`[[],${STATUS},`);
    expect(() => framer.push(`${STATUS}]`)).toThrow(new FramingError("extra status"));
  });

  test("a null after the status element is skipped, not an extra status", () => {
    expect(collect([`[[],${STATUS},null]`])).toEqual([{ kind: "status", raw: STATUS }]);
  });

  test("a stream truncated by connection close raises unexpected end of stream", () => {
    expect(() => collect([`[[${DATA_BLOCK.slice(0, 8)}`])).toThrow(
      new FramingError("unexpected end of stream"),
    );
    expect(() => collect([""])).toThrow(new FramingError("unexpected end of stream"));
  });

  test("a broken framer stays broken", () => {
    const framer = new StreamFramer(() => {});
    expect(() => framer.push("x")).toThrow(new FramingError("unexpected input token"));
    expect(() => framer.push("[")).toThrow(new FramingError("stream already broken"));
  });
});

describe("block variants (the _.Bz oneof)", () => {
  test("case 2 is data and its payload comes back untouched", () => {
    const block = classifyBlock(DATA_BLOCK);
    expect(block.blockCase).toBe(BLOCK_DATA);
    expect(block.raw).toBe('[["msg-payload"],42]');
  });

  test("case 3 is heartbeat, distinguished from data", () => {
    const block = classifyBlock(HEARTBEAT);
    expect(block.blockCase).toBe(BLOCK_HEARTBEAT);
    expect(block.blockCase).not.toBe(BLOCK_DATA);
  });

  test("cases 4 and 5 are surfaced by case number with payloads untouched", () => {
    expect(classifyBlock(BATCH_OPEN)).toEqual({ blockCase: BLOCK_BATCH_OPEN, raw: "1" });
    expect(classifyBlock(BATCH_CLOSE)).toEqual({ blockCase: BLOCK_BATCH_CLOSE, raw: "1" });
    const opaque = '["opaque",{"k":[1]},18446744073709551615]';
    expect(classifyBlock(`[null,null,null,${opaque}]`)).toEqual({
      blockCase: BLOCK_BATCH_OPEN,
      raw: opaque,
    });
  });

  test("cases 6 and 7 are surfaced even though the client never uses them", () => {
    expect(classifyBlock("[null,null,null,null,null,[]]").blockCase).toBe(6);
    expect(classifyBlock("[null,null,null,null,null,null,[]]").blockCase).toBe(7);
  });

  test("a set field 1 does not affect the oneof case", () => {
    expect(classifyBlock(`["x",[["p"]]]`).blockCase).toBe(BLOCK_DATA);
  });

  test("malformed blocks fail loudly", () => {
    expect(() => classifyBlock("[null]")).toThrow(new FramingError("block sets no oneof case"));
    expect(() => classifyBlock("[null,[1],[2]]")).toThrow(
      new FramingError("block sets more than one oneof case"),
    );
    expect(() => classifyBlock('"x"')).toThrow(new FramingError("block is not an array"));
    expect(() => classifyBlock("[null,[1]")).toThrow(
      new FramingError("unexpected end of stream"),
    );
  });
});

describe("chunk-boundary fuzz", () => {
  // Representative stream: multi-byte UTF-8 (including a 4-byte emoji), escaped quotes, a \u
  // escape, a >2^53 integer, an object payload, a null data element, all four block variants,
  // and a status trailer. Split anywhere, the parse must not change.
  const FUZZ_STREAM =
    `[ [${DATA_BLOCK},null,${HEARTBEAT},` +
    `[null,["héllo \\"wörld\\" 😀\\u0022",123456789012345678,{"k":[true,false,-1.5e3]}]],` +
    `${BATCH_OPEN},${BATCH_CLOSE}] , ${STATUS} ]`;
  const BYTES = new TextEncoder().encode(FUZZ_STREAM);

  test("splitting at every byte offset yields identical frames", () => {
    const baseline = collectLoose([BYTES]);
    expect(baseline.error).toBeNull();
    expect(baseline.frames).toHaveLength(6); // 5 blocks (the null element frames nothing) + 1 status
    for (let at = 1; at < BYTES.length; at++) {
      expect(collectLoose([BYTES.slice(0, at), BYTES.slice(at)])).toEqual(baseline);
    }
    expect(BYTES.length - 1).toBe(224); // offsets exercised, pinned so shrinking the stream is loud
  });

  test("every two-cut split (three chunks) yields identical frames", () => {
    const baseline = collectLoose([BYTES]);
    for (let a = 1; a < BYTES.length; a++) {
      for (let b = a; b < BYTES.length; b++) {
        const got = collectLoose([BYTES.slice(0, a), BYTES.slice(a, b), BYTES.slice(b)]);
        if (got.error !== null || got.frames.length !== baseline.frames.length) {
          expect(got).toEqual(baseline); // only pay assertion cost on failure
        }
      }
    }
  });

  test("one byte at a time yields identical frames", () => {
    const baseline = collectLoose([BYTES]);
    const chunks: Uint8Array[] = [];
    for (let at = 0; at < BYTES.length; at++) chunks.push(BYTES.slice(at, at + 1));
    expect(collectLoose(chunks)).toEqual(baseline);
  });

  test("an erroring stream errors identically at every split, frames-before-error included", () => {
    const bad = new TextEncoder().encode(`[[${DATA_BLOCK}],${STATUS},${STATUS}]`);
    const baseline = collectLoose([bad]);
    expect(baseline.error).toBe("extra status");
    expect(baseline.frames).toHaveLength(2);
    for (let at = 1; at < bad.length; at++) {
      expect(collectLoose([bad.slice(0, at), bad.slice(at)])).toEqual(baseline);
    }
  });
});
