// The read stream is one long JSON array that never closes, so this recognises each complete top-level
// element as it lands rather than waiting for a matching bracket.
//
// Two constraints. Elements split across chunk boundaries at any byte, including inside a string or an
// escape, so this is a resumable state machine rather than a parser. And element text is passed on
// UNINTERPRETED: parsing numbers here would round the protocol's 64-bit ids before the codec saw them.

import { GmessagesError } from "../errors.js";

export class FramingError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "FramingError";
  }
}

/**
 * One framer output: `data` is `{1: <element>}` in the bundle's framing, `status` is `{2: …}`.
 * `raw` is the element's JSON text, deliberately never materialized into values: parsing numbers
 * here would silently round the protocol's 64-bit fields. The pblite codec decides,
 * per field descriptor, how each value surfaces.
 */
export interface RawFrame {
  readonly kind: "data" | "status";
  readonly raw: string;
}

export type FrameSink = (frame: RawFrame) => void;

/** The `_.vD` oneof group is `[2,3,4,5,6,7]`; 6 and 7 exist but are never referenced. */
export type BlockCase = 2 | 3 | 4 | 5 | 6 | 7;

export const BLOCK_DATA = 2;
export const BLOCK_HEARTBEAT = 3;
export const BLOCK_BATCH_OPEN = 4;
export const BLOCK_BATCH_CLOSE = 5;

export interface StreamBlock {
  readonly blockCase: BlockCase;
  /**
   * The case's payload slot, raw JSON text. Cases 4 and 5 are surfaced by case number only:
   * Google never reads their payloads, so decoding anything here would be invention.
   */
  readonly raw: string;
}

const isWs = (ch: string): boolean => ch === "\r" || ch === "\n" || ch === " " || ch === "\t";

const NUMBER_CHARS = "0123456789+-.eE";

type ScanMode = "value" | "post" | "key" | "colon" | "string" | "numsign" | "number" | "literal";

/**
 * Scans the inside of one JSON array, incrementally, and emits each top-level element as raw
 * text. Structural only: it tracks nesting, strings, and escapes; element contents pass through
 * uninterpreted.
 */
class ElementScanner {
  private stack: Array<"[" | "{"> = ["["];
  private mode: ScanMode = "value";
  private atOpen = true;
  private keyString = false;
  private escaped = false;
  private hexLeft = 0;
  private literalLeft = "";
  private capture = "";
  private capturing = false;
  done = false;

  /** Consumes from `text[from]`. Returns where scanning stopped: input end, or just past this array's `]`. */
  scan(text: string, from: number, emit: (element: string) => void): number {
    let i = from;
    while (i < text.length && !this.done) {
      const ch = text[i]!;
      switch (this.mode) {
        case "value": {
          if (isWs(ch)) {
            this.take(ch);
            i++;
          } else if (ch === '"') {
            this.begin();
            this.take(ch);
            i++;
            this.mode = "string";
            this.keyString = false;
          } else if (ch === "[") {
            this.begin();
            this.take(ch);
            i++;
            this.stack.push("[");
            this.atOpen = true;
          } else if (ch === "{") {
            this.begin();
            this.take(ch);
            i++;
            this.stack.push("{");
            this.mode = "key";
            this.atOpen = true;
          } else if (ch === "]" && this.atOpen && this.top() === "[") {
            this.take(ch);
            i++;
            this.close(emit);
          } else if (ch === "t" || ch === "f" || ch === "n") {
            this.begin();
            this.take(ch);
            i++;
            this.mode = "literal";
            this.literalLeft = ch === "t" ? "rue" : ch === "f" ? "alse" : "ull";
          } else if (ch === "-") {
            this.begin();
            this.take(ch);
            i++;
            this.mode = "numsign";
          } else if (ch >= "0" && ch <= "9") {
            this.begin();
            this.take(ch);
            i++;
            this.mode = "number";
          } else {
            throw new FramingError("unexpected input token");
          }
          break;
        }
        case "post": {
          if (isWs(ch)) {
            this.take(ch);
            i++;
          } else if (ch === ",") {
            this.take(ch);
            i++;
            this.mode = this.top() === "{" ? "key" : "value";
            this.atOpen = false;
          } else if (ch === "]" && this.top() === "[") {
            this.take(ch);
            i++;
            this.close(emit);
          } else if (ch === "}" && this.top() === "{") {
            this.take(ch);
            i++;
            this.close(emit);
          } else {
            throw new FramingError("unexpected input token");
          }
          break;
        }
        case "key": {
          if (isWs(ch)) {
            this.take(ch);
            i++;
          } else if (ch === '"') {
            this.take(ch);
            i++;
            this.mode = "string";
            this.keyString = true;
          } else if (ch === "}" && this.atOpen) {
            this.take(ch);
            i++;
            this.close(emit);
          } else {
            throw new FramingError("unexpected input token");
          }
          break;
        }
        case "colon": {
          if (isWs(ch)) {
            this.take(ch);
            i++;
          } else if (ch === ":") {
            this.take(ch);
            i++;
            this.mode = "value";
            this.atOpen = false;
          } else {
            throw new FramingError("unexpected input token");
          }
          break;
        }
        case "string": {
          this.take(ch);
          i++;
          if (this.escaped) {
            this.escaped = false;
            // \u consumes the next four characters blindly, whatever they are, matching the
            // bundle's scanner; validating them would reject input Google accepts.
            if (ch === "u") this.hexLeft = 4;
          } else if (this.hexLeft > 0) {
            this.hexLeft--;
          } else if (ch === "\\") {
            this.escaped = true;
          } else if (ch === '"') {
            if (this.keyString) {
              this.keyString = false;
              this.mode = "colon";
            } else {
              this.endScalar(emit);
            }
          }
          break;
        }
        case "numsign": {
          if (ch >= "0" && ch <= "9") {
            this.take(ch);
            i++;
            this.mode = "number";
          } else {
            throw new FramingError("unexpected input token");
          }
          break;
        }
        case "number": {
          if (NUMBER_CHARS.includes(ch)) {
            this.take(ch);
            i++;
          } else {
            this.endScalar(emit); // terminator is not part of the number; reprocess it
          }
          break;
        }
        case "literal": {
          if (ch !== this.literalLeft.charAt(0)) throw new FramingError("unexpected input token");
          this.take(ch);
          i++;
          this.literalLeft = this.literalLeft.slice(1);
          if (this.literalLeft === "") this.endScalar(emit);
          break;
        }
      }
    }
    return i;
  }

  private top(): "[" | "{" | undefined {
    return this.stack[this.stack.length - 1];
  }

  /** A value is starting; if it sits at the top level of this array, start capturing its text. */
  private begin(): void {
    if (this.stack.length === 1 && !this.capturing) {
      this.capturing = true;
      this.capture = "";
    }
  }

  private take(ch: string): void {
    if (this.capturing) this.capture += ch;
  }

  private endScalar(emit: (element: string) => void): void {
    if (this.stack.length === 1 && this.capturing) {
      emit(this.capture);
      this.capturing = false;
    }
    this.mode = "post";
    this.atOpen = false;
  }

  private close(emit: (element: string) => void): void {
    this.stack.pop();
    if (this.stack.length === 0) {
      this.done = true;
      return;
    }
    if (this.stack.length === 1 && this.capturing) {
      emit(this.capture);
      this.capturing = false;
    }
    this.mode = "post";
    this.atOpen = false;
  }
}

/**
 * Incremental parser for the long-poll response body, fed in arbitrary chunks:
 *
 *     [ [ <block>, <block>, … ], <grpc-status> ]
 *
 * Frames are delivered to the sink the moment they complete; the body does not end until the
 * connection does. Errors carry the entry's messages and permanently break the framer.
 */
export class StreamFramer {
  private readonly sink: FrameSink;
  private readonly decoder = new TextDecoder();
  /** States 0..5 as the codec numbers them; 6 = broken. */
  private state = 0;
  private buf = "";
  private scanner: ElementScanner | null = null;
  private statusSeen = false;

  constructor(sink: FrameSink) {
    this.sink = sink;
  }

  push(chunk: Uint8Array | string): void {
    this.run(typeof chunk === "string" ? chunk : this.decoder.decode(chunk, { stream: true }));
  }

  /** The connection closed. A stream that never reached state 5 was truncated, and that is an error. */
  end(): void {
    this.run(this.decoder.decode());
    if (this.state !== 5) {
      this.state = 6;
      throw new FramingError("unexpected end of stream");
    }
  }

  private run(text: string): void {
    if (this.state === 6) throw new FramingError("stream already broken");
    this.buf += text;
    try {
      this.step();
    } catch (err) {
      this.state = 6;
      throw err;
    }
  }

  private step(): void {
    let i = 0;
    scan: while (true) {
      if (this.state === 2 || this.state === 4) {
        const scanner = this.scanner!;
        i = scanner.scan(this.buf, i, (element) => this.emit(element));
        if (!scanner.done) break; // needs more input
        this.scanner = null;
        // The `]` that just closed the data array does NOT end the stream: the gRPC-web status
        // trailer follows it, and it is where the server reports failure. Treating this `]` as
        // end-of-stream is Google's client bug see the codec exists to kill.
        this.state = this.state === 2 ? 3 : 5;
        continue;
      }
      while (i < this.buf.length && isWs(this.buf[i]!)) i++;
      if (i >= this.buf.length) break;
      const ch = this.buf[i]!;
      switch (this.state) {
        case 0: {
          if (ch !== "[") throw new FramingError("unexpected input token");
          this.state = 1;
          i++;
          break;
        }
        case 1: {
          if (ch === "[") {
            this.scanner = new ElementScanner();
            this.state = 2;
            i++;
          } else if (ch === "]") {
            this.state = 5;
            i++;
          } else if (ch === ",") {
            this.state = 3; // not consumed; state 3 consumes it, as in the bundle's framer
          } else if (ch === "n") {
            // A null data array must read exactly `null,` — five characters, no whitespace
            // inside, comma required. `[null]` with no trailer is an input error, per Google's
            // own literal lookahead. Do not "fix" either property.
            if (this.buf.length - i < 5) break scan; // cannot decide until more bytes arrive
            if (!this.buf.startsWith("null,", i)) throw new FramingError("unexpected input token");
            this.state = 3; // not consumed; state 3 consumes it
          } else {
            throw new FramingError("unexpected input token");
          }
          break;
        }
        case 3: {
          if (ch === ",") {
            this.openStatus();
            i++;
          } else if (ch === "n") {
            if (this.buf.length - i < 5) break scan;
            if (!this.buf.startsWith("null,", i)) throw new FramingError("unexpected input token");
            this.openStatus();
            i += 5;
          } else if (ch === "]") {
            this.state = 5;
            i++;
          } else {
            throw new FramingError("unexpected input token");
          }
          break;
        }
        default: {
          // state 5
          throw new FramingError("extra input after stream end");
        }
      }
    }
    this.buf = this.buf.slice(i);
  }

  private openStatus(): void {
    // No `[` is consumed here. The trailer is scanned as the remainder of the OUTER array, with
    // exactly one further element allowed; the bundle seeds its element parser with a synthetic
    // "[" to the same effect.
    this.scanner = new ElementScanner();
    this.state = 4;
  }

  private emit(element: string): void {
    if (element === "null") return; // a null element frames nothing; a null trailer is skipped, not an error
    if (this.state === 2) {
      this.sink({ kind: "data", raw: element });
      return;
    }
    if (this.statusSeen) throw new FramingError("extra status");
    this.statusSeen = true;
    this.sink({ kind: "status", raw: element });
  }
}

/**
 * Reads which oneof case a `{1: …}` block element set. `raw` is the block's JSON text as the
 * framer delivered it; the returned payload is the case's slot, still raw.
 */
export function classifyBlock(raw: string): StreamBlock {
  let i = 0;
  while (i < raw.length && isWs(raw[i]!)) i++;
  if (raw[i] !== "[") throw new FramingError("block is not an array");
  const elements: string[] = [];
  const scanner = new ElementScanner();
  const stop = scanner.scan(raw, i + 1, (element) => elements.push(element));
  if (!scanner.done) throw new FramingError("unexpected end of stream");
  for (let j = stop; j < raw.length; j++) {
    if (!isWs(raw[j]!)) throw new FramingError("unexpected input token");
  }
  let found: StreamBlock | null = null;
  for (let field = 2; field <= 7; field++) {
    const slot = elements[field - 1]; // pblite: index = field number - 1
    if (slot === undefined || slot === "null") continue;
    if (found !== null) throw new FramingError("block sets more than one oneof case");
    found = { blockCase: field as BlockCase, raw: slot };
  }
  if (found === null) throw new FramingError("block sets no oneof case");
  return found;
}
