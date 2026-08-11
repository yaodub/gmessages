// pblite: protobuf carried as a JSON array, where the slot at `fieldNumber - 1` holds the value. There is
// no key, so a wrong field number is silently accepted rather than rejected.
//
// Three encoding rules are not guessable from the shape:
//
//   * bool encodes as the NUMBER 1 or 0, never the JSON literal `true`
//   * int64 encodes as a number while it fits a double, and as a decimal STRING once it does not
//   * trailing empty slots are dropped; interior ones are `null`
//
// Get any of them wrong and the body is still valid JSON and still parses. It just differs from what the
// server produced, which is the failure this module is shaped against.

import { create, isFieldSet, toBinary, fromBinary, ScalarType } from "@bufbuild/protobuf";
import { hasOption, getOption } from "@bufbuild/protobuf";
import type { DescField, DescMessage, Message, MessageShape } from "@bufbuild/protobuf";
import { binary_slot } from "../protocol/gen/vendor/pblite_pb.js";
import { parseLossless } from "./json.js";

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE = -MAX_SAFE;

type Rec = Record<string, unknown>;

// ── Descriptor-driven narrowing ───────────────────────────────────────────────────────────────────
//
// This module is reflective: it walks a schema at runtime and the DESCRIPTOR is what says a slot holds a
// message, a list or a scalar. That knowledge cannot be static — `Desc` is a value, not a type parameter
// over each field — so narrowing a slot's value is the one place here that the compiler cannot check.
//
// Rather than a cast at each of a dozen sites, the narrowings live in four named accessors below. Each
// states the invariant it depends on, so a reader sees WHY the assertion holds, and there is one place to
// audit if the descriptor's guarantees ever change. Chokepoints beat vigilance.

/** A message as a bag of fields. Generated messages carry no index signature, so this is the only way in. */
function fields(message: Message): Rec {
  return message as unknown as Rec;
}

/** The descriptor said this field's kind is `message`, so its value is one. */
function asMessage(value: unknown): Message {
  return value as Message;
}

/** The descriptor said this field's kind is `list`, so its value is an array. */
function asList(value: unknown): unknown[] {
  return value as unknown[];
}

/** `ScalarType.BYTES` said so, so the value is bytes. */
function asBytes(value: unknown): Uint8Array {
  return value as Uint8Array;
}

/**
 * A pblite integer slot, which is a number under 2^53 and a decimal string above it.
 *
 * Both go to `BigInt`, and a `bigint` already in hand passes through. Anything else means the descriptor
 * and the wire disagree, and `BigInt` throws rather than producing a plausible zero — the behaviour to want
 * for an identifier.
 */
function asInteger(value: unknown): bigint {
  return typeof value === "bigint" ? value : BigInt(value as number | string);
}

/**
 * A base64 slot. A non-string has no base64 to read, so it yields empty rather than being stringified
 * and decoded into garbage — `String(123)` is `"123"`, which `Buffer.from(_, "base64")` turns into real
 * bytes, exactly the silent-corruption trap this guards. Only a string is a base64 slot.
 */
function asBase64(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/**
 * A oneof's wrapper, as the generated code stores it: `{ case, value }`.
 *
 * Reading `.value` off it is safe for an absent oneof too — the wrapper itself is undefined then, and the
 * optional chain yields undefined, which `isFieldSet` has already ruled out for an encode.
 */
function oneofValue(slot: unknown): unknown {
  return (slot as { value?: unknown } | undefined)?.value;
}

/**
 * Message to pblite array.
 *
 * The array ends at the highest SET field, not at the descriptor's highest field number. Padding out to
 * the descriptor would make every message differ from the server's own encoding. Interior gaps become
 * `null`, because a structural comparison can tell a hole from an explicit null even though
 * `JSON.stringify` renders both the same.
 */
export function pbliteEncode<Desc extends DescMessage>(
  message: MessageShape<Desc>,
  schema: Desc,
): unknown[] {
  const rec = fields(message);
  const out: unknown[] = [];
  for (const field of schema.fields) {
    if (!isFieldSet(message, field)) continue;
    out[field.number - 1] = encodeField(field, readValue(rec, field));
  }
  for (let i = 0; i < out.length; i++) if (out[i] === undefined) out[i] = null;
  return out;
}

/** pblite array to message. `null` and out-of-range slots leave the field at its proto default. */
export function pbliteDecode<Desc extends DescMessage>(
  array: readonly unknown[],
  schema: Desc,
): MessageShape<Desc> {
  const message = create(schema);
  const rec = fields(message);
  for (const field of schema.fields) {
    const raw = array[field.number - 1];
    if (raw === null || raw === undefined) continue;
    writeValue(rec, field, decodeField(field, raw));
  }
  return message;
}

/** Message to the JSON text that goes in an HTTP body. */
export function pbliteSerialize<Desc extends DescMessage>(
  message: MessageShape<Desc>,
  schema: Desc,
): string {
  return JSON.stringify(pbliteEncode(message, schema));
}

/** JSON text to message, with 64-bit integers intact through the parse. */
export function pbliteParse<Desc extends DescMessage>(text: string, schema: Desc): MessageShape<Desc> {
  const value = parseLossless(text);
  if (!Array.isArray(value)) throw new Error("pblite: body is not a JSON array");
  return pbliteDecode(value, schema);
}

function readValue(rec: Rec, field: DescField): unknown {
  if (field.oneof) return oneofValue(rec[field.oneof.localName]);
  return rec[field.localName];
}

function writeValue(rec: Rec, field: DescField, value: unknown): void {
  if (field.oneof) rec[field.oneof.localName] = { case: field.localName, value };
  else rec[field.localName] = value;
}

function encodeField(field: DescField, value: unknown): unknown {
  switch (field.fieldKind) {
    case "scalar":
      return encodeScalar(field.scalar, value);
    case "enum":
      return Number(value);
    case "message":
      return isBinarySlot(field)
        ? encodeBinarySlot(field.message, asMessage(value))
        : pbliteEncode(asMessage(value), field.message);
    case "list":
      return asList(value).map((el) => encodeElement(field, el));
    case "map":
      throw new Error("pblite: map fields are not part of this protocol");
  }
}

function encodeElement(field: DescField & { fieldKind: "list" }, el: unknown): unknown {
  switch (field.listKind) {
    case "scalar":
      return encodeScalar(field.scalar, el);
    case "enum":
      return Number(el);
    case "message":
      return isBinarySlot(field)
        ? encodeBinarySlot(field.message, asMessage(el))
        : pbliteEncode(asMessage(el), field.message);
  }
}

function decodeField(field: DescField, raw: unknown): unknown {
  switch (field.fieldKind) {
    case "scalar":
      return decodeScalar(field.scalar, raw);
    case "enum":
      return Number(raw);
    case "message":
      return isBinarySlot(field)
        ? decodeBinarySlot(field.message, raw)
        : pbliteDecode(asList(raw), field.message);
    case "list":
      return asList(raw).map((el) => decodeElement(field, el));
    case "map":
      throw new Error("pblite: map fields are not part of this protocol");
  }
}

function decodeElement(field: DescField & { fieldKind: "list" }, el: unknown): unknown {
  switch (field.listKind) {
    case "scalar":
      return decodeScalar(field.scalar, el);
    case "enum":
      return Number(el);
    case "message":
      return isBinarySlot(field)
        ? decodeBinarySlot(field.message, el)
        : pbliteDecode(asList(el), field.message);
  }
}

function encodeScalar(type: ScalarType, value: unknown): unknown {
  switch (type) {
    case ScalarType.BOOL:
      // The number, not the literal. `true` is valid JSON here and still wrong.
      return value ? 1 : 0;
    case ScalarType.STRING:
      return value;
    case ScalarType.BYTES:
      return Buffer.from(asBytes(value)).toString("base64");
    case ScalarType.INT64:
    case ScalarType.UINT64:
    case ScalarType.SINT64:
    case ScalarType.FIXED64:
    case ScalarType.SFIXED64:
      return encode64(value);
    default:
      return value; // 32-bit ints, float, double all ride as plain JSON numbers
  }
}

function decodeScalar(type: ScalarType, raw: unknown): unknown {
  switch (type) {
    case ScalarType.BOOL:
      // Accept both, because a peer may send either and neither is worth rejecting a message over.
      return raw === 1 || raw === true;
    case ScalarType.STRING:
      return String(raw);
    case ScalarType.BYTES:
      return new Uint8Array(Buffer.from(asBase64(raw), "base64"));
    case ScalarType.INT64:
    case ScalarType.UINT64:
    case ScalarType.SINT64:
    case ScalarType.FIXED64:
    case ScalarType.SFIXED64:
      // Number or decimal string, both to bigint, so the low digits of a large id survive. A number that
      // arrived already past 2^53 was corrupted before this module saw it — see codec/json.ts.
      return asInteger(raw);
    default:
      return Number(raw);
  }
}

/** Below the safe boundary a number; above it a decimal string. Matching the server's own choice. */
function encode64(value: unknown): number | string {
  const big = asInteger(value);
  return big <= MAX_SAFE && big >= MIN_SAFE ? Number(big) : big.toString();
}

/**
 * Some slots carry a nested message as base64 of its BINARY encoding rather than as a nested pblite
 * array. The `.proto` marks those with the `binary_slot` option, so the schema says which.
 */
function isBinarySlot(field: DescField): boolean {
  return hasOption(field, binary_slot) && getOption(field, binary_slot) === true;
}

function encodeBinarySlot(schema: DescMessage, value: Message): string {
  return Buffer.from(toBinary(schema, value)).toString("base64");
}

function decodeBinarySlot(schema: DescMessage, raw: unknown): Message {
  return fromBinary(schema, new Uint8Array(Buffer.from(asBase64(raw), "base64")));
}
