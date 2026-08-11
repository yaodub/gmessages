// Start a conversation with a number that has none.

import { GmessagesError } from "../errors.js";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { ConversationSchema, type Conversation } from "../protocol/gen/bugle_pb.js";
import {
  ContactNumberSchema,
  GetOrCreateConversationRequestSchema,
  GetOrCreateConversationResponseSchema,
  SimSelectorSchema,
} from "../measured/gen/measured_pb.js";
import { operationByName } from "../dispatch/operation-names.js";
import type { OperationDispatcher } from "../dispatch/operation-dispatch.js";

/** A conversation lookup or creation the relay refused or answered undecipherably. */
export class ConversationError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "ConversationError";
  }
}

/**
 * `ContactNumber` field 1, observed as 7 and otherwise unexplained.
 *
 * Unexplained. Sent as the value the capture carried, rather than as a value with a known meaning.
 */
export const CONTACT_NUMBER_F1 = 7;

/**
 * E.164, because that is what the capture carried.
 *
 * The pre-create search at action 49 sent the digits as typed, and action 9 sent `+1`-prefixed — so the
 * client normalises between the two steps and this is the step that wants the normal form. A caller passing
 * something else would be sending a shape this library has not seen work.
 */
function requireE164(number: string): string {
  if (!/^\+[1-9]\d{7,14}$/.test(number)) {
    throw new ConversationError(
      `${number} is not E.164 (a leading + and 8 to 15 digits); the captured request carried the ` +
        `normalised form and this library has not observed any other working`,
    );
  }
  return number;
}

/**
 * GET_OR_CREATE_CONVERSATION (action 9).
 *
 *     {2: repeated ContactNumber{1: 7, 2: number, 3: number}, 5: {1: 2, 2: 1}}
 *
 * Fields 2 and 3 of `ContactNumber` both carried the SAME number in the capture. Nothing observed says what
 * distinguishes them, so both are set from one argument rather than exposing a difference this library cannot explain.
 *
 * The capture was a single recipient, so nothing here exercises the group path and neither an RCS group
 * name nor a create-group flag is sent. Creating a GROUP this way is unimplemented rather than untested.
 */
export function buildGetOrCreateConversationPlaintext(numbers: readonly string[]): Uint8Array {
  if (numbers.length === 0) throw new ConversationError("no recipients");
  const request = create(GetOrCreateConversationRequestSchema, {
    numbers: numbers.map((n) =>
      create(ContactNumberSchema, {
        f1: CONTACT_NUMBER_F1,
        number: requireE164(n),
        numberAgain: requireE164(n),
      }),
    ),
    sim: create(SimSelectorSchema, { f1: 2, f2: 1 }),
  });
  return toBinary(GetOrCreateConversationRequestSchema, request);
}

/**
 * Get the conversation for these numbers, creating it if it does not exist.
 *
 * Returns the CONVERSATION, decoded. The reply envelope is `{2: Conversation, 3: varint}`, which comes from
 * a capture because Google's bundle carries no schema for it. Field 2 is decoded with the generated
 * `Conversation`.
 *
 * IDEMPOTENT, as the name says: called for a number that already has a thread, it returns that thread rather
 * than making a second one. Confirmed live — it returned the conversation the browser had created minutes
 * earlier, with the same id.
 *
 * This also removes the need to find a new thread by searching the conversation listing, which does not work:
 * the listing shows a saved contact's NAME where a caller would look for a number.
 */
export async function getOrCreateConversation(
  dispatcher: OperationDispatcher,
  numbers: readonly string[],
): Promise<Conversation> {
  const bytes = await dispatcher.issueRaw(
    operationByName("GET_OR_CREATE_CONVERSATION"),
    buildGetOrCreateConversationPlaintext(numbers),
  );
  const envelope = fromBinary(GetOrCreateConversationResponseSchema, bytes);
  if (envelope.conversation.length === 0) {
    throw new ConversationError("the response carried no conversation at field 2");
  }
  return fromBinary(ConversationSchema, envelope.conversation);
}
