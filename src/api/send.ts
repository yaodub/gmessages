// SEND_MESSAGE (action 3): build the request, issue it, return the correlated response.

import { GmessagesError } from "../errors.js";
import { create, toBinary } from "@bufbuild/protobuf";
import {
  MessageSchema,
  M_QsSchema,
  M_SrSchema,
  M_oBaSchema,
  M_pBaSchema,
  M_sBaSchema,
} from "../protocol/gen/bugle_pb.js";
import { mediaFormatFor } from "../protocol/media-formats.js";
import { operationByName } from "../dispatch/operation-names.js";
import type { OperationDispatcher } from "../dispatch/operation-dispatch.js";

/** A send refused before it left (empty text, empty id) or by the relay's ack. */
export class SendError extends GmessagesError {
  constructor(message: string) {
    super(message);
    this.name = "SendError";
  }
}

/**
 * What a text send needs. The send is IRREVERSIBLE once the relay accepts it — SMS cannot be unsent —
 * so anything autonomous should route the built bytes through a human gate first; `buildSendPlaintext`
 * exists so a policy layer can preview exactly what would go out (docs/AGENTS.md).
 */
export interface SendParams {
  readonly conversationId: string;
  readonly text: string;
  /** The sender's own participant id (the device identity's source id). */
  readonly participantId: string;
  /**
   * `M_Qs` field 6. Ask the relay to send over RCS.
   *
   * this library hard-coded this FALSE from the beginning and every send it has made went out as SMS. A capture of
   * Google's client sending to an RCS-capable number has it set TRUE, so the false was not a
   * neutral default — it was this library quietly opting out of RCS on every message.
   *
   * Defaults to false still, because forcing RCS to a number that cannot take it is unobserved and the
   * failure mode is unknown. A caller that wants RCS asks for it.
   */
  readonly forceRcs?: boolean;
}

/**
 * A client-minted id, sent at `M_Qs` field 5 and `Message` field 12 because Google's client sends one
 * there. Whether it comes BACK is an open question, not a fact either way. Measured once: a send with
 * a known id was followed by three pushes carrying its text, and 0 of the 3 carried the id — field 12
 * came back empty. Google's client, though, reads field 12 off every inbound message as its `webId`
 * (the bundle, L56654; the mw_bugle module, L66658), so the echo may depend on the id's FORM: Google's ids are UUID-shaped
 * (no `tmp_` literal exists in its bundles) and this one is not. Until that is tested, correlate a
 * send by the relay's own message id and the participant id (`isOwnMessage`), not by this value.
 */
export function generateTmpId(): string {
  return `tmp_${globalThis.crypto.randomUUID()}`;
}

/**
 * The SEND_MESSAGE request plaintext, from Google's own descriptors.
 *
 *     M_Qs     2 conversationId   3 content(Message)   5 tmpId   6 forceRcs
 *     Message  1 tmpId   7 conversationId   9 participantId   10 messageInfo[]   12 tmpId2
 *     M_sBa    2-6 oneof `value`, text at case f2      M_pBa  1 text
 *
 * `M_sBa`'s fields 2-6 are a oneof. Text rides at field 2 and media at field 3.
 */
export function buildSendPlaintext(params: SendParams, tmpId: string): Uint8Array {
  if (params.text === "") throw new SendError("the message text is empty");
  if (params.conversationId === "") throw new SendError("the conversation id is empty");

  const request = create(M_QsSchema, {
    conversationId: params.conversationId,
    f5: tmpId,
    f6: params.forceRcs ?? false,
    // Field 4, the four-byte constant the real client sends on every send, reaction, typing update and
      // get-or-create. Omitting it works, so it is not required. It is sent anyway because matching the
      // client where it costs nothing narrows the set of unexplained differences.
    f4: create(M_SrSchema, { f1: 2, f2: 1 }),
    content: create(MessageSchema, {
      f1: tmpId,
      conversationId: params.conversationId,
      f9: params.participantId,
      f12: tmpId,
      f10: [
        create(M_sBaSchema, {
          value: { case: "f2", value: create(M_pBaSchema, { f1: params.text }) },
        }),
      ],
    }),
  });
  return toBinary(M_QsSchema, request);
}

/**
 * An already-uploaded attachment. Every field is DERIVED (`M_oBa`) and every value came off a capture of
 * Google's client sending a photo:
 *
 *     M_oBa  1 mediaType   2 mediaId   4 fileName   5 sizeBytes   11 key   14 mimeType
 *
 * `mediaId` and `key` come from `uploadMedia` (api/media.ts): `UploadedMedia` supplies mediaId, key and
 * sizeBytes, and the caller adds fileName and mimeType. Exercised live: this build uploaded a file and
 * the relay delivered it on an SMS thread. That is MMS only — Google's client uses a second upload
 * endpoint for RCS and falls back to this one when RCS degrades, so an RCS media send through here is
 * untested rather than known-good. `M_oBa` 13 (int64 duration) is the one field the client writes that
 * a caller must supply: {@link duration}, for audio and video only.
 */
export interface MediaAttachment {
  /** `M_oBa` field 2. The handle `uploadMedia` returns; `<uuid>/<opaque>` in the capture. */
  readonly mediaId: string;
  readonly fileName: string;
  readonly sizeBytes: bigint;
  /**
   * Field 14. Written LOWERCASED and trimmed, because that is what Google's client does on every send
   * (`f.file.mimeType.toLowerCase()` before both the format lookup and field 14, the bundle,
   * L56927-56929) and what the upload header already did here; the two used to be able to disagree.
   */
  readonly mimeType: string;
  /**
   * Field 13, the int64 Google's client writes for audio and video only (`file.type` 1 or 3, behind a
   * flag; the bundle, L56934) and reads back through `getDuration` (L17250). Omitted from the wire when
   * absent or zero, as the client omits it when the file has none. The UNIT is not established — the
   * bundle copies the number without scaling it — so pass what the receiving client should read back.
   */
  readonly duration?: bigint;
  /**
   * Field 11, the per-file media key — 32 bytes, minted at upload, travelling in the message rather than
   * with the bytes. The live round trip confirmed the key placed here decrypts the attachment read back
   * off the message.
   */
  readonly key: Uint8Array;
  /**
   * Field 1, the `MediaFormats` enum. DERIVED FROM `mimeType` by default, which is what the client does.
   *
     * Override only to reproduce something observed. Defaulting to a fixed 1 sent a PNG out declaring
     * `image/jpeg`, and the relay accepted it because field 14 carries the real MIME, so a live test passed
     * with the wrong value invisible.
   */
  readonly mediaType?: number;
}

/**
 * A send carrying media instead of text. Same request as a text send except `M_sBa` selects its oneof
 * case f3 (media) rather than f2 (text) — the branch this build previously refused to construct at all.
 */
export function buildMediaSendPlaintext(
  params: Omit<SendParams, "text">,
  media: MediaAttachment,
  tmpId: string,
): Uint8Array {
  if (params.conversationId === "") throw new SendError("the conversation id is empty");
  if (media.mediaId === "") throw new SendError("the media id is empty; upload first (uploadMedia) to obtain one");
  const request = create(M_QsSchema, {
    conversationId: params.conversationId,
    f5: tmpId,
    // Honour `forceRcs` here too. The param type is `Omit<SendParams, "text">`, which KEEPS `forceRcs`,
    // so hard-coding false silently discarded a caller's explicit request and sent the attachment over
    // MMS — the same opt-out-of-RCS defect `SendParams.forceRcs` documents, fixed for text and missed
    // for media.
    f6: params.forceRcs ?? false,
    f4: create(M_SrSchema, { f1: 2, f2: 1 }),
    content: create(MessageSchema, {
      f1: tmpId,
      conversationId: params.conversationId,
      f9: params.participantId,
      f12: tmpId,
      f10: [
        create(M_sBaSchema, {
          value: {
            case: "f3",
            value: create(M_oBaSchema, {
              f1: media.mediaType ?? mediaFormatFor(media.mimeType),
              f2: media.mediaId,
              f4: media.fileName,
              f5: media.sizeBytes,
              f11: media.key,
              // Zero is proto3's absent, so an omitted or zero duration writes nothing — the client's own
              // `f.file.ig &&` guard, without a second branch.
              f13: media.duration ?? 0n,
              f14: media.mimeType.trim().toLowerCase(),
            }),
          },
        }),
      ],
    }),
  });
  return toBinary(M_QsSchema, request);
}

/**
 * Send a text.
 *
 * Returns the correlated response bytes. The tmpId is minted here and sent at both field 5 and field 12.
 * On the one send measured it did not come back on any of the three pushes, so a send is confirmed by
 * reading the thread — see {@link generateTmpId} for why that is a measurement and not yet a rule.
 *
 * A capture of Google's client sending to a GROUP is structurally identical to a 1:1 send — unlike
 * UPDATE_CONVERSATION, which needs a different target shape for a group. So one builder covers
 * both, and that is measured rather than assumed.
 */
export function sendMessage(
  dispatcher: OperationDispatcher,
  params: SendParams,
  tmpId: string = generateTmpId(),
): Promise<Uint8Array> {
  return dispatcher.issueRaw(operationByName("SEND_MESSAGE"), buildSendPlaintext(params, tmpId));
}
