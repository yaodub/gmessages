// Generated. Do not edit.
//
// Every name here is `ACTION_<n>`. A semantic name belongs in `operation-names.ts`, which states the
// evidence for it.

import type { DescMessage } from "@bufbuild/protobuf";
import * as abuse from "./gen/abuse_pb.js";
import * as bugle from "./gen/bugle_pb.js";
import * as group_ from "./gen/group__pb.js";
import * as pairing from "./gen/pairing_pb.js";
import * as people from "./gen/people_pb.js";
import * as registration from "./gen/registration_pb.js";
import * as relay from "./gen/relay_pb.js";
import * as smartmessaging from "./gen/smartmessaging_pb.js";

/** Google's own label for an operation's wire direction. Note READ can still be outward-visible — see `OUTBOUND_DESPITE_READ_LABEL`. */
export type Direction = "ACK" | "READ" | "WRITE";

export interface Operation {
  /** ACTION_<n>: Google inlines the constants, so nothing in the bundle names the operation. */
  readonly name: string;
  /** Google's action number — the wire identity. */
  readonly action: number;
  readonly direction: Direction;
  /** null means the request type was not recoverable from the call site, NOT that there is none. */
  readonly request: DescMessage | null;
  readonly response: DescMessage | null;
}

export const OPERATIONS: readonly Operation[] = [
  {
    // mw_bugle:58393
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_1",  // [placeholder]
    action: 1,
    direction: "READ",
    request: null,
    response: bugle.Action1ResponseSchema,  // codec Mxa
  },
  {
    // mw_bugle:58459
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_2",  // [placeholder]
    action: 2,
    direction: "READ",
    request: null,
    response: bugle.Action2ResponseSchema,  // codec $xa
  },
  {
    // mw_bugle:58738  request built from _.Yw
    name: "ACTION_3",  // [placeholder]
    action: 3,
    direction: "WRITE",
    request: bugle.M_QsSchema,
    response: bugle.Action3ResponseSchema,  // codec Kya
  },
  {
    // mw_bugle:58223
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_6",  // [placeholder]
    action: 6,
    direction: "READ",
    request: null,
    response: bugle.Action6ResponseSchema,  // codec Cxa
  },
  {
    // mw_bugle:58582
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_9",  // [placeholder]
    action: 9,
    direction: "WRITE",
    request: null,
    response: bugle.Action9ResponseSchema,  // codec Dwa
  },
  {
    // mw_bugle:58684  request built from _.hya
    name: "ACTION_10",  // [placeholder]
    action: 10,
    direction: "WRITE",
    request: bugle.M_FDaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:59070  request built from _.$ya
    name: "ACTION_12",  // [placeholder]
    action: 12,
    direction: "READ",
    request: bugle.M_uEaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:58777  request built from Qya
    name: "ACTION_13",  // [placeholder]
    action: 13,
    direction: "WRITE",
    request: bugle.M_lEaSchema,
    response: bugle.SettingsPushSchema,  // codec Rya
  },
  {
    // mw_bugle:57839
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_15",  // [placeholder]
    action: 15,
    direction: "WRITE",
    request: null,
    response: bugle.Action15ResponseSchema,  // codec fx
  },
  {
    // mw_bugle:58035
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_16",  // [placeholder]
    action: 16,
    direction: "READ",
    request: null,
    response: null,  // codec -
  },
  {
    // mw_bugle:57998  request built from Vta
    name: "ACTION_17",  // [placeholder]
    action: 17,
    direction: "ACK",
    request: bugle.M_mzaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:58666
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_19",  // [placeholder]
    action: 19,
    direction: "WRITE",
    request: null,
    response: bugle.Action19ResponseSchema,  // codec oxa
  },
  {
    // mw_bugle:57777
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_20",  // [placeholder]
    action: 20,
    direction: "WRITE",
    request: null,
    response: bugle.Action20ResponseSchema,  // codec $ta
  },
  {
    // mw_bugle:58425  request built from _.Pva
    name: "ACTION_21",  // [placeholder]
    action: 21,
    direction: "READ",
    request: bugle.M_dBaSchema,
    response: bugle.Action21ResponseSchema,  // codec Tva
  },
  {
    // mw_bugle:58791
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_22",  // [placeholder]
    action: 22,
    direction: "WRITE",
    request: null,
    response: null,  // codec -
  },
  {
    // mw_bugle:58623
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_23",  // [placeholder]
    action: 23,
    direction: "WRITE",
    request: null,
    response: bugle.Action23ResponseSchema,  // codec Pua
  },
  {
    // mw_bugle:58818  request built from _.Ps
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_25",  // [placeholder]
    action: 25,
    direction: "WRITE",
    request: null,
    response: null,  // codec -
  },
  {
    // mw_bugle:57809  request built from _.Ava
    name: "ACTION_26",  // [placeholder]
    action: 26,
    direction: "READ",
    request: bugle.M_PAaSchema,
    response: bugle.Action26ResponseSchema,  // codec Eva
  },
  {
    // mw_bugle:58827  request built from hva
    name: "ACTION_27",  // [placeholder]
    action: 27,
    direction: "READ",
    request: bugle.M_wAaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:58486  request built from _.bya
    name: "ACTION_28",  // [placeholder]
    action: 28,
    direction: "READ",
    request: bugle.M_ADaSchema,
    response: bugle.Action28ResponseSchema,  // codec fya
  },
  {
    // mw_bugle:58293  request built from _.Gva
    name: "ACTION_29",  // [placeholder]
    action: 29,
    direction: "READ",
    request: bugle.M_VAaSchema,
    response: bugle.Action29ResponseSchema,  // codec Lva
  },
  {
    // mw_bugle:58638  request built from gxa
    name: "ACTION_31",  // [placeholder]
    action: 31,
    direction: "READ",
    request: bugle.M_FCaSchema,
    response: bugle.Action31ResponseSchema,  // codec jxa
  },
  {
    // mw_bugle:59117  request built from Uya
    name: "ACTION_32",  // [placeholder]
    action: 32,
    direction: "READ",
    request: bugle.M_pEaSchema,
    response: bugle.Action32ResponseSchema,  // codec Zya
  },
  {
    // mw_bugle:59137  request built from _.Vw
    name: "ACTION_33",  // [placeholder]
    action: 33,
    direction: "READ",
    request: bugle.M_PsSchema,
    response: bugle.Action33ResponseSchema,  // codec Qxa
  },
  {
    // mw_bugle:59151  request built from _.Vw
    name: "ACTION_33_2",  // [placeholder]
    action: 33,
    direction: "WRITE",
    request: bugle.M_PsSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:58506
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_36",  // [placeholder]
    action: 36,
    direction: "READ",
    request: null,
    response: bugle.Action36ResponseSchema,  // codec vwa
  },
  {
    // mw_bugle:58312  request built from Fwa
    name: "ACTION_37",  // [placeholder]
    action: 37,
    direction: "READ",
    request: bugle.M_dCaSchema,
    response: bugle.Action37ResponseSchema,  // codec Hwa
  },
  {
    // mw_bugle:59093  request built from _.Lya
    name: "ACTION_38",  // [placeholder]
    action: 38,
    direction: "WRITE",
    request: bugle.M_gEaSchema,
    response: bugle.Action38ResponseSchema,  // codec Pya
  },
  {
    // mw_bugle:58364  request built from Mva
    name: "ACTION_43",  // [placeholder]
    action: 43,
    direction: "READ",
    request: bugle.M_aBaSchema,
    response: bugle.Action43ResponseSchema,  // codec Nva
  },
  {
    // mw_bugle:57879
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_44",  // [placeholder]
    action: 44,
    direction: "WRITE",
    request: null,
    response: bugle.Action44ResponseSchema,  // codec xza
  },
  {
    // mw_bugle:57898
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_45",  // [placeholder]
    action: 45,
    direction: "WRITE",
    request: null,
    response: bugle.Action44ResponseSchema,  // codec xza
  },
  {
    // mw_bugle:57916  request built from bza
    name: "ACTION_46",  // [placeholder]
    action: 46,
    direction: "READ",
    request: bugle.M_wEaSchema,
    response: bugle.Action46ResponseSchema,  // codec cza
  },
  {
    // mw_bugle:57864
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_47",  // [placeholder]
    action: 47,
    direction: "WRITE",
    request: null,
    response: bugle.Action47ResponseSchema,  // codec jza
  },
  {
    // mw_bugle:57851  request built from xya
    name: "ACTION_48",  // [placeholder]
    action: 48,
    direction: "READ",
    request: bugle.M_VDaSchema,
    response: bugle.Action48ResponseSchema,  // codec yya
  },
  {
    // mw_bugle:58337
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_49",  // [placeholder]
    action: 49,
    direction: "READ",
    request: null,
    response: bugle.Action49ResponseSchema,  // codec fxa
  },
  {
    // mw_bugle:58207  request built from pxa
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_50",  // [placeholder]
    action: 50,
    direction: "WRITE",
    request: null,
    response: bugle.Action50ResponseSchema,  // codec sxa
  },
  {
    // mw_bugle:58247
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_52",  // [placeholder]
    action: 52,
    direction: "READ",
    request: null,
    response: bugle.Action52ResponseSchema,  // codec wya
  },
  {
    // mw_bugle:58262
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_53",  // [placeholder]
    action: 53,
    direction: "READ",
    request: null,
    response: bugle.Action53ResponseSchema,  // codec rva
  },
  {
    // mw_bugle:58537
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_54",  // [placeholder]
    action: 54,
    direction: "WRITE",
    request: null,
    response: bugle.Action54ResponseSchema,  // codec Dya
  },
  {
    // mw_bugle:58281
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_56",  // [placeholder]
    action: 56,
    direction: "READ",
    request: null,
    response: bugle.Action56ResponseSchema,  // codec zva
  },
];

// Lookup by action number; where two sites share one, the last wins. Shared: 33.
export const BY_ACTION: ReadonlyMap<number, Operation> = new Map(
  OPERATIONS.map((o) => [o.action, o] as const).reverse(),
);
