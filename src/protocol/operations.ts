// Generated. Do not edit.
//
// Every name here is `ACTION_<n>`. A semantic name belongs in `operation-names.ts`, which states the
// evidence for it.

import type { DescMessage } from "@bufbuild/protobuf";
import * as abuse from "./gen/abuse_pb.js";
import * as bugle from "./gen/bugle_pb.js";
import * as group_ from "./gen/group__pb.js";
import * as mls from "./gen/mls_pb.js";
import * as people from "./gen/people_pb.js";
import * as registration from "./gen/registration_pb.js";
import * as relay from "./gen/relay_pb.js";
import * as smartmessaging from "./gen/smartmessaging_pb.js";
import * as sticker from "./gen/sticker_pb.js";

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
    // mw_bugle:60160
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_1",  // [placeholder]
    action: 1,
    direction: "READ",
    request: null,
    response: bugle.Action1ResponseSchema,  // codec LJa
  },
  {
    // mw_bugle:60226
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_2",  // [placeholder]
    action: 2,
    direction: "READ",
    request: null,
    response: bugle.Action2ResponseSchema,  // codec ZJa
  },
  {
    // mw_bugle:60536  request built from _.DKa
    name: "ACTION_3",  // [placeholder]
    action: 3,
    direction: "WRITE",
    request: bugle.M_QsSchema,
    response: bugle.Action3ResponseSchema,  // codec HKa
  },
  {
    // mw_bugle:59988
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_6",  // [placeholder]
    action: 6,
    direction: "READ",
    request: null,
    response: bugle.Action6ResponseSchema,  // codec BJa
  },
  {
    // mw_bugle:60380
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_9",  // [placeholder]
    action: 9,
    direction: "WRITE",
    request: null,
    response: bugle.Action9ResponseSchema,  // codec wIa
  },
  {
    // mw_bugle:60482  request built from _.gKa
    name: "ACTION_10",  // [placeholder]
    action: 10,
    direction: "WRITE",
    request: bugle.M_FDaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:60848  request built from _.XKa
    name: "ACTION_12",  // [placeholder]
    action: 12,
    direction: "READ",
    request: bugle.M_uEaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:60555  request built from NKa
    name: "ACTION_13",  // [placeholder]
    action: 13,
    direction: "WRITE",
    request: bugle.M_lEaSchema,
    response: bugle.SettingsPushSchema,  // codec OKa
  },
  {
    // mw_bugle:59644
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_15",  // [placeholder]
    action: 15,
    direction: "WRITE",
    request: null,
    response: bugle.Action15ResponseSchema,  // codec Ev
  },
  {
    // mw_bugle:59819
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_16",  // [placeholder]
    action: 16,
    direction: "READ",
    request: null,
    response: null,  // codec -
  },
  {
    // mw_bugle:59776  request built from GFa
    name: "ACTION_17",  // [placeholder]
    action: 17,
    direction: "ACK",
    request: bugle.M_mzaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:60462
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_19",  // [placeholder]
    action: 19,
    direction: "WRITE",
    request: null,
    response: bugle.Action19ResponseSchema,  // codec nJa
  },
  {
    // mw_bugle:59550
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_20",  // [placeholder]
    action: 20,
    direction: "WRITE",
    request: null,
    response: bugle.Action20ResponseSchema,  // codec LFa
  },
  {
    // mw_bugle:60193  request built from _.DHa
    name: "ACTION_21",  // [placeholder]
    action: 21,
    direction: "READ",
    request: bugle.M_dBaSchema,
    response: bugle.Action21ResponseSchema,  // codec HHa
  },
  {
    // mw_bugle:60569
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_22",  // [placeholder]
    action: 22,
    direction: "WRITE",
    request: null,
    response: null,  // codec -
  },
  {
    // mw_bugle:60420
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_23",  // [placeholder]
    action: 23,
    direction: "WRITE",
    request: null,
    response: bugle.Action23ResponseSchema,  // codec BGa
  },
  {
    // mw_bugle:60596  request built from _.Jq
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_25",  // [placeholder]
    action: 25,
    direction: "WRITE",
    request: null,
    response: null,  // codec -
  },
  {
    // mw_bugle:59582  request built from _.oHa
    name: "ACTION_26",  // [placeholder]
    action: 26,
    direction: "READ",
    request: bugle.M_PAaSchema,
    response: bugle.Action26ResponseSchema,  // codec sHa
  },
  {
    // mw_bugle:60605  request built from TGa
    name: "ACTION_27",  // [placeholder]
    action: 27,
    direction: "READ",
    request: bugle.M_wAaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:60254  request built from _.aKa
    name: "ACTION_28",  // [placeholder]
    action: 28,
    direction: "READ",
    request: bugle.M_ADaSchema,
    response: bugle.Action28ResponseSchema,  // codec eKa
  },
  {
    // mw_bugle:60061  request built from _.uHa
    name: "ACTION_29",  // [placeholder]
    action: 29,
    direction: "READ",
    request: bugle.M_VAaSchema,
    response: bugle.Action29ResponseSchema,  // codec zHa
  },
  {
    // mw_bugle:60434  request built from fJa
    name: "ACTION_31",  // [placeholder]
    action: 31,
    direction: "READ",
    request: bugle.M_FCaSchema,
    response: bugle.Action31ResponseSchema,  // codec iJa
  },
  {
    // mw_bugle:60892  request built from RKa
    name: "ACTION_32",  // [placeholder]
    action: 32,
    direction: "READ",
    request: bugle.M_pEaSchema,
    response: bugle.Action32ResponseSchema,  // codec WKa
  },
  {
    // mw_bugle:60923  request built from _.tv
    name: "ACTION_33",  // [placeholder]
    action: 33,
    direction: "READ",
    request: bugle.M_PsSchema,
    response: bugle.Action33ResponseSchema,  // codec PJa
  },
  {
    // mw_bugle:60938  request built from _.tv
    name: "ACTION_33_2",  // [placeholder]
    action: 33,
    direction: "WRITE",
    request: bugle.M_PsSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:60274
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_36",  // [placeholder]
    action: 36,
    direction: "READ",
    request: null,
    response: bugle.Action36ResponseSchema,  // codec oIa
  },
  {
    // mw_bugle:60080  request built from yIa
    name: "ACTION_37",  // [placeholder]
    action: 37,
    direction: "READ",
    request: bugle.M_dCaSchema,
    response: bugle.Action37ResponseSchema,  // codec CIa
  },
  {
    // mw_bugle:60868  request built from _.IKa
    name: "ACTION_38",  // [placeholder]
    action: 38,
    direction: "WRITE",
    request: bugle.M_gEaSchema,
    response: bugle.Action38ResponseSchema,  // codec MKa
  },
  {
    // mw_bugle:60131  request built from AHa
    name: "ACTION_43",  // [placeholder]
    action: 43,
    direction: "READ",
    request: bugle.M_aBaSchema,
    response: bugle.Action43ResponseSchema,  // codec BHa
  },
  {
    // mw_bugle:59684
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_44",  // [placeholder]
    action: 44,
    direction: "WRITE",
    request: null,
    response: bugle.Action44ResponseSchema,  // codec tLa
  },
  {
    // mw_bugle:59703
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_45",  // [placeholder]
    action: 45,
    direction: "WRITE",
    request: null,
    response: bugle.Action44ResponseSchema,  // codec tLa
  },
  {
    // mw_bugle:59721  request built from ZKa
    name: "ACTION_46",  // [placeholder]
    action: 46,
    direction: "READ",
    request: bugle.M_wEaSchema,
    response: bugle.Action46ResponseSchema,  // codec $Ka
  },
  {
    // mw_bugle:59669
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_47",  // [placeholder]
    action: 47,
    direction: "WRITE",
    request: null,
    response: bugle.Action47ResponseSchema,  // codec fLa
  },
  {
    // mw_bugle:59656  request built from tKa
    name: "ACTION_48",  // [placeholder]
    action: 48,
    direction: "READ",
    request: bugle.M_VDaSchema,
    response: bugle.Action48ResponseSchema,  // codec uKa
  },
  {
    // mw_bugle:60105
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_49",  // [placeholder]
    action: 49,
    direction: "READ",
    request: null,
    response: bugle.Action49ResponseSchema,  // codec eJa
  },
  {
    // mw_bugle:59972  request built from oJa
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_50",  // [placeholder]
    action: 50,
    direction: "WRITE",
    request: null,
    response: bugle.Action50ResponseSchema,  // codec rJa
  },
  {
    // mw_bugle:60006
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_52",  // [placeholder]
    action: 52,
    direction: "READ",
    request: null,
    response: bugle.Action52ResponseSchema,  // codec sKa
  },
  {
    // mw_bugle:60022
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_53",  // [placeholder]
    action: 53,
    direction: "READ",
    request: null,
    response: bugle.Action53ResponseSchema,  // codec eHa
  },
  {
    // mw_bugle:60304
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_54",  // [placeholder]
    action: 54,
    direction: "WRITE",
    request: null,
    response: bugle.Action54ResponseSchema,  // codec zKa
  },
  {
    // mw_bugle:60043
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_56",  // [placeholder]
    action: 56,
    direction: "READ",
    request: null,
    response: bugle.Action56ResponseSchema,  // codec nHa
  },
];

// Lookup by action number; where two sites share one, the last wins. Shared: 33.
export const BY_ACTION: ReadonlyMap<number, Operation> = new Map(
  OPERATIONS.map((o) => [o.action, o] as const).reverse(),
);
