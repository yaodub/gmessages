// Generated. Do not edit.
//
// Every name here is `ACTION_<n>`. A semantic name belongs in `operation-names.ts`, which states the
// evidence for it.

import type { DescMessage } from "@bufbuild/protobuf";
import * as abuse from "./gen/abuse_pb.js";
import * as bugle from "./gen/bugle_pb.js";
import * as group_ from "./gen/group__pb.js";
import * as multidevice from "./gen/multidevice_pb.js";
import * as pairing from "./gen/pairing_pb.js";
import * as people from "./gen/people_pb.js";
import * as registration from "./gen/registration_pb.js";
import * as relay from "./gen/relay_pb.js";
import * as smartmessaging from "./gen/smartmessaging_pb.js";
import * as store from "./gen/store_pb.js";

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
    // mw_bugle:61600
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_1",  // [placeholder]
    action: 1,
    direction: "READ",
    request: null,
    response: bugle.Action1ResponseSchema,  // codec kDa
  },
  {
    // mw_bugle:61656
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_2",  // [placeholder]
    action: 2,
    direction: "READ",
    request: null,
    response: bugle.Action2ResponseSchema,  // codec yDa
  },
  {
    // mw_bugle:61932  request built from _.Qs
    name: "ACTION_3",  // [placeholder]
    action: 3,
    direction: "WRITE",
    request: bugle.M_QsSchema,
    response: bugle.Action3ResponseSchema,  // codec fEa
  },
  {
    // mw_bugle:61431
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_6",  // [placeholder]
    action: 6,
    direction: "READ",
    request: null,
    response: bugle.Action6ResponseSchema,  // codec aDa
  },
  {
    // mw_bugle:61777
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_9",  // [placeholder]
    action: 9,
    direction: "WRITE",
    request: null,
    response: bugle.Action9ResponseSchema,  // codec bCa
  },
  {
    // mw_bugle:61877  request built from _.FDa
    name: "ACTION_10",  // [placeholder]
    action: 10,
    direction: "WRITE",
    request: bugle.M_FDaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:62247  request built from _.uEa
    name: "ACTION_12",  // [placeholder]
    action: 12,
    direction: "READ",
    request: bugle.M_uEaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:61970  request built from lEa
    name: "ACTION_13",  // [placeholder]
    action: 13,
    direction: "WRITE",
    request: bugle.M_lEaSchema,
    response: bugle.SettingsPushSchema,  // codec mEa
  },
  {
    // mw_bugle:61056
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_15",  // [placeholder]
    action: 15,
    direction: "WRITE",
    request: null,
    response: bugle.Action15ResponseSchema,  // codec Zs
  },
  {
    // mw_bugle:61246
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_16",  // [placeholder]
    action: 16,
    direction: "READ",
    request: null,
    response: null,  // codec -
  },
  {
    // mw_bugle:61209  request built from mza
    name: "ACTION_17",  // [placeholder]
    action: 17,
    direction: "ACK",
    request: bugle.M_mzaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:61860
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_19",  // [placeholder]
    action: 19,
    direction: "WRITE",
    request: null,
    response: bugle.Action19ResponseSchema,  // codec NCa
  },
  {
    // mw_bugle:61001
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_20",  // [placeholder]
    action: 20,
    direction: "WRITE",
    request: null,
    response: bugle.Action20ResponseSchema,  // codec rza
  },
  {
    // mw_bugle:61633  request built from _.dBa
    name: "ACTION_21",  // [placeholder]
    action: 21,
    direction: "READ",
    request: bugle.M_dBaSchema,
    response: bugle.Action21ResponseSchema,  // codec hBa
  },
  {
    // mw_bugle:61983
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_22",  // [placeholder]
    action: 22,
    direction: "WRITE",
    request: null,
    response: null,  // codec -
  },
  {
    // mw_bugle:61817
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_23",  // [placeholder]
    action: 23,
    direction: "WRITE",
    request: null,
    response: bugle.Action23ResponseSchema,  // codec dAa
  },
  {
    // mw_bugle:62011  request built from _.$o
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_25",  // [placeholder]
    action: 25,
    direction: "WRITE",
    request: null,
    response: null,  // codec -
  },
  {
    // mw_bugle:61033  request built from _.PAa
    name: "ACTION_26",  // [placeholder]
    action: 26,
    direction: "READ",
    request: bugle.M_PAaSchema,
    response: bugle.Action26ResponseSchema,  // codec TAa
  },
  {
    // mw_bugle:62020  request built from wAa
    name: "ACTION_27",  // [placeholder]
    action: 27,
    direction: "READ",
    request: bugle.M_wAaSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:61682  request built from _.ADa
    name: "ACTION_28",  // [placeholder]
    action: 28,
    direction: "READ",
    request: bugle.M_ADaSchema,
    response: bugle.Action28ResponseSchema,  // codec EDa
  },
  {
    // mw_bugle:61500  request built from _.VAa
    name: "ACTION_29",  // [placeholder]
    action: 29,
    direction: "READ",
    request: bugle.M_VAaSchema,
    response: bugle.Action29ResponseSchema,  // codec $Aa
  },
  {
    // mw_bugle:61831  request built from FCa
    name: "ACTION_31",  // [placeholder]
    action: 31,
    direction: "READ",
    request: bugle.M_FCaSchema,
    response: bugle.Action31ResponseSchema,  // codec ICa
  },
  {
    // mw_bugle:62291  request built from pEa
    name: "ACTION_32",  // [placeholder]
    action: 32,
    direction: "READ",
    request: bugle.M_pEaSchema,
    response: bugle.Action32ResponseSchema,  // codec tEa
  },
  {
    // mw_bugle:62307  request built from _.Ps
    name: "ACTION_33",  // [placeholder]
    action: 33,
    direction: "READ",
    request: bugle.M_PsSchema,
    response: bugle.Action33ResponseSchema,  // codec oDa
  },
  {
    // mw_bugle:62321  request built from _.Ps
    name: "ACTION_33_2",  // [placeholder]
    action: 33,
    direction: "WRITE",
    request: bugle.M_PsSchema,
    response: null,  // codec -
  },
  {
    // mw_bugle:61703
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_36",  // [placeholder]
    action: 36,
    direction: "READ",
    request: null,
    response: bugle.Action36ResponseSchema,  // codec UBa
  },
  {
    // mw_bugle:61519  request built from dCa
    name: "ACTION_37",  // [placeholder]
    action: 37,
    direction: "READ",
    request: bugle.M_dCaSchema,
    response: bugle.Action37ResponseSchema,  // codec fCa
  },
  {
    // mw_bugle:62267  request built from _.gEa
    name: "ACTION_38",  // [placeholder]
    action: 38,
    direction: "WRITE",
    request: bugle.M_gEaSchema,
    response: bugle.Action38ResponseSchema,  // codec kEa
  },
  {
    // mw_bugle:61571  request built from aBa
    name: "ACTION_43",  // [placeholder]
    action: 43,
    direction: "READ",
    request: bugle.M_aBaSchema,
    response: bugle.Action43ResponseSchema,  // codec bBa
  },
  {
    // mw_bugle:61096
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_44",  // [placeholder]
    action: 44,
    direction: "WRITE",
    request: null,
    response: bugle.Action44ResponseSchema,  // codec YEa
  },
  {
    // mw_bugle:61115
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_45",  // [placeholder]
    action: 45,
    direction: "WRITE",
    request: null,
    response: bugle.Action44ResponseSchema,  // codec YEa
  },
  {
    // mw_bugle:61133  request built from wEa
    name: "ACTION_46",  // [placeholder]
    action: 46,
    direction: "READ",
    request: bugle.M_wEaSchema,
    response: bugle.Action46ResponseSchema,  // codec xEa
  },
  {
    // mw_bugle:61081
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_47",  // [placeholder]
    action: 47,
    direction: "WRITE",
    request: null,
    response: bugle.Action47ResponseSchema,  // codec KEa
  },
  {
    // mw_bugle:61068  request built from VDa
    name: "ACTION_48",  // [placeholder]
    action: 48,
    direction: "READ",
    request: bugle.M_VDaSchema,
    response: bugle.Action48ResponseSchema,  // codec WDa
  },
  {
    // mw_bugle:61544
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_49",  // [placeholder]
    action: 49,
    direction: "READ",
    request: null,
    response: bugle.Action49ResponseSchema,  // codec ECa
  },
  {
    // mw_bugle:61415  request built from OCa
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_50",  // [placeholder]
    action: 50,
    direction: "WRITE",
    request: null,
    response: bugle.Action50ResponseSchema,  // codec RCa
  },
  {
    // mw_bugle:61454
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_52",  // [placeholder]
    action: 52,
    direction: "READ",
    request: null,
    response: bugle.Action52ResponseSchema,  // codec UDa
  },
  {
    // mw_bugle:61469
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_53",  // [placeholder]
    action: 53,
    direction: "READ",
    request: null,
    response: bugle.Action53ResponseSchema,  // codec GAa
  },
  {
    // mw_bugle:61733
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_54",  // [placeholder]
    action: 54,
    direction: "WRITE",
    request: null,
    response: bugle.Action54ResponseSchema,  // codec ZDa
  },
  {
    // mw_bugle:61488
    // Request type not recoverable from the call site: the local is a parameter or a
    // function result, not a `new` in the same method. Unknown, not absent.
    name: "ACTION_56",  // [placeholder]
    action: 56,
    direction: "READ",
    request: null,
    response: bugle.Action56ResponseSchema,  // codec OAa
  },
];

// Lookup by action number; where two sites share one, the last wins. Shared: 33.
export const BY_ACTION: ReadonlyMap<number, Operation> = new Map(
  OPERATIONS.map((o) => [o.action, o] as const).reverse(),
);
