// Every minified coordinate the oracle suites use, per Google build — and which build is loaded.
//
// A minified name is a coordinate into ONE build: Google renames nearly every identifier on each
// rebuild while the structure survives. So no suite hardcodes a name. Each asks this table for a
// ROLE (`byteHash`, `ackBuilder`), and the table answers for the build the loader is pointed at.
//
// Which build: `GM_CAPTURE_DIR` names the capture directory (default: the tracked `capture/`, resolved
// against the working directory when relative), and that directory's `MANIFEST.json` `clientVersion`
// selects the row. A capture with no row fails loudly: a new build is re-pointed here, never guessed.
//
// How a row is made: every new name was found by STRUCTURE, not by name — the old function's body,
// constants and call shape, matched to the unique function in the new build that does the same.
// The trailing comment on each entry is the line in that build's PRETTY file (`pretty/<module>.js`)
// where the definition sits, and the anchor that identified it. A re-point cites its evidence.
//
// Class symbols for the generated schema are NOT here: they live in `proto/manifest.json`, one
// manifest per build, and a row names its manifest (or `null` until one is keyed to that build).
//
// Imports only node builtins; `js-oracle.ts` and the suites read it, and it reads nothing of theirs.

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

/** A module loaded as a DELTA over the base: `file` minus its common prefix with `base`. */
export interface Layer {
  readonly name: string;
  readonly file: string;
  readonly base: string;
}

/** The roles the suites ask for. Values are names in that build; see each row for provenance. */
export interface OracleSymbols {
  // ---- the message kernel (exports) ----
  /** `_.n`, the message base class: `constructor(a) {this.<backing> = ...}`, `toJSON`, `serialize`. */
  readonly messageBase: string;
  /** `b => <binaryWriter>(b, descriptor)`: a descriptor-driven binary serializer factory. */
  readonly serializerFactory: string;
  /** The prototype method `<Ctor>.prototype.X = <factory>(descriptor)` installs: binary bytes out. */
  readonly serializeMethod: string;
  /**
   * The message base's pblite-JSON serializer, `X(a) { return JSON.stringify(<toArray>(this, a)) }`:
   * what an RPC stub calls to put a request on the wire. Unminified (`serialize`) until 20261218.
   */
  readonly jsonSerializeMethod: string;
  /** The request classes' header setter, `X(a) { return _.U(this, 1, a) }`. */
  readonly setHeaderMethod: string;
  readonly setString: string;
  readonly setBytes: string;
  readonly setInt64: string;
  readonly setInt32: string;
  readonly setEnum: string;
  readonly setMessage: string;
  readonly getInt64: string;
  readonly int64ToDecimal: string;
  readonly getBytes: string;
  readonly bytesToU8: string;
  readonly getBool: string;
  readonly getMessage: string;

  // ---- payload crypto (module-locals) ----
  readonly payloadCipher: string;
  readonly hkdf: string;
  readonly byteHash: string;
  readonly rev1Digest: string;
  readonly d2dSalt: string;
  /** `new InjectionToken("DERIVE_GAIA_PAIRING_REV1_KEYS", {factory: () => deriver})`. */
  readonly rev1KeysToken: string;
  /** InjectionToken's provider property, and the provider's factory property. */
  readonly tokenProvider: string;
  readonly providerFactory: string;
  /** The `{enc, hmac}` key pair's two property names, as the bundle carries it. */
  readonly keyPairEnc: string;
  readonly keyPairHmac: string;
  readonly storageEncKey: string;
  readonly storageHmacKey: string;
  readonly dittoSalt1: string;
  readonly dittoInfo1: string;
  readonly dittoSalt2: string;
  readonly dittoInfo2: string;
  /** Accept ServerInit: the handshake function with `encode("client")`/`encode("server")` inline. */
  readonly acceptServerInit: string;
  /** "Pairing to phone": persists the derived pair under the two storage keys. */
  readonly persistPairing: string;
  /** The arrow parameter inside `persistPairing` that holds the derived pair (`d => ... set(k, d.<enc>)`). */
  readonly persistResultParam: string;

  // ---- the UKEY2 handshake ----
  readonly clientFinishedBuilder: string;
  readonly ukey2EnvelopeSerializer: string;
  readonly cipherCommitmentBuilder: string;
  readonly clientInitBuilder: string;
  readonly gaiaPairingRequestContainer: string;
  readonly ukey2Message: string;
  readonly signInDeviceIdDescriptor: string;
  readonly signInNonceDescriptor: string;
  readonly ukey2ClientInitClass: string;
  readonly ukey2ServerInit: string;
  readonly ukey2ClientFinishedClass: string;
  readonly genericPublicKey: string;

  // ---- the sign-in request ----
  /**
   * `nonce bytes -> nonce message`. A NAME where Google keeps the function; an EXPRESSION, evaluated
   * in the base module's scope, where Google inlined it — transcribed verbatim from the cited line.
   */
  readonly signInNonceBuilder: string;
  readonly deviceIdBlank: string;
  /** `(deviceId, id) -> deviceId`; name or inlined expression, as `signInNonceBuilder`. */
  readonly deviceIdWithId: string;
  readonly signInBuilder: string;
  /**
   * The sign-in builder's call shape. `serviceNetworkKey` names the property of a leading service
   * argument the builder reads the network from; `null` means the builder takes the init bag alone
   * and hardcodes the network. `nonceKey` is the init bag's nonce property.
   */
  readonly signInServiceNetworkKey: string | null;
  readonly signInNonceKey: string;

  /**
   * The browser attestation Google attaches to sign-in, from 20261201 on; `null` in a build without it.
   *
   * Neither half is a callable function: the token is built at the end of an async function that runs
   * the attestation program first, and attached by a second one that calls the first. So the table
   * carries the STATEMENTS, verbatim, and names the function each sits in; the suite first checks the
   * statements against that function's source in the capture, then runs them in the base scope.
   */
  readonly attestation: {
    /** The function whose tail builds the token message, and that tail. Reads `x` (the result) and `t`. */
    readonly tokenHost: string;
    readonly tokenStatements: string;
    /** `x`'s snapshot and nonce properties, and `t`'s answers-a-challenge property. */
    readonly snapshotKey: string;
    readonly nonceKey: string;
    readonly retryKey: string;
    /** The function that sets the token on the request, and that statement. Reads `b` (request), `c` (token). */
    readonly attachHost: string;
    readonly attachStatements: string;
  } | null;

  // ---- subscribe ----
  readonly outgoingRpcData: string;
  readonly getUpdatesSerializer: string;

  // ---- the Tachyon codecs ----
  readonly clientInfo: string;
  readonly authHeader: string;
  readonly registerInner: string;
  readonly refreshRequest: string;
  readonly refreshResponse: string;
  readonly tokenData: string;
  readonly receiveRequest: string;
  readonly resumeCursor: string;
  readonly ackBuilder: string;

  // ---- media (mw_bugle) ----
  readonly startMediaUpload: string;
  readonly mediaInfo: string;
  readonly uploadMediaResponse: string;

  // ---- the descriptor oracle's own sensitivity probe ----
  readonly domainMessage: string;

  /** The bundle-URL shape check the loader's `bundle_url.txt` guard mirrors. Documentation only. */
  readonly bundleUrlCheck: string;
}

export interface OracleBuild {
  readonly clientVersion: string;
  /** The base bundle, loaded whole. */
  readonly base: string;
  /** Every other module, as a delta over `base`, in load order. */
  readonly layers: readonly Layer[];
  /** This build's proto manifest, relative to the package root; `null` until one is keyed to it. */
  readonly protoManifest: string | null;
  /**
   * Exceptions the bundle is KNOWN to swallow at load, matched by substring, in order. Anything else —
   * one more, one fewer, a different one — fails the load: an unstubbed `Path2D` once halved the
   * export table in silence, and a list nobody checks is how that happens again.
   */
  readonly expectedLoadErrors: readonly string[];
  /**
   * Coverage floors for the schema oracles, per build, because the schema's size is a fact about the
   * build: 20260918 dropped Google's MessageStore, Fi and People-list client code, and 188 classes
   * with it. Each floor sits just under that build's measured count, so a real regression still trips.
   */
  readonly floors: {
    /** descriptor-oracle: messages probed. */
    readonly descriptorMessages: number;
    /** descriptor-oracle: fields checked against Google's serializer. */
    readonly descriptorFields: number;
    /** pblite-differential: messages diffed against Google's `toJSON()`. */
    readonly pbliteTested: number;
  };
  /**
   * Where the pairing verification emoji live in this build, as coordinates for whoever re-extracts
   * them (`src/pairing/emoji-table.ts` is a transcription). The emoji are `\uXXXX` escapes in the
   * source, so search for the escaped form. Documentation for the builds with one revision; from the
   * build that carries two, pairing-oracle.test.ts evaluates the module's own table statements out of
   * `file` and compares every revision entry for entry.
   */
  readonly pairingEmoji: {
    /** The capture file holding the tables. */
    readonly file: string;
    /** The revision-0 table: one space-separated string, indexed `table[n % table.length]`. */
    readonly base: string;
    /** The revision patches: where they sit and how many revisions the build carries. */
    readonly revisions: string;
    readonly revisionCount: number;
  };
  readonly sym: OracleSymbols;
}

/** Build `20260730` (`uMtR9zMXOZA`): the earliest build this table carries. */
const B20260730: OracleBuild = {
  clientVersion: "20260730",
  base: "pretty/messagesweb-mw_b.js",
  layers: [
    { name: "mw_bootstrap", file: "pretty/mw_bootstrap.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mw_bugle", file: "pretty/mw_bugle.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mw_pnl", file: "pretty/mw_pnl.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mw_pair", file: "mw_pair.js", base: "messagesweb-mw_b.js" },
    { name: "mw_rcs_chat", file: "mw_rcs_chat.js", base: "messagesweb-mw_b.js" },
    { name: "mw_cloud_store_module", file: "mw_cloud_store_module.js", base: "messagesweb-mw_b.js" },
  ],
  protoManifest: "proto/manifest-20260730.json",
  expectedLoadErrors: [],
  floors: { descriptorMessages: 200, descriptorFields: 1000, pbliteTested: 320 }, // measured 298 / 1269 / 326
  pairingEmoji: {
    file: "mw_pair.js", // raw only; this capture has no pretty copy of it
    base: "L3691, the string before `Use emoji verification code original`",
    revisions: "L3691, the two one-element arrays applied in a loop after `Use emoji verification code revision`",
    revisionCount: 1,
  },
  sym: {
    messageBase: "n", // mw_b:16448
    serializerFactory: "zd", // mw_b:1988
    serializeMethod: "ha", // mw_b:40969  `nsa.prototype.ha = _.Ad([0, _.Fr])`
    jsonSerializeMethod: "serialize", // mw_b:16455  `serialize(a) { return JSON.stringify($ba(this, a)) }`
    setHeaderMethod: "setHeader", // mw_b:37744
    setString: "p", // mw_b:15986
    setBytes: "Xq", // mw_b:15992
    setInt64: "Uq", // mw_b:15973
    setInt32: "lo", // mw_b:15961
    setEnum: "ko", // mw_b:15998
    setMessage: "U", // mw_b:15823
    getInt64: "Xo", // mw_b:15903
    int64ToDecimal: "Dm", // mw_b:9944
    getBytes: "yn", // mw_b:15754
    bytesToU8: "An", // mw_b:15460
    getBool: "fp", // mw_b:15891
    getMessage: "T", // mw_b:15803

    payloadCipher: "w3a", // mw_b:46887
    hkdf: "Dn", // mw_b:11023
    byteHash: "isa", // mw_b:11036
    rev1Digest: "ksa", // mw_b:11014
    d2dSalt: "gsa", // mw_b:41016
    rev1KeysToken: "Keb", // mw_b:62767
    tokenProvider: "Fa",
    providerFactory: "Aa",
    keyPairEnc: "zv",
    keyPairHmac: "Gz",
    storageEncKey: "$Ya", // mw_b:43934
    storageHmacKey: "aZa", // mw_b:43937
    dittoSalt1: "Geb", // mw_b:62763
    dittoInfo1: "Heb", // mw_b:62764
    dittoSalt2: "Ieb", // mw_b:62765
    dittoInfo2: "Jeb", // mw_b:62766
    acceptServerInit: "$ra", // mw_b:10946
    persistPairing: "tgb", // mw_b:63938
    persistResultParam: "d", // mw_b:63945  `_.H(d => d.Ada ? (... a.kb.set($Ya, d.zv) ...`

    clientFinishedBuilder: "hsa", // mw_b:11054
    ukey2EnvelopeSerializer: "fsa", // mw_b:40988
    cipherCommitmentBuilder: "Vra", // mw_b:11047
    clientInitBuilder: "Ura", // mw_b:40975
    gaiaPairingRequestContainer: "_.VEa", // mw_b:18499
    ukey2Message: "UEa", // mw_b:18498
    signInDeviceIdDescriptor: "cz", // mw_b:37696
    signInNonceDescriptor: "aFa", // mw_b:18518
    ukey2ClientInitClass: "TUa", // mw_b:40982
    ukey2ServerInit: "VUa", // mw_b:40994
    ukey2ClientFinishedClass: "nsa", // mw_b:40964
    genericPublicKey: "WUa", // mw_b:41010

    signInNonceBuilder: "$Ea", // mw_b:18509
    deviceIdBlank: "XRa", // mw_b:37678
    deviceIdWithId: "YRa", // mw_b:37682
    signInBuilder: "u7a", // mw_b:50939
    signInServiceNetworkKey: "oa", // `_.Zy(new _.$y, a.oa)`, mw_b:50940
    signInNonceKey: "vga", // `b.vga && _.Fn(c, 36, b.vga)`, mw_b:50945
    attestation: null,

    outgoingRpcData: "lAa", // mw_b:17189
    getUpdatesSerializer: "hCa", // mw_b:17792

    clientInfo: "LRa", // mw_b:37614
    authHeader: "$y", // mw_b:37664
    registerInner: "dz", // mw_b:37724
    refreshRequest: "hSa", // mw_b:37737
    refreshResponse: "Az", // mw_b:38478
    tokenData: "rz", // mw_b:38461
    receiveRequest: "HSa", // mw_b:38437
    resumeCursor: "FSa", // mw_b:38418
    ackBuilder: "wSa", // mw_b:38338

    startMediaUpload: "Fyc", // mw_bugle:74360
    mediaInfo: "uyc", // mw_bugle:74289
    uploadMediaResponse: "zyc", // mw_bugle:74321

    domainMessage: "Js", // mw_b:17715

    bundleUrlCheck: "Zwa", // mw_b:68986
  },
};

/**
 * Build `20260918` (`p7hm3OdjVuw`). Re-pointed by structure from `20260730`; every line below is in
 * `capture-20260918/pretty/`, and the anchor after it is what made the match unique.
 */
const B20260918: OracleBuild = {
  clientVersion: "20260918",
  base: "pretty/messagesweb-mw_b.js",
  // The 20260730 set, re-read against this build's 21 modules. `mw_pair` now has a pretty copy and
  // loads from it. `mw_cloud_store_module` no longer exists (and no module carries the
  // `jibemessagestore` strings it held). `mw_authentication` is new and was captured pretty, so it
  // loads too; it is the module that needs `documentElement.tagName` (see js-oracle.ts).
  layers: [
    { name: "mw_bootstrap", file: "pretty/mw_bootstrap.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mw_bugle", file: "pretty/mw_bugle.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mw_pnl", file: "pretty/mw_pnl.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mw_pair", file: "pretty/mw_pair.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mw_authentication", file: "pretty/mw_authentication.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mw_rcs_chat", file: "mw_rcs_chat.js", base: "messagesweb-mw_b.js" },
  ],
  protoManifest: "proto/manifest-20260918.json",
  expectedLoadErrors: [],
  floors: { descriptorMessages: 190, descriptorFields: 760, pbliteTested: 220 }, // measured 193 / 769 / 223
  pairingEmoji: {
    file: "pretty/mw_pair.js",
    base: "L90714  `this.x4 = \"…\".split(\" \")`, 305 entries; `this.y4 = new Set(this.x4)` at 90715",
    // One add list and one delete list, applied to the Set in a loop `for (f = 0; f < revision; f++)`.
    revisions: "L90644-90645  `d = [\"…\".split(\" \")], e = [\"…\".split(\" \")]`, add 14 then delete 10",
    revisionCount: 1,
  },
  sym: {
    messageBase: "n", // mw_b:16280  `this.qe = xba(a, b, c, 2048)`, toJSON/serialize/clone
    serializerFactory: "ue", // mw_b:1926  `return b => pca(b, a)`, beside `_.ve` returning `pca(this, a)`
    serializeMethod: "j", // mw_b:39850  `goa.prototype.j = _.ve([0, _.Mv])` (was `.ha = _.Ad(...)`)
    jsonSerializeMethod: "serialize", // mw_b:16287  `serialize(a) { return JSON.stringify(tba(this, a)) }`
    setHeaderMethod: "Xc", // mw_b:36573  `Xc(a) { return _.U(this, 1, a) }` beside `Sc()` = `_.T(this, _.TC, 1)`
    setString: "p", // mw_b:15819  `_.ed(a, b, _.pc(c), "")`
    setBytes: "iv", // mw_b:15825  `_.ed(a, b, ob(c, !1, !0), _.ib())`; refresh sig `_.iv(a, 4, c)`, mw_b:36945
    setInt64: "hv", // mw_b:15813  `_.ed(..., dc(c), "0")`; the cursor `_.hv(b, 1, c - 1)`, mw_b:37268
    setInt32: "us", // mw_b:15807  `_.ed(..., _.Xb(c), 0)`; TACHYON_CLIENT_INFO `_.us(b, 3, ...)`, mw_b:47833
    setEnum: "Vr", // mw_b:15831  `_.ed(..., _.Vb(c), 0)`; TACHYON_CLIENT_INFO `_.Vr(b, 7, 4)`, mw_b:47831
    setMessage: "U", // mw_b:15692  `c = Gba(c); _.ht(a, b, c, d)`
    getInt64: "Xs", // mw_b:15764  `c = gta` default; `_.Np(_.Xs(a, 3))` in the refresh signer, mw_b:36943
    int64ToDecimal: "Np", // mw_b:9922  `Ic(a) ? Number(a) : String(a)`
    getBytes: "hr", // mw_b:15623  `_.kr(a, b, void 0, void 0, _.bd)`, `_.ib()` default
    bytesToU8: "jr", // mw_b:15329  `new Uint8Array(_.qd(a) || 0)`
    getBool: "bt", // mw_b:15752  `c = !1` default over `_.Sb(_.kr(a, b))`
    getMessage: "T", // mw_b:15672  unchanged body

    payloadCipher: "APa", // mw_b:41397  `yPa = [16, 32]` length gate, AES-CTR import, HMAC key second
    hkdf: "nr", // mw_b:11014  importKey "HKDF", deriveKey SHA-256, 256-bit export
    byteHash: "coa", // mw_b:11027  `b = (31 * b | 0) + (c << 24 >> 24) | 0`
    rev1Digest: "eoa", // mw_b:11005  `coa(b) < coa(a)` ordering, `_.Ep(or, c, ...)`, SHA-256 via `doa`
    d2dSalt: "or", // mw_b:39897  the 32-byte SHA-256("D2D") literal `[130, 170, 85, 160, ...]`
    rev1KeysToken: "F6a", // mw_b:59605  `new _.y("DERIVE_GAIA_PAIRING_REV1_KEYS", {oa: () => ...})`
    tokenProvider: "Ca", // `this.Ca = _.q({Ba: this, ya: ..., oa})` in the InjectionToken ctor
    providerFactory: "oa",
    keyPairEnc: "Bs", // `var b = a.Bs; a = a.aw` in eoa, mw_b:11006
    keyPairHmac: "aw",
    storageEncKey: "$Ra", // mw_b:42788  `new _.oF("g_crypto_msg_enc_key", ...)`
    storageHmacKey: "aSa", // mw_b:42791  `new _.oF("g_crypto_msg_hmac", ...)`
    dittoSalt1: "B6a", // mw_b:59601  "Ditto salt 1"
    dittoInfo1: "C6a", // mw_b:59602  "Ditto info 1"
    dittoSalt2: "D6a", // mw_b:59603  "Ditto salt 2"
    dittoInfo2: "E6a", // mw_b:59604  "Ditto info 2"
    acceptServerInit: "Wna", // mw_b:10937  type-3 check, "UKEY2 v1 auth/next", `encode("client"/"server")`
    persistPairing: "O7a", // mw_b:60410  "Pairing to phone", `a.ab.set($Ra, d.Bs)`
    persistResultParam: "d", // mw_b:60417  `_.kk(d => d.Z6 ? (... a.ab.set($Ra, d.Bs) ...`

    clientFinishedBuilder: "boa", // mw_b:11045  exportKey "jwk", x/y into `$na`, `_.fr(4)` envelope
    ukey2EnvelopeSerializer: "mr", // mw_b:39869  `_.ue(tza)`; applied in Tna as `foa(mr(a))`
    cipherCommitmentBuilder: "Tna", // mw_b:11038  `await boa(a)`, `_.pr(b, 1, 100)`, SHA-512 via `foa`
    clientInitBuilder: "Sna", // mw_b:39856  `_.zs(a, 4, "AES_256_CBC-HMAC_SHA256")`
    gaiaPairingRequestContainer: "_.uza", // mw_b:18224  `[0, _.X, sza, _.Cv, tza, Ov, -2, _.X]`
    ukey2Message: "tza", // mw_b:18223  `[0, _.Pv, _.Mv]`, the argument of `mr = _.ue(tza)`
    signInDeviceIdDescriptor: "WC", // mw_b:36530  `PKa.prototype.j = _.ve(_.WC)`, PKa built by `_.QKa`
    signInNonceDescriptor: "zza", // mw_b:18239  `[0, _.Hv, _.Cv, _.Nv, _.Hv]` on `yza`, the nonce class
    ukey2ClientInitClass: "LNa", // mw_b:39863  what `Sna` constructs
    ukey2ServerInit: "NNa", // mw_b:39875  `[0, _.Dv, _.Mv, _.Pv, _.Mv]`, parsed by `Yna` in Wna
    ukey2ClientFinishedClass: "goa", // mw_b:39845  `new goa` + `_.qr(b, 1, a)` in boa
    genericPublicKey: "ONa", // mw_b:39891  `[0, _.Pv, [0, _.Mv, -1], [0, _.Mv, _.Dv], [0, _.Mv]]`

    // INLINED: the nonce builder has no function any more. `Er()` builds it in place as
    // `c = new yza; c = _.iv(c, 3, b).j();` (mw_b:59565-59566); this is that statement, verbatim.
    signInNonceBuilder: "a => _.iv(new yza, 3, a)",
    deviceIdBlank: "QKa", // mw_b:36515  `var a = new PKa; return _.Vr(a, 1, 3)`
    // INLINED: `y6a` sets the id in place, `return _.p(b, 2, a)` over `_.QKa()` (mw_b:59440-59443).
    deviceIdWithId: "(a, b) => _.p(a, 2, b)",
    signInBuilder: "UYa", // mw_b:47733  `_.qr(c, 36, a.loa)`, `_.U(b, 2, c)`, header on `QXa`
    // The builder takes ONE argument now and writes the network as the literal "GDitto" (mw_b:47734,
    // 47736) where 20260730 read it from its service argument.
    signInServiceNetworkKey: null,
    signInNonceKey: "loa", // mw_b:47739  `a.loa && _.qr(c, 36, a.loa)`
    attestation: null,

    outgoingRpcData: "Xua", // mw_b:16976  `[0, _.X, _.Rv, _.Nv, _.X, _.Nv, _.X]`
    getUpdatesSerializer: "Jwa", // mw_b:17530  `_.ue([0, 1, _.Cv])`

    clientInfo: "EKa", // mw_b:36451  getNode/setNode 8; TACHYON_CLIENT_INFO does `new EKa`, mw_b:47830
    authHeader: "TC", // mw_b:36501  `wf() { return _.V(this, 1) }`; field 7 setter LKa just above
    registerInner: "XC", // mw_b:36558  refresh `a = new _.XC, WKa(VKa(_.p(a, 3, "")))`, mw_b:36919
    refreshRequest: "ZC", // mw_b:36566  `new _.NF(".../Registration/RegisterRefresh", _.ZC, _.uD, ...)`
    refreshResponse: "uD", // mw_b:37109  the RegisterRefresh response class, mw_b:46549
    tokenData: "lD", // mw_b:37092  followed by `yLa = [0, _.Nv, _.Cv]` (bytes token, int64 ttl)
    receiveRequest: "vLa", // mw_b:37071  `m = new vLa; m.Xc(r); ... _.U(m, 4, v)`, mw_b:37412-37416
    resumeCursor: "tLa", // mw_b:37055  built by KLa's `6E4` / `1E3` arithmetic, mw_b:37264
    ackBuilder: "kLa", // mw_b:36981  `var b = new jLa; return _.gp(b, 2, a)` (repeated string)

    startMediaUpload: "bac", // mw_bugle:69941  `[0, aac, _.Rv, _.UC, _.Lv, _.RC, -1, ...]`, aac = [3, 4, 5]
    mediaInfo: "S$b", // mw_bugle:69843  `[0, _.X, _.Rv, _.YKa, _.Rv]`
    uploadMediaResponse: "X$b", // mw_bugle:69905  `[0, S$b, _.sD]`

    domainMessage: "Pw", // mw_b:17451  `[0, _.X, 1, Qua, oua, _.Cv, ...]`

    bundleUrlCheck: "cu", // mw_b:65413  `RegExp("(/_/js/)|(/_/ss/)", "g")` then `/\/k=/`
  },
};

/**
 * Build `20261218` (`h2f0WXfovkY`). Re-pointed by structure from `20260918`; every line below is in
 * `capture-20261218/pretty/`, and the anchor after it is what made the match unique.
 *
 * What moved besides the names: the module layout. `mw_bootstrap`, `mw_pair` and `mw_authentication`
 * are gone by name; their code is in the base bundle (all of pairing, sign-in and the UKEY2 handshake
 * below is `mw_b`) or in modules with opaque ids (`module-graph.json`). The message base lost its
 * unminified `serialize()`: the pblite-JSON serializer is `Yb()` now. The setters split into a
 * default-eliding family (`_.$c(a, b, v, default)`, what `setString`/`setBytes`/... below name, as
 * before) and a presence family (`_.dr(a, b, v)`: `_.Te`, `_.Wo`, `_.Vo`, `_.Ms`) the builders use.
 */
const B20261218: OracleBuild = {
  clientVersion: "20261218",
  base: "pretty/messagesweb-mw_b.js",
  // PROVISIONAL until a manifest is keyed to this build: the modules whose deltas define message
  // classes (counted as `extends _.k` past the shared prefix). `mw_bugle` (13) carries the media
  // descriptors the media oracle reads; `mw_rcs_chat` (72), `mw_conversation` (49), `mw_web_only`
  // (11). Nine opaque-id modules share one 38-class dependency chunk, so one of them stands for all
  // (`S2QjCb`, the smallest, 39); `mlEf5e` likewise stands for the two emoji-metadata loaders (10).
  // `mw_pnl` defines no message class in this build and is not loaded. `mw_bootstrap`, `mw_pair` and
  // `mw_authentication` no longer exist. The schema oracles report a symbol in no loaded module as
  // "unreachable"; add the module that holds it here rather than dropping the symbol.
  //
  // `mw_conversation` loads RAW: js-beautify 1.15.4 breaks a nested template literal in its pretty
  // copy (`pretty/mw_conversation.js` L119735, "Invalid or unexpected token"), so that copy does not
  // parse. It is also the module that needs `document.createTreeWalker` (see js-oracle.ts).
  layers: [
    { name: "mw_bugle", file: "pretty/mw_bugle.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mw_rcs_chat", file: "pretty/mw_rcs_chat.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mw_conversation", file: "mw_conversation.js", base: "messagesweb-mw_b.js" },
    { name: "mw_web_only", file: "pretty/mw_web_only.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "S2QjCb", file: "pretty/S2QjCb.js", base: "pretty/messagesweb-mw_b.js" },
    { name: "mlEf5e", file: "pretty/mlEf5e.js", base: "pretty/messagesweb-mw_b.js" },
  ],
  protoManifest: "proto/manifest.json",
  expectedLoadErrors: [],
  floors: { descriptorMessages: 215, descriptorFields: 880, pbliteTested: 260 }, // measured 220 / 892 / 266
  // `mw_pair` is gone; the pairing UI (`PairContainer`) is the opaque-id module `MqwFTd`. It is not a
  // layer here: nothing the suites call lives in it.
  pairingEmoji: {
    // The raw module: the capture's `pretty/` has no copy of it. The L coordinates here are lines of
    // its js-beautify 1.15.4 copy.
    file: "MqwFTd.js",
    base: "L97649  `this.Ppa = \"…\".split(\" \")`, 305 entries, identical to 20260918's",
    // Tables are precomputed at module scope now, and looked up by revision in a Map; an unknown
    // revision throws (L97586). Revision 1: `bJc = new Set(base)` (L97477), add 14 (L97478), delete 10
    // (L97479), same lists as 20260918. Revision 2 is NEW: `dJc = new Set(revision 1)` (L97481),
    // DELETE 44 (L97482) and then ADD 43 (L97483) — the opposite order to revision 1 — giving 307.
    revisions: "L97477-97488  `eJc = new Map([[1, aJc], [2, cJc]])`, selected at L97585 by `eJc.get(revision)`",
    revisionCount: 2,
  },
  sym: {
    messageBase: "k", // mw_b:17415  `this.Je = zba(a, b, c, 2048)`, toJSON/Yb/clone
    serializerFactory: "de", // mw_b:1948  `return b => Eca(b, a)`, beside `_.ee` returning `Eca(this, a)`
    serializeMethod: "j", // mw_b:43720  `fta.prototype.j = _.ee([0, _.vt])`
    jsonSerializeMethod: "Yb", // mw_b:17422  `Yb(a) { return JSON.stringify(vba(this, a)) }` (was `serialize`); the RegisterRefresh stub's `a => a.Yb()`, mw_b:54406
    setHeaderMethod: "Hd", // mw_b:39887  `Hd(a) { return _.W(this, 1, a) }` beside `wd()` = `_.V(this, _.JA, 1)`
    setString: "n", // mw_b:16979  `_.$c(a, b, _.mc(c), "")`
    setBytes: "Ps", // mw_b:16985  `_.$c(a, b, mb(c, !1, !0), _.Ua())`; refresh sig `_.Ps(a, 4, c)`, mw_b:40256
    setInt64: "Os", // mw_b:16973  `_.$c(a, b, ac(c), "0")`; the cursor `_.Os(b, 1, c - 1)`, mw_b:40581
    setInt32: "kq", // mw_b:16967  `_.$c(a, b, c == null ? c : _.Sb(c), 0)`; TACHYON_CLIENT_INFO `_.kq(b, 3, ...)`, mw_b:54533
    setEnum: "jq", // mw_b:16991  `_.$c(a, b, c == null ? c : _.Qb(c), 0)`; TACHYON_CLIENT_INFO `_.jq(b, 7, 4)`, mw_b:54531
    setMessage: "W", // mw_b:16850  `c = Kba(c); _.dr(a, b, c, d)`
    getInt64: "Qq", // mw_b:16924  `c = hBa` default; `_.Sn(_.Qq(a, 3))` in the refresh signer, mw_b:40254
    int64ToDecimal: "Sn", // mw_b:10797  `(0, _.hc)(a) ? Number(a) : String(a)`
    getBytes: "Qo", // mw_b:16788  `_.So(a, b, void 0, void 0, _.Wc)`, `_.Ua()` default
    bytesToU8: "Ro", // mw_b:16512  `new Uint8Array(_.kd(a) || 0)`
    getBool: "Uq", // mw_b:16912  `c = !1` default over `_.Nb(_.So(a, b))`
    getMessage: "V", // mw_b:16827  unchanged body (was `_.T`)

    payloadCipher: "tcb", // mw_b:61144  `rcb = [16, 32]` length gate, AES-CTR import, HMAC key second
    hkdf: "Uo", // mw_b:11964  importKey "HKDF", deriveKey SHA-256, 256-bit export
    byteHash: "ata", // mw_b:11977  `b = (31 * b | 0) + (c << 24 >> 24) | 0`
    rev1Digest: "cta", // mw_b:11953  `ata(b) < ata(a)` ordering, `_.Kn(Zsa, c, ...)`, SHA-256 via `bta`
    d2dSalt: "Zsa", // mw_b:43771  the 32-byte SHA-256("D2D") literal `[130, 170, 85, 160, ...]`
    rev1KeysToken: "Mdb", // mw_b:62591  `new _.v("DERIVE_GAIA_PAIRING_REV1_KEYS", {oa: () => ...})`
    tokenProvider: "Ca", // `this.Ca = _.q({Aa: this, ya: ..., oa: b.oa})` in the InjectionToken ctor, mw_b:23366
    providerFactory: "oa",
    keyPairEnc: "uv", // `var b = a.uv; a = a.Lz` in cta, mw_b:11954
    keyPairHmac: "Lz",
    storageEncKey: "JE", // mw_b:50591  `new _.qD("g_crypto_msg_enc_key", ...)`
    storageHmacKey: "KE", // mw_b:50594  `new _.qD("g_crypto_msg_hmac", ...)`
    dittoSalt1: "Idb", // mw_b:62587  "Ditto salt 1"
    dittoInfo1: "Jdb", // mw_b:62588  "Ditto info 1"
    dittoSalt2: "Kdb", // mw_b:62589  "Ditto salt 2"
    dittoInfo2: "Ldb", // mw_b:62590  "Ditto info 2"
    acceptServerInit: "Ssa", // mw_b:11887  type-3 check, "UKEY2 v1 auth/next", `encode("client"/"server")`
    persistPairing: "Peb", // mw_b:63370  "Pairing to phone", `a.wb.set(JE, d.uv)`
    persistResultParam: "d", // mw_b:63377  `_.hk(d => d.Wba ? (... a.wb.set(JE, d.uv), a.wb.set(KE, d.Lz) ...`

    clientFinishedBuilder: "$sa", // mw_b:11995  exportKey "jwk", x/y into `Wsa`, `_.Rsa(4)` envelope
    ukey2EnvelopeSerializer: "Ysa", // mw_b:43739  `_.de(pLa)`; applied in Nsa as `dta(Ysa(a))`
    cipherCommitmentBuilder: "Nsa", // mw_b:11988  `await $sa(a)`, `_.Vo(b, 1, 100)`, SHA-512 via `dta`
    clientInitBuilder: "Msa", // mw_b:43726  `_.Te(a, 4, "AES_256_CBC-HMAC_SHA256")`
    gaiaPairingRequestContainer: "_.qLa", // mw_b:23200  `[0, _.Y, [0, _.Y, _.At, ...], _.kt, pLa, _.xt, -2, _.Y]` (field 2 inlined)
    ukey2Message: "pLa", // mw_b:23199  `[0, _.yt, _.vt]`, the argument of `Ysa = _.de(pLa)`
    signInDeviceIdDescriptor: "YUa", // mw_b:39863  `VUa.prototype.j = _.ee(_.YUa)`, VUa built by `_.WUa`
    signInNonceDescriptor: "vLa", // mw_b:23215  `[0, _.pt, _.kt, _.wt, _.pt]` on `uLa`, the nonce class
    ukey2ClientInitClass: "dYa", // mw_b:43733  what `Msa` constructs
    ukey2ServerInit: "fYa", // mw_b:43748  `[0, _.lt, _.vt, _.yt, _.vt]`, parsed by `Usa` in Ssa
    ukey2ClientFinishedClass: "fta", // mw_b:43712  `new fta` + `_.Wo(b, 1, a)` in $sa
    genericPublicKey: "gYa", // mw_b:43764  `[0, _.yt, [0, _.vt, -1], [0, _.vt, _.lt], [0, _.vt], [0, _.vt, -1]]`

    // INLINED still: `Ks()` builds the nonce in place as `c = new uLa; c = _.Ps(c, 3, b).j();`
    // (mw_b:62528-62529); this is that statement, verbatim.
    signInNonceBuilder: "a => _.Ps(new uLa, 3, a)",
    deviceIdBlank: "WUa", // mw_b:39845  `var a = new VUa; return _.jq(a, 1, 3)`
    // A function again: `_.XUa = function(a, b) { return _.n(a, 2, b) }`, called as
    // `_.XUa(_.WUa(), "messages-web-" + ...)` (mw_b:62421).
    deviceIdWithId: "XUa", // mw_b:39849
    signInBuilder: "sdb", // mw_b:62212  `_.Wo(c, 36, a.Swa)`, `_.W(b, 2, c)`, header on `_.n9a`
    signInServiceNetworkKey: null, // one argument; the network is the literal "GDitto", mw_b:62213, 62215
    signInNonceKey: "Swa", // mw_b:62217  `a.Swa && _.Wo(c, 36, a.Swa)`
    // The builder above is unchanged in shape; the attestation is a SEPARATE step. `udb` (mw_b:62220)
    // wraps the sign-in call in the retry helper `_.dI` and has `tdb` (mw_b:62252-62272) fetch a token
    // from `_.aI` and set it on the inner message's oneof `_.MA = [7, 35, 39]` (mw_b:39879).
    attestation: {
      tokenHost: "_.aI", // mw_b:61962-62018; the token class `_.UUa` is mw_b:39838, no descriptor
      tokenStatements:
        "var A = new _.UUa; var N = _.n(A, 1, x.v8); var R = (new TextEncoder).encode(x.w8); " +
        "var ea = _.Ps(N, 2, R); var qa = _.jq(ea, 3, 1); (t == null ? 0 : t.Vj) && _.lq(qa, 4, !0); return qa", // mw_b:62012-62017
      snapshotKey: "v8", // `!Wa.v8 || !Wa.w8` is the "no token" throw, mw_b:62000
      nonceKey: "w8",
      retryKey: "Vj", // `t = { Vj: f }`, mw_b:62009-62011; `f` is the caller's `Vj: d`, mw_b:62263
      attachHost: "tdb", // mw_b:62252
      attachStatements: "let f; (f = _.V(b, _.LA, 2)) != null && _.fq(f, 39, _.MA, c)", // mw_b:62266-62267
    },

    outgoingRpcData: "NGa", // mw_b:21975  `[0, _.Y, _.At, _.wt, _.Y, _.wt, _.Y]`
    getUpdatesSerializer: "EIa", // mw_b:22526  `_.de([0, 1, _.kt])`

    clientInfo: "SUa", // mw_b:39791  TACHYON_CLIENT_INFO does `new SUa`, mw_b:54530 (the node accessors are gone)
    authHeader: "JA", // mw_b:39830  `rg() { return _.X(this, 1) }`; field 7 setter `_.IA` just above
    registerInner: "LA", // mw_b:39874  refresh `a = new _.LA, $Ua(ZUa(_.n(a, 3, "")))`, mw_b:40229
    refreshRequest: "NA", // mw_b:39880  `new _.IF(".../Registration/RegisterRefresh", _.NA, _.hB, ...)`, mw_b:54406
    refreshResponse: "hB", // mw_b:40421  the RegisterRefresh response class, mw_b:54406
    tokenData: "$A", // mw_b:40406  followed by `AVa = [0, _.wt, _.kt]` (bytes token, int64 ttl)
    receiveRequest: "xVa", // mw_b:40385  `m = new xVa; m.Hd(p); ... _.W(m, 4, t)`, mw_b:40760-40764
    resumeCursor: "vVa", // mw_b:40368  built by MVa's `6E4` / `1E3` arithmetic, mw_b:40581
    ackBuilder: "lVa", // mw_b:40291  `var b = new kVa; return _.un(b, 2, a)` (repeated string)

    startMediaUpload: "V9b", // mw_bugle:73850  `[0, U9b, _.At, L9b, _.ut, _.EA, -1, ...]`, U9b = [3, 4, 5]
    mediaInfo: "mY", // mw_bugle:73580  `[0, _.Y, _.At, _.y9b, _.At]`
    uploadMediaResponse: "Q9b", // mw_bugle:73814  `[0, _.mY, N9b]`

    domainMessage: "nv", // mw_b:22445  `[0, _.Y, 1, CGa, aGa, _.kt, ...]`

    bundleUrlCheck: "pza", // mw_b:69368  `RegExp("(/_/js/)|(/_/ss/)", "g")` then `/\/k=/`
  },
};

/** Every build this package knows, keyed by `MANIFEST.json` `clientVersion`. */
export const BUILDS: Readonly<Record<string, OracleBuild>> = {
  [B20260730.clientVersion]: B20260730,
  [B20260918.clientVersion]: B20260918,
  [B20261218.clientVersion]: B20261218,
};

/** The package root, so relative paths in a row resolve the same wherever the suites run from. */
const PACKAGE_ROOT = new URL("../", import.meta.url).pathname;

/** The capture directory the loader reads: `GM_CAPTURE_DIR`, or the tracked `capture/`. */
export const CAPTURE_DIR: string = process.env.GM_CAPTURE_DIR
  ? resolve(process.cwd(), process.env.GM_CAPTURE_DIR)
  : resolve(PACKAGE_ROOT, "capture");

/** A path inside the selected capture. */
export const capturePath = (name: string): string => resolve(CAPTURE_DIR, name);

/** A file inside the selected capture, as text. */
export const readCapture = (name: string): string => readFileSync(capturePath(name), "utf8");

function selectBuild(): OracleBuild {
  const manifestPath = capturePath("MANIFEST.json");
  if (!existsSync(manifestPath)) {
    throw new Error(
      `oracle: ${manifestPath} is missing, so the capture in ${CAPTURE_DIR} names no build. ` +
        `Every capture carries a MANIFEST.json whose clientVersion selects its symbol table.`,
    );
  }
  const { clientVersion } = JSON.parse(readFileSync(manifestPath, "utf8")) as { clientVersion?: string };
  const build = clientVersion === undefined ? undefined : BUILDS[clientVersion];
  if (!build) {
    throw new Error(
      `oracle: the capture in ${CAPTURE_DIR} is build '${clientVersion}', and test/oracle-symbols.ts ` +
        `has no row for it (known: ${Object.keys(BUILDS).join(", ")}). A new build is re-pointed by ` +
        `structure and added there; its names are never guessed from an old one.`,
    );
  }
  return build;
}

/** The build the selected capture is. */
export const BUILD: OracleBuild = selectBuild();

/** The selected build's symbols. What the suites read. */
export const S: OracleSymbols = BUILD.sym;

/**
 * The proto manifest keyed to the selected build: `GM_PROTO_MANIFEST` when set, else the row's own.
 * `null` when no manifest is keyed to this build yet — the schema oracles then say so and fail.
 */
export function protoManifestPath(): string | null {
  const chosen = process.env.GM_PROTO_MANIFEST ?? BUILD.protoManifest;
  return chosen === null ? null : resolve(process.env.GM_PROTO_MANIFEST ? process.cwd() : PACKAGE_ROOT, chosen);
}

/** The keyed manifest, parsed; throws, naming the build, when none is keyed to it. */
export function requireProtoManifest<T>(): T {
  const path = protoManifestPath();
  if (path === null) {
    throw new Error(
      `oracle: no proto manifest is keyed to build ${BUILD.clientVersion}. Its class symbols have ` +
        `not been re-keyed; set GM_PROTO_MANIFEST, or name the manifest in this build's row of ` +
        `test/oracle-symbols.ts.`,
    );
  }
  return JSON.parse(readFileSync(path, "utf8")) as T;
}
