// Runs Google's own client bundle in a `node:vm` context so tests can diff against it rather than
// against prose. Shared oracle infrastructure, not owned by any one suite. Reads only the capture
// directory `oracle-symbols.ts` selects (`GM_CAPTURE_DIR`, default `capture/`), and imports only node
// builtins and that table.
// Every minified name (`ha()`, `toJSON()`, `_.yd`) is a coordinate into one build and moves whenever
// Google rebuilds; a failing lookup means re-point the name in `oracle-symbols.ts`, not that the
// protocol changed.

import { readFileSync } from "node:fs";
import { createContext, runInContext, runInNewContext } from "node:vm";
import { webcrypto } from "node:crypto";
import { BUILD, CAPTURE_DIR, capturePath } from "./oracle-symbols.js";

/**
 * The base bundle. Loaded whole; everything else layers onto it.
 *
 * It opens `this.default_mw = this.default_mw || {}` and closes `}).call(this, this.default_mw)`,
 * so it is an IIFE that publishes every `_.X` export onto the object exposed as `default_mw`.
 */
const BASE = BUILD.base;

/**
 * The other modules, as DELTAS on the base. Which ones is a fact about the build, so the list is the
 * build's row in `oracle-symbols.ts`.
 *
 * Google serves one file per module, and every file is the same base plus that one module: the
 * opening lines of `mw_bugle.js` are byte-for-byte `messagesweb-mw_b.js`. Loading four whole
 * files would run the base four times — four copies of every class, four copies of every
 * module-local, and a `local` lookup that reported a collision on every symbol in the core.
 * So the base runs once and each module contributes only the bytes past the common prefix.
 *
 * The delta is loadable on its own because Closure's layout makes it so. Past the prefix each
 * module is a run of independent `try {... } catch (e) { _._DumpException(e) }` blocks that
 * declare their own `var`s and reach everything else through `_`. Re-wrapping that run in a fresh
 * IIFE therefore loses nothing. The cut point is COMPUTED from the bytes rather than written
 * down, so a re-capture re-derives it instead of silently loading the wrong range.
 *
 * A layer whose `base` is the raw `messagesweb-mw_b.js` is a raw capture and loads as-is:
 * prettifying serves `slice` and human reading, not the engine. The only thing lost is that `slice`
 * over a symbol declared in one of them returns minified source, which is still valid and still
 * proves the function needs nothing but its arguments.
 */
const LAYERED = BUILD.layers;

const bundlePath = (name: string): string => capturePath(name);

/**
 * How much of the base a module may NOT share and still count as the same build.
 *
 * Every module is the base with its closing lines (the module-manager table and `}).call(...)`,
 * 2–4 KB in both known builds) swapped for the module's own code. So the shared prefix covers all
 * of the base but that tail. A capture that mixed builds diverges at the toggles line, a few hundred
 * bytes in, and fails this by megabytes.
 */
const BASE_TAIL_SLACK = 16_384;

export interface JsOracle {
  /** Every `_.X` export the bundle published. */
  readonly exports: Record<string, unknown>;
  /** Fetch an export by minified name, failing loudly rather than yielding undefined. */
  get<T>(name: string): T;
  /** Extract and evaluate a module-local function by name. Pure functions only. */
  slice<T>(name: string): T;
  /**
   * Reach any module-local binding by name, from inside the bundle's own scope.
   *
   * The bundle's interesting functions are not exported and not pure — they close over sibling
   * helpers, base classes and constants declared across thousands of lines. Rebuilding that
   * scope textually does not work: some bindings execute at definition time, so declaring them
   * out of context throws.
   *
   * Instead a one-line `eval` closure is injected at the TOP of the IIFE at load. Because it is
   * a closure over the module scope, calling it later resolves any local by name — `var`
   * hoisting means bindings declared after the injection point are visible by the time it is asked.
   * That gives real objects from the real scope, with no reconstruction at all.
   *
   * One hook per module, asked in load order, FIRST hit wins. When more than one module declares
   * the name the ambiguity is recorded in `ambiguous` rather than swallowed — see `localAll`.
   */
  local<T>(name: string): T;
  /**
   * Every module that declares `name`, in load order.
   *
   * Modules overlap: Google bundles a module's dependency chunks into its file, so a chunk that
   * two modules both depend on is physically present in both, and its locals then exist twice
   * under one name as two distinct objects. `local` has to pick one; this reports the choice
   * it faced, so "the first module that had it" never passes for "the only module that had it".
   */
  localAll<T>(name: string): { module: string; value: T }[];
  /** Evaluate a module-local CONSTANT (`var gsa = new Uint8Array([...])`) by name. */
  constant<T>(name: string): T;
  /**
   * Evaluate an EXPRESSION inside one module's own scope (the base by default), through the same
   * hook as `local`. For a function Google inlined into its caller: the table transcribes the
   * statement, and this runs it against the real bindings rather than a reconstruction.
   */
  compose<T>(expression: string, module?: string): T;
  /** Names `local` resolved in more than one module, and where. Empty until something asks. */
  readonly ambiguous: ReadonlyMap<string, string[]>;
  /** The modules loaded, in order. */
  readonly modules: readonly string[];
  /** The build loaded (`MANIFEST.json` `clientVersion`) and the directory it came from. */
  readonly build: string;
  readonly captureDir: string;
  /**
   * Everything the load would otherwise have hidden, for diagnosis. Empty on a clean load.
   *
   * Three sources, kept in one list because each is the same kind of fact — something happened
   * that nobody would see: exceptions the bundle swallowed through its own try/catch, exceptions
   * thrown by callbacks it scheduled, and network requests the sandbox refused. That last one
   * matters most: it is the record that no test result came off the wire.
   */
  readonly loadErrors: readonly unknown[];
}

const noop = (): void => {};
const stubClass = class {};

/**
 * The URL the bundle was fetched from, as recorded at capture time.
 *
 * Written down beside the bytes rather than in this file: it embeds a content hash and changes
 * on every Google build, so it belongs with the capture it describes.
 */
function capturedBundleUrl(): string {
  const url = readFileSync(bundlePath("bundle_url.txt"), "utf8").trim();
  // The bundle's own check (`bundleUrlCheck` in the build's row) rejects anything that is not a
  // Google JS-serving URL, so a wrong one here reads as a half-loaded bundle rather than as a bad
  // string. Both known builds test the same shape.
  if (!/\/_\/(js|ss)\//.test(url) || !url.includes("/k=")) {
    throw new Error(
      `oracle: ${bundlePath("bundle_url.txt")} is '${url}', which the bundle's own check ` +
        `(${BUILD.sym.bundleUrlCheck}) rejects. It wants a /_/js/ path carrying /k=; without one the ` +
        `bundle throws out of its outermost try and stops early (1,156 lines early in 20260730).`,
    );
  }
  return url;
}

/**
 * The bundle's own deferred work, held on a leash.
 *
 * Reaching the end of the bundle means the application starts: Angular-style DI, and with it
 * timers and microtasks that outlive the load. An oracle wants the DEFINITIONS, not a running
 * app, and a callback that fires mid-test is both a hang (an interval holds the event loop open)
 * and a source of nondeterminism. So every callback the bundle schedules is wrapped, and
 * scheduling is switched off once the load is done.
 */
class Deferred {
  private open = true;
  private readonly live = new Set<ReturnType<typeof setTimeout>>();
  constructor(private readonly errors: unknown[]) {}

  /** Run a bundle callback without letting it escape into the test runner. */
  private guard<A extends unknown[]>(fn: (...args: A) => void): (...args: A) => void {
    return (...args: A) => {
      if (!this.open) return;
      try {
        fn(...args);
      } catch (e) {
        this.errors.push(e);
      }
    };
  }

  timeout = (fn: (...a: unknown[]) => void, ms?: number, ...rest: unknown[]): unknown => {
    if (!this.open) return 0;
    const id = setTimeout(this.guard(fn), ms, ...rest);
    this.live.add(id);
    return id;
  };

  interval = (fn: (...a: unknown[]) => void, ms?: number, ...rest: unknown[]): unknown => {
    if (!this.open) return 0;
    const id = setInterval(this.guard(fn), ms, ...rest);
    this.live.add(id);
    return id;
  };

  microtask = (fn: () => void): void => {
    if (this.open) queueMicrotask(this.guard(fn));
  };

  /** Called once the last module has run. Nothing the bundle scheduled survives this. */
  freeze(): void {
    this.open = false;
    for (const id of this.live) {
      clearTimeout(id);
      clearInterval(id);
    }
    this.live.clear();
  }
}

/** A browser-shaped environment, sparse by design: only what the bundle touches at load. */
function makeSandbox(loadErrors: unknown[], deferred: Deferred): Record<string, unknown> {
  const element = (): Record<string, unknown> => ({
    style: {},
    setAttribute: noop,
    getAttribute: () => null,
    appendChild: noop,
    removeChild: noop,
    insertBefore: noop,
    remove: noop,
    addEventListener: noop,
    removeEventListener: noop,
    // The booted app walks the DOM looking for its CSP nonce. Answering "no such element" is
    // enough; not answering at all throws out of a constructor and kills the whole DI graph.
    querySelector: () => null,
    querySelectorAll: () => [],
    classList: { add: noop, remove: noop, contains: () => false },
    // `mw_pair` bundles an animation library that measures a 1x1 canvas at module scope. Without
    // a context the whole `try` block it sits in aborts, taking the pairing symbols after it.
    getContext: () => ({
      fillStyle: "",
      font: "",
      fillRect: noop,
      clearRect: noop,
      drawImage: noop,
      getImageData: () => ({ data: new Uint8Array(4) }),
      measureText: () => ({ width: 0 }),
      save: noop,
      restore: noop,
      translate: noop,
      scale: noop,
      beginPath: noop,
      closePath: noop,
      clip: noop,
      arc: noop,
      fill: noop,
    }),
    children: [],
    childNodes: [],
    parentNode: null,
    dispatchEvent: () => true,
  });

  const location = {
    href: "https://messages.google.com/web/",
    protocol: "https:",
    host: "messages.google.com",
    hostname: "messages.google.com",
    origin: "https://messages.google.com",
    pathname: "/web/",
    search: "",
    hash: "",
  };

  const sandbox: Record<string, unknown> = {
    default_mw: {},
    // The bundle wraps everything in try/catch and routes here. Capturing rather than ignoring
    // is what turned a silent half-load into a fixable "Path2D is not defined".
    _DumpException: (e: unknown) => loadErrors.push(e),
    console,
    setTimeout: deferred.timeout,
    clearTimeout,
    setInterval: deferred.interval,
    clearInterval,
    queueMicrotask: deferred.microtask,
    TextEncoder,
    TextDecoder,
    URL,
    URLSearchParams,
    atob: (s: string) => Buffer.from(s, "base64").toString("binary"),
    btoa: (s: string) => Buffer.from(s, "binary").toString("base64"),
    crypto: webcrypto,
    // Share the HOST typed-array constructors with the sandbox. A vm context otherwise gets its
    // own intrinsics, so a Uint8Array built out here fails the bundle's `instanceof` checks
    // and vice versa — every differential would drown in cross-realm noise instead of comparing
    // bytes. WebCrypto also hands back host arrays, so unifying is the only coherent choice.
    Uint8Array,
    Uint16Array,
    Uint32Array,
    Int8Array,
    Int16Array,
    Int32Array,
    Float32Array,
    Float64Array,
    ArrayBuffer,
    DataView,
    performance: { now: () => 0 },
    navigator: {
      userAgent: "Mozilla/5.0 (Linux; Android 14) Chrome/146.0.0.0",
      language: "en-US",
      languages: ["en-US"],
      platform: "Linux",
      onLine: true,
      cookieEnabled: true,
      vendor: "Google Inc.",
      hardwareConcurrency: 8,
    },
    location,
    // A booted client tries to talk to Google. It must not, and it must not take the test runner
    // down for being refused either: nothing in the bundle catches a rejected fetch, so rejecting
    // turns "offline" into an unhandled rejection that kills the process. The request simply
    // never comes back, which is what being offline looks like from inside the page, and the
    // attempt is recorded so a silently network-dependent test cannot pass by accident.
    fetch: (input: unknown) => {
      loadErrors.push(new Error(`oracle sandbox blocked a fetch to ${String(input)}`));
      return new Promise(() => {});
    },
    XMLHttpRequest: function () {
      return {
        open: (_method: string, url: string) => {
          loadErrors.push(new Error(`oracle sandbox blocked an XHR to ${String(url)}`));
        },
        send: noop,
        setRequestHeader: noop,
        addEventListener: noop,
      };
    },
    addEventListener: noop,
    removeEventListener: noop,
    requestAnimationFrame: noop,
    matchMedia: () => ({ matches: false, addListener: noop, addEventListener: noop }),
    localStorage: { getItem: () => null, setItem: noop, removeItem: noop, clear: noop },
    // `deleteDatabase` is read and `.bind`-ed at construction, so a missing method throws where a
    // missing database would not. Every one of these is bound, never called, during the load.
    indexedDB: {
      open: () => ({}),
      deleteDatabase: () => ({}),
      databases: () => Promise.resolve([]),
      cmp: () => 0,
    },
    // Graphics and DOM classes referenced at module scope. Irrelevant to the protocol, but an
    // unstubbed reference aborts the entire IIFE and silently halves the export table.
    Path2D: stubClass,
    OffscreenCanvas: stubClass,
    ImageData: stubClass,
    Image: stubClass,
    HTMLCanvasElement: stubClass,
    HTMLElement: stubClass,
    Element: stubClass,
    Node: stubClass,
    Event: stubClass,
    CustomEvent: stubClass,
    Blob: stubClass,
    File: stubClass,
    FileReader: stubClass,
    Worker: stubClass,
    WebSocket: stubClass,
    Notification: stubClass,
    MutationObserver: class {
      observe() {}
      disconnect() {}
    },
    IntersectionObserver: class {
      observe() {}
      disconnect() {}
    },
    ResizeObserver: class {
      observe() {}
      disconnect() {}
    },
  };

  sandbox.document = {
    // 20260918's `mw_authentication` picks its animation renderer at module scope with
    // `document.documentElement.tagName.toLowerCase() === "svg"`. Without a tag name that throws,
    // aborting the `try` block it sits in; an HTML page is what the real one is.
    documentElement: { ...element(), tagName: "HTML" },
    head: element(),
    body: element(),
    cookie: "",
    // "loading" takes the bundle's own wait-for-readystatechange branch, which the document never
    // fires. Answering "complete" boots Angular. Everything is defined, nothing is started.
    readyState: "loading",
    location,
    createElement: element,
    createElementNS: element,
    createTextNode: element,
    // `mw_conversation` bundles a template library that makes one tree walker at module scope
    // (`document.createTreeWalker(document, 129)`). Nothing walks it during the load.
    createTreeWalker: () => ({ currentNode: null, nextNode: () => null }),
    // The bundle derives its own base URL from the last <script> tag, and REFUSES a URL that is
    // not Google-shaped: the check is `/(\/_\/js\/)|(\/_\/ss\/)/` plus `/k=/`, and failing it
    // throws `Xe` out of the single `try` that wraps the whole file. That aborted the last 1,156
    // lines, and with them 58 message classes that simply never got defined. Handing back the URL
    // the bundle was actually captured from is what makes the file finish.
    getElementsByTagName: (tag: string) =>
      String(tag).toLowerCase() === "script"
        ? [{ src: capturedBundleUrl(), getAttribute: () => null }]
        : [],
    getElementsByClassName: () => [],
    querySelector: () => null,
    querySelectorAll: () => [],
    // The real page loads the bundle from `<script id="base-js" src=… crossorigin="anonymous">`
    // (`page.html`, both captures). 20261218 builds its WASM loader from that element at module scope
    // (`Hza`, the bundle L15494-15502) and throws out of the base's last `try` without it, which
    // takes `_ModuleManager_initialize` and every later module's registration with it. Same URL as
    // the last-script lookup above; every other id is still "no such element".
    getElementById: (id: string) =>
      String(id) === "base-js"
        ? {
            tagName: "SCRIPT",
            src: capturedBundleUrl(),
            hasAttribute: (name: string) => name === "crossorigin",
            getAttribute: (name: string) => (name === "crossorigin" ? "anonymous" : null),
          }
        : null,
    addEventListener: noop,
    removeEventListener: noop,
    createEvent: () => ({ initEvent: noop }),
  };

  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  sandbox.window = sandbox;
  sandbox.sessionStorage = sandbox.localStorage;
  return sandbox;
}

/** One `eval` closure over a module's own scope, tagged with the module it came from. */
interface ScopeHook {
  module: string;
  lookup: (name: string) => unknown;
}

/** The hook source, injected at the top of every IIFE. See `JsOracle.local`. */
const scopeHook = (module: string): string =>
  "\n_.__oracleLookups = _.__oracleLookups || [];" +
  `\n_.__oracleLookups.push({ module: ${JSON.stringify(module)},` +
  " lookup: function (n) { return eval(n); } });\n";

/**
 * Offset in `overlay` just past the last newline the two files still agree on.
 *
 * Compared by BYTE and then backed off to a line start, so the cut always lands between
 * statements rather than inside the one that diverges. See `LAYERED`.
 */
function deltaOffset(base: string, overlay: string): number {
  const limit = Math.min(base.length, overlay.length);
  let i = 0;
  while (i < limit && base.charCodeAt(i) === overlay.charCodeAt(i)) i++;
  const newline = overlay.lastIndexOf("\n", i);
  return newline < 0 ? 0 : newline + 1;
}

/** Where a swallowed error was thrown, as ` (at module:line)`; empty when it carries no stack. */
function firstFrame(error: unknown): string {
  const stack = error instanceof Error || (typeof error === "object" && error !== null) ? (error as { stack?: unknown }).stack : undefined;
  if (typeof stack !== "string") return "";
  const frames = stack.split("\n").filter((line) => /^\s+at /.test(line)).slice(0, 4);
  return frames.length ? "\n" + frames.map((f) => `      ${f.trim()}`).join("\n") : "";
}

let cached: JsOracle | undefined;

/**
 * Load the bundle once per process and return the oracle.
 *
 * Parsing 71k lines is not free, so the result is memoised; tests share one instance.
 */
export function loadOracle(): JsOracle {
  if (cached) return cached;

  const baseText = readFileSync(bundlePath(BASE), "utf8");
  const anchor = "(function(_) {";
  const at = baseText.indexOf(anchor);
  if (at < 0) throw new Error(`oracle: no IIFE anchor in ${BASE} to inject the scope hook`);
  const sources = [
    {
      name: "messagesweb-mw_b",
      text:
        baseText.slice(0, at + anchor.length) +
        scopeHook("messagesweb-mw_b") +
        baseText.slice(at + anchor.length),
    },
  ];

  for (const layer of LAYERED) {
    const text = readFileSync(bundlePath(layer.file), "utf8");
    const layerBase = readFileSync(bundlePath(layer.base), "utf8");
    const cut = deltaOffset(layerBase, text);
    // A prefix that stops short of the base's closing tail means the two files diverged early — a
    // re-capture where the base and this module came from different builds. Loading it anyway would
    // run a second, mismatched copy of the core and every downstream count would be quietly wrong.
    // Measured against the BASE, not the module: a module more than twice the base's size (20260918's
    // `mw_conversation`) shares all of it and would fail a "half the module" test for being large.
    if (layerBase.length - cut > BASE_TAIL_SLACK) {
      throw new Error(
        `oracle: ${layer.file} shares only ${cut} of ${layer.base}'s ${layerBase.length} bytes. ` +
          `Every module bundle is the base plus one module, so a short prefix means the two ` +
          `captures are from different builds — re-capture both.`,
      );
    }
    // The delta opens mid-`try` and already carries the IIFE's closing `}).call(this,...)`, so
    // only the opening half is rebuilt here.
    sources.push({
      name: layer.name,
      text:
        '"use strict";\nthis.default_mw = this.default_mw || {};\n(function(_) {\nvar window = this;' +
        scopeHook(layer.name) +
        "try {\n" +
        text.slice(cut),
    });
  }

  const source = sources.map((m) => m.text).join("\n");
  const loadErrors: unknown[] = [];
  const deferred = new Deferred(loadErrors);
  const sandbox = makeSandbox(loadErrors, deferred);
  const context = createContext(sandbox);
  try {
    for (const module of sources) {
      runInContext(module.text, context, { filename: module.name, timeout: 120_000 });
    }
  } finally {
    // Every class is defined by the time the last module returns. Whatever the booted app queued
    // on the way there is not wanted, and an interval left running would hang the test runner.
    deferred.freeze();
  }

  const exports = sandbox.default_mw as Record<string, unknown>;
  // Inside the bundle `_` is the IIFE's parameter, not a global, so composed snippets that
  // reference `_.sm` would not resolve. Alias it AFTER the load, where it cannot interfere.
  sandbox._ = exports;
  if (!exports || Object.keys(exports).length < 1000) {
    throw new Error(
      `oracle loaded only ${Object.keys(exports ?? {}).length} exports; the bundle likely aborted early. ` +
        `First swallowed error: ${String(loadErrors[0])}`,
    );
  }
  // Every swallowed error is accounted for, or the load fails. The export-count floor above cannot
  // see a block that aborts halfway: an unstubbed `Path2D` once took out half the table and still
  // left well over a thousand exports. So the build's row lists what it is KNOWN to throw, and any
  // other list — an extra error, a missing one, a different one — is a load that is not the one
  // the suites were verified against.
  const expected = BUILD.expectedLoadErrors;
  const seen = loadErrors.map((e) => String(e));
  if (seen.length !== expected.length || expected.some((want, i) => !seen[i]!.includes(want))) {
    throw new Error(
      `oracle: build ${BUILD.clientVersion} swallowed ${seen.length} error(s) at load where its row ` +
        `in oracle-symbols.ts expects ${expected.length}. Each is a try block that aborted and ` +
        `took its definitions with it; stub what it reached for rather than widening the list.\n` +
        // With the first frame inside the bundle: the vm names each module, and its line is the
        // pretty file's (the base's is offset by the three lines of the scope hook).
        loadErrors.map((e, i) => `  - ${seen[i]}${firstFrame(e)}`).join("\n"),
    );
  }

  const sliceCache = new Map<string, unknown>();
  const ambiguous = new Map<string, string[]>();
  const hooks = exports.__oracleLookups as ScopeHook[] | undefined;
  if (!Array.isArray(hooks) || hooks.length !== sources.length) {
    throw new Error(
      `oracle: ${Array.isArray(hooks) ? hooks.length : 0} scope hooks for ${sources.length} ` +
        `modules. A module whose hook is missing contributes no locals, and every symbol it ` +
        `owns would read as "not in the bundle".`,
    );
  }

  cached = {
    exports,
    loadErrors,
    ambiguous,
    modules: sources.map((m) => m.name),
    get<T>(name: string): T {
      const value = exports[name];
      if (value === undefined) {
        throw new Error(
          `oracle: no export named '${name}'. Minified symbols change on every Google rebuild — ` +
            `re-point the name rather than assuming the protocol moved.`,
        );
      }
      return value as T;
    },
    slice<T>(name: string): T {
      if (sliceCache.has(name)) return sliceCache.get(name) as T;
      const fn = extractFunction(source, name);
      // Evaluated in a bare context: a sliced function must be pure, so it needs no `_`.
      const value = runInNewContext(`(${fn})`, {}, { timeout: 5_000 }) as T;
      sliceCache.set(name, value);
      return value;
    },
    localAll<T>(name: string): { module: string; value: T }[] {
      // Ask every module: a name resolves in whichever IIFE declared it, and a module's file
      // physically contains its dependency chunks, so two modules can each declare the same name.
      const hits: { module: string; value: T }[] = [];
      for (const hook of hooks) {
        try {
          const candidate = hook.lookup(name);
          if (candidate !== undefined) hits.push({ module: hook.module, value: candidate as T });
        } catch {
          // Not declared in this module's scope; try the next.
        }
      }
      return hits;
    },
    local<T>(name: string): T {
      const key = `local::${name}`;
      if (sliceCache.has(key)) return sliceCache.get(key) as T;

      const hits = cached!.localAll<T>(name);
      if (hits.length === 0) {
        throw new Error(
          `oracle: module-local '${name}' resolved to undefined. Minified names move on every ` +
            `Google rebuild — re-point it rather than assuming the protocol changed.`,
        );
      }
      // Load order decides, but the choice is recorded. Silently taking the first would make
      // "the modules disagree about what this name is" indistinguishable from "only one has it",
      // and the two want opposite responses.
      if (hits.length > 1) ambiguous.set(name, hits.map((h) => h.module));
      const value = hits[0]!.value;
      sliceCache.set(key, value);
      return value;
    },
    constant<T>(name: string): T {
      return cached!.local<T>(name);
    },
    compose<T>(expression: string, module = "messagesweb-mw_b"): T {
      const key = `compose::${module}::${expression}`;
      if (sliceCache.has(key)) return sliceCache.get(key) as T;
      const hook = hooks.find((h) => h.module === module);
      if (!hook) throw new Error(`oracle: no loaded module named '${module}' to compose in`);
      const value = hook.lookup(expression);
      if (value === undefined) {
        throw new Error(`oracle: '${expression}' evaluated to undefined in ${module}'s scope`);
      }
      sliceCache.set(key, value);
      return value as T;
    },
    build: BUILD.clientVersion,
    captureDir: CAPTURE_DIR,
  };
  return cached;
}

/**
 * Pull a module-local function's source out of the bundle by name.
 *
 * Matches `name = function(...)`, `function name(...)` and arrow forms, including `async` and
 * generator variants, reading to the balanced closing brace so nested blocks and braces inside
 * strings do not truncate it.
 */
export function extractFunction(source: string, name: string): string {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // `async` and generator forms both appear in the bundle; omitting them silently reports the
  // function as missing, which reads like a rebuild rather than a gap in this regex.
  const patterns = [
    new RegExp(`(?:^|[\\s,;({])${escaped}\\s*=\\s*((?:async\\s+)?function\\s*\\*?\\s*\\()`, "m"),
    new RegExp(`(?:^|[\\s,;({])((?:async\\s+)?function\\s*\\*?\\s+${escaped}\\s*\\()`, "m"),
    new RegExp(`(?:^|[\\s,;({])${escaped}\\s*=\\s*((?:async\\s*)?\\([^)]*\\)\\s*=>)`, "m"),
  ];

  for (const re of patterns) {
    const m = re.exec(source);
    if (!m) continue;
    const start = source.indexOf(m[1]!, m.index);
    const brace = source.indexOf("{", start);
    if (brace < 0) continue;
    const end = matchBrace(source, brace);
    if (end < 0) continue;
    return source.slice(start, end + 1);
  }
  throw new Error(`oracle: could not locate a function named '${name}' in the bundle`);
}

/**
 * Index of the `}` closing the `{` at `open`, skipping strings and comments.
 *
 * Regex literals are NOT handled: `/}{/ ` would miscount. That has not bitten us because this
 * only runs over function bodies picked by name, but it is a real limit rather than an
 * oversight — distinguishing a regex from division needs a parser, not a scanner.
 */
function matchBrace(src: string, open: number): number {
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === "`") {
      const quote = c;
      for (i++; i < src.length; i++) {
        if (src[i] === "\\") i++;
        else if (src[i] === quote) break;
      }
      continue;
    }
    if (c === "/" && src[i + 1] === "/") {
      i = src.indexOf("\n", i);
      if (i < 0) return -1;
      continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      i = src.indexOf("*/", i);
      if (i < 0) return -1;
      i++;
      continue;
    }
    if (c === "{") depth++;
    else if (c === "}" && --depth === 0) return i;
  }
  return -1;
}
