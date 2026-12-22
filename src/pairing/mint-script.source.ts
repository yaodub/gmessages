// The browser-side script, as a typed function. NOTHING in this package calls it, and nothing ships its
// text from here: `scripts/gen-mint-script.mjs` compiles this file and writes the function's text into
// `mint-script.gen.ts`, which is what `BROWSER_ATTESTATION_SCRIPT` is built from.
//
// It is kept as a real function so the compiler checks it and a reader can follow it. It is NOT turned
// into text with `Function.prototype.toString` at run time, because a consumer's bundler rewrites
// functions: one that preserves function names wraps every inner function in a helper that exists in
// the bundle and not in a browser, and the pasted script then dies on its first line (measured
// 2026-12-22, in a bundled server). The text is fixed when THIS package is built, so nothing downstream
// can alter it.
//
// It closes over nothing: everything it needs arrives in its one argument or is a browser global.

/** What the script is told. Constants only: nothing here is an account's. */
export interface MintConfig {
  readonly createUrl: string;
  readonly apiKey: string;
  /** The page constant that holds the attestation request key (`E7HgEf`, the bundle, L45141). */
  readonly requestKeyConstant: string;
}

// The console's clipboard helper. It exists only in a devtools console, as a bare name.
declare const copy: ((text: string) => void) | undefined;

/* eslint-disable @typescript-eslint/no-explicit-any */
export async function mintBrowserAttestation(config: MintConfig): Promise<string> {
  // Browser globals, untyped on purpose: this package does not otherwise depend on DOM types.
  const page: any = globalThis;
  // Taken NOW, before the first await. A console exposes its helpers to the code it is evaluating, and
  // not to that code's later continuations: looked up after the network calls, `copy` is gone. Measured
  // 2026-12-22, when the script printed its result and left the clipboard untouched.
  const toClipboard: ((text: string) => void) | null = typeof copy === "function" ? copy : null;
  const finish = (result: Record<string, unknown>): string => {
    const text = JSON.stringify(result);
    try {
      toClipboard?.(text);
    } catch {
      // No clipboard helper outside a console; the text is still printed.
    }
    console.log(text);
    return text;
  };
  const withTimeout = <T>(promise: Promise<T>, ms: number, what: string): Promise<T> =>
    Promise.race([
      promise,
      new Promise<T>((_resolve, reject) => setTimeout(() => reject(new Error(`${what} timed out`)), ms)),
    ]);

  try {
    if (page.location?.hostname !== "messages.google.com") throw new Error("run this on messages.google.com");

    // The page config: the account email and the attestation request key.
    const pageConfig: any = await (await page.fetch("/web/config", { credentials: "include" })).json();
    const email: unknown = pageConfig?.[4]?.[1];
    if (typeof email !== "string" || !email.includes("@")) {
      throw new Error("not signed in: the page config names no account");
    }
    const constants: any[] = pageConfig?.[3]?.[0] ?? [];
    const requestKey: unknown = constants.find((entry) => entry?.[0] === config.requestKeyConstant)?.[1]?.[2];
    if (typeof requestKey !== "string" || requestKey === "") {
      throw new Error("the page config carries no attestation request key");
    }

    // The challenge. Sent without cookies: the service is keyed by the page's own API key.
    const created: any = await withTimeout(
      page.fetch(config.createUrl, {
        method: "POST",
        credentials: "omit",
        headers: {
          "Content-Type": "application/json+protobuf",
          "X-Goog-Api-Key": config.apiKey,
          "X-User-Agent": "grpc-web-javascript/0.1",
        },
        body: JSON.stringify([requestKey]),
      }),
      30_000,
      "the challenge request",
    );
    if (!created.ok) throw new Error(`the challenge request answered HTTP ${created.status}`);
    const reply: any = await created.json();

    let challenge: any = reply?.[0];
    if (!Array.isArray(challenge) && typeof reply?.[1] === "string" && reply[1] !== "") {
      const raw = Uint8Array.from(page.atob(reply[1].replace(/-/g, "+").replace(/_/g, "/")), (c: string) =>
        c.charCodeAt(0),
      );
      challenge = JSON.parse(new TextDecoder().decode(raw.map((byte) => byte + 97)));
    }
    if (!Array.isArray(challenge)) throw new Error("the challenge reply carried no challenge");
    // The challenge message carries its own id, a string, in slot 0, which shifts every field up by one.
    // Without an id, slot 0 would be field 1: a submessage or null, never a string.
    const field = (n: number): any => challenge[typeof challenge[0] === "string" ? n : n - 1];
    const inlineScript: unknown = field(1)?.[5];
    const scriptUrl: unknown = field(2)?.[3];
    const program: unknown = field(4);
    const globalName: unknown = field(5);
    if (typeof program !== "string" || typeof globalName !== "string") {
      throw new Error("the challenge is not in a shape this script reads");
    }

    // Load the interpreter the challenge names, unless this page already has it.
    if (typeof page[globalName]?.a !== "function") {
      await withTimeout(
        new Promise<void>((resolve, reject) => {
          const document: any = page.document;
          const script: any = document.createElement("script");
          const nonce: unknown = document.querySelector("script[nonce]")?.nonce;
          if (nonce) script.nonce = nonce;
          // A page that enforces Trusted Types refuses a plain string here; wrap it when a policy can be made.
          let policy: any = null;
          try {
            policy = page.trustedTypes?.createPolicy("gmessages-attestation", {
              createScriptURL: (value: string) => value,
              createScript: (value: string) => value,
            });
          } catch {
            policy = null;
          }
          const parent: any = document.head || document.documentElement;
          if (typeof scriptUrl === "string" && scriptUrl !== "") {
            // The challenge names where the program lives. Only a Google host is loaded from; anything
            // else ends here rather than running code from wherever a reply pointed.
            const host: string = new page.URL(scriptUrl, "https://www.google.com").hostname;
            if (!(host === "google.com" || host.endsWith(".google.com") || host.endsWith(".gstatic.com"))) {
              reject(new Error(`the challenge names an interpreter on an unexpected host: ${host}`));
              return;
            }
            script.onload = () => resolve();
            script.onerror = () => reject(new Error("the interpreter script failed to load"));
            script.src = policy ? policy.createScriptURL(scriptUrl) : scriptUrl;
            parent.appendChild(script);
          } else if (typeof inlineScript === "string" && inlineScript !== "") {
            script.textContent = policy ? policy.createScript(inlineScript) : inlineScript;
            parent.appendChild(script);
            resolve();
          } else {
            reject(new Error("the challenge names no interpreter"));
          }
        }),
        30_000,
        "loading the interpreter",
      );
    }
    const vm: any = page[globalName];
    if (!vm || typeof vm.a !== "function") throw new Error("the interpreter did not register itself");

    // The experiment lists Google's client passes through from the challenge, when it carries any.
    const ids: unknown[] = [];
    const kinds: number[] = [];
    let option: unknown = undefined;
    try {
      const extra: any = typeof field(7) === "string" ? JSON.parse(field(7)) : null;
      if (Array.isArray(extra)) {
        option = extra[4] ?? undefined;
        const entries: any[] = Array.isArray(extra[5]) ? extra[5] : [];
        for (const entry of entries) {
          if (Number(entry?.[1]) <= 53) {
            ids.push(entry[0]);
            kinds.push(1);
          }
        }
        for (const entry of entries) {
          if (Number(entry?.[1]) > 53) {
            ids.push(entry[0]);
            kinds.push(2);
          }
        }
      }
    } catch {
      // No experiments: the lists stay empty.
    }

    const noop = (): void => {};
    const snapshotFunction: any = await withTimeout(
      new Promise<unknown>((resolve, reject) => {
        try {
          vm.a(
            program,
            (snapshot: unknown) => Promise.resolve().then(() => resolve(snapshot)),
            true,
            undefined,
            noop,
            [ids, kinds],
            option,
            false,
            [noop, noop, noop, noop],
            undefined,
          );
        } catch (error) {
          reject(error);
        }
      }),
      60_000,
      "starting the program",
    );
    if (typeof snapshotFunction !== "function") throw new Error("the program returned no snapshot function");

    // The bindings: lowercase hex SHA-256 of each value followed by the nonce, and a salt of the nonce alone.
    const nonce: string = page.crypto.randomUUID().toUpperCase();
    const hash = async (value: string): Promise<string> => {
      const digest = await page.crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${value}${nonce}`));
      return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
    };
    const bindings = { selfId: await hash(email), salt: await hash("") };

    const snapshot: unknown = await withTimeout(
      new Promise<unknown>((resolve) =>
        snapshotFunction((value: unknown) => resolve(value), [bindings, undefined, undefined, undefined]),
      ),
      15_000,
      "the snapshot",
    );
    if (typeof snapshot !== "string" || snapshot === "") throw new Error("the snapshot came back empty");

    // What this browser calls itself, so the request carrying the snapshot can say the same.
    const data: any = page.navigator.userAgentData;
    const clientHints = data
      ? {
          secChUa: (data.brands ?? []).map((b: any) => `"${b.brand}";v="${b.version}"`).join(", "),
          secChUaMobile: data.mobile ? "?1" : "?0",
          secChUaPlatform: `"${data.platform}"`,
        }
      : undefined;

    return finish({
      snapshot,
      nonce,
      userAgent: page.navigator.userAgent,
      ...(clientHints ? { clientHints } : {}),
    });
  } catch (error) {
    return finish({ error: String((error as { message?: unknown } | null)?.message ?? error) });
  }
}
/* eslint-enable @typescript-eslint/no-explicit-any */
