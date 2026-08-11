// Loaded before every suite (vitest.config.ts `setupFiles`): the test run must be provably offline.
//
// The stakes are not hygiene. The only account these tests could ever touch is a REAL personal Google
// account, and an outbound message is irreversible — so "every suite injects its fetch" has to be an
// enforced property, not a convention one forgotten argument away from a live call. Replacing global
// fetch with a thrower converts that mistake from a network request into a test failure that names
// itself. (The oracle suites are unaffected: they evaluate Google's bundle inside a `node:vm` context
// whose fetch/XHR/WebSocket are already stubs.)
globalThis.fetch = ((input: unknown) => {
  const target =
    typeof input === "string" || input instanceof URL ? String(input) : "(Request object)";
  return Promise.reject(
    new Error(
      `global fetch called during tests (target: ${target}). ` +
        `The suite must be offline: inject a fake fetchImpl instead of relying on the global.`,
    ),
  );
}) as typeof fetch;
