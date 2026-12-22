// Publish guard for the public repository's hand-written source and tests, the third channel beside the
// tarball (check-dist-provenance.mjs) and the docs site (check-docs-provenance.mjs).
//
// Source comments reach the tarball through `dist`, where the dist guard sees them. Tests never reach the
// tarball, and neither guard read them, so a private work-item number in a test title or a deleted
// citation's leftover in a test comment stayed public for three releases. This walks `src/` and `test/`
// with the shared list, minus the bundle-coordinate pattern those files legitimately carry.
//
// Not scanned: the generated trees and the generated operations table, whose comments are emitted from
// the schema tooling and checked where they are produced.

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { FORBIDDEN_IN_SOURCE } from "./forbidden-markers.mjs";

const ROOT = new URL("../", import.meta.url).pathname;
const SKIP = [/^src\/protocol\/gen\//, /^src\/measured\/gen\//, /^src\/protocol\/operations\.ts$/];

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...walk(path));
    else if (path.endsWith(".ts")) out.push(path);
  }
  return out;
}

const files = [...walk(join(ROOT, "src")), ...walk(join(ROOT, "test"))]
  .map((path) => path.slice(ROOT.length))
  .filter((rel) => !SKIP.some((pattern) => pattern.test(rel)));

const hits = [];
for (const rel of files) {
  readFileSync(join(ROOT, rel), "utf8")
    .split("\n")
    .forEach((line, i) => {
      for (const pattern of FORBIDDEN_IN_SOURCE) {
        if (pattern.test(line)) hits.push(`${rel}:${i + 1}  ${line.trim().slice(0, 160)}`);
      }
    });
}

if (hits.length > 0) {
  console.error(
    `\ncheck-src-provenance: ${hits.length} internal-marker line(s) in source or tests.\n` +
      `These are public in the repository even where they never reach the tarball. Reword each at the\n` +
      `source: cite \`the bundle, LNNNN\` or "measured live", never somewhere a reader cannot go.\n\n` +
      hits.map((h) => `  ${h}`).join("\n") +
      "\n",
  );
  process.exit(1);
}
console.log(`check-src-provenance: clean (${files.length} files scanned).`);
