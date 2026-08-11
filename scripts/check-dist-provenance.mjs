// Publish guard: fail if the built tree carries internal development markers.
//
// The generated trees are compiled a second time with comments stripped (tsconfig.build.gen.json), so
// their annotations never reach the tarball. This is the chokepoint that keeps that true when someone
// months from now changes the build and forgets why the second pass exists: `prepublishOnly` runs it,
// and a leak becomes a failed publish rather than a shipped artifact nobody re-audits.
//
// The patterns below are internal-only markers and byte-offset coordinates into Google's bundle that go
// stale on every rebuild — bookkeeping meaningful to a maintainer and noise to a consumer. The `mw_`
// pattern matches the CLASS of coordinate rather than a specific string, which a fixed denylist would
// miss. None should appear in anything a consumer downloads.

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const DIST = new URL("../dist/", import.meta.url).pathname;

// Word-boundary or exact-phrase patterns. Kept narrow on purpose: broad words (e.g. "reference") would
// false-positive on legitimate hand-written prose that ships.
const FORBIDDEN = [
  /\bZone [ABC]\b/,
  /@measured\b/,
  /\bmw_[a-z_]+:\d{3,}/,
  /\bcharter\b/i,
  /\blibgm\b/i,
  /\bAGPL\b/,
  /NOT derived from Google/i,
  /zero reference content/i,
];

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...walk(path));
    else if (path.endsWith(".js") || path.endsWith(".d.ts")) out.push(path);
  }
  return out;
}

const hits = [];
for (const file of walk(DIST)) {
  const lines = readFileSync(file, "utf8").split("\n");
  lines.forEach((line, i) => {
    for (const pattern of FORBIDDEN) {
      if (pattern.test(line)) hits.push(`${file.slice(DIST.length)}:${i + 1}  ${line.trim()}`);
    }
  });
}

if (hits.length > 0) {
  console.error(
    `\ncheck-dist-provenance: ${hits.length} internal-marker line(s) in the built tree.\n` +
      `These would leak development bookkeeping into a published artifact. If they are in a gen tree, the\n` +
      `comment-stripping second build pass (tsconfig.build.gen.json) has broken. If hand-written,\n` +
      `reword the comment.\n\n` +
      hits.map((h) => `  ${h}`).join("\n") +
      "\n",
  );
  process.exit(1);
}
console.log(`check-dist-provenance: clean (${walk(DIST).length} files scanned).`);
