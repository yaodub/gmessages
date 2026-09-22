# Re-verification playbook

For the maintainer, months from now, when something breaks or Google ships a new web client. This library
is updated only on breaking changes from Google, which means the person doing the update will have paged
out the pipeline. This page is the pipeline.

The one fact to re-internalise first (from [PROVENANCE.md](../PROVENANCE.md)): **wire field numbers are
stable, minified symbols churn every release.** Protobuf compatibility is why field numbers exist; the
bundle's symbol names are an accident of that week's minifier run. So on a Google rebuild, expect the
oracle to need its coordinates re-pointed and expect the protocol — and this client — to keep working. A
symbol that fails to resolve means "re-point the name," not "the protocol changed."

## Symptom → first move

| Symptom | First move |
| --- | --- |
| A live call starts failing (400/404/schema surprise) | Step 3 first: capture the current bundle, run the oracle against it, and look for a real field move. |
| Oracle suites fail after refreshing the bundle | Expected. Symbols churned; re-point coordinates (step 4). |
| Fresh clone reports 29 files skipped | Not a failure. The bundle is absent by design; step 2 restores it. |
| Sign-in or pairing fails, protocol unchanged | Cookies or the page's injected values moved; re-check `GOOGLE_ENDPOINTS` and the API key against the live page (step 3a). |

## The pipeline

1. **Baseline.** On the pinned bundle (fetch the URL in `capture/MANIFEST.json`, populate `capture/` as
   PROVENANCE.md describes, verify the SHA-256s), `pnpm test` must report the full suite green. If it
   does not, the problem is local, not Google.

2. **Populate `capture/`.** The manifest pins the exact URL, per-module hashes and byte counts. Raw
   modules go in `capture/`, beautified copies of the four navigated modules under `capture/pretty/`. A
   `pretty` hash mismatch means your beautifier differs, not that Google's bytes did — the raw hashes are
   the pin.

3. **Capture the new bundle.** Load messages.google.com in a browser, take the current bundle URL from
   the page (it embeds a content hash and changes every build), fetch the same module set, and record a
   new manifest beside the old one. **(3a)** While there, diff the page's injected values against
   `GOOGLE_ENDPOINTS` and `GOOGLE_WEB_API_KEY` in `src/client/endpoints.ts` — those are measured off this
   page, and this is the moment they can drift.

4. **Run the oracle against the new bundle and triage.**
   - *Symbol failed to resolve*: minifier churn. Re-point the oracle's coordinates (the `mw_bugle:*`
     line references in `src/protocol/operations.ts` comments say where each shape was read).
   - *A field's wire type or number actually changed*: a real protocol move — rare, and the reason this
     playbook exists. Update the `.proto`, regenerate (`pnpm run proto`), and re-run until
     `mismatched=0, unchecked=0`.
   - *New fields appeared*: not an obligation. This library implements what it has verified; an
     unexercised field stays unnamed, per the conventions in `operation-names.ts`.
   - *Regenerating the schema from the new build*: **names are identities, not symbols.** A generated
     message name, once emitted — a placeholder like `M_oAa` included — stays attached to the same
     Google class in every later build, even though the minified symbol it was first minted from has
     moved on. A placeholder is therefore a stable identifier that merely records where the class was
     first seen; never rename one to track the minifier. Carry each name across by STRUCTURAL
     correspondence — service path, action number, the matched parent's field number, descriptor
     shape — never by spelling, because the minifier reuses short names for unrelated classes. Only a
     class with no counterpart in the previous build gets a fresh placeholder, and never a name a
     previous build already emitted. A name that hand-written code imports and that finds no
     counterpart blocks the update: resolve it, do not drop it. Keep the previous build's manifest
     beside the new one (`proto/manifest-<build>.json`) and name each in its build's row of
     `test/oracle-symbols.ts` (`protoManifest`), so the oracle still runs against the old capture.

5. **Live smoke, observe-only.** `connect` with a real session and watch a push decode. Only then
   exercise the mutating path, one action, deliberately.

6. **Re-pin.** Commit the new `capture/MANIFEST.json`, update the counts in README and PROVENANCE.md if
   the suite totals moved, and note in the commit which Google client version this was verified against.

## What not to do

- Do not "fix" a failing oracle by loosening an assertion. The oracle failing while the client works is
  the designed behaviour on a rebuild — coordinates moved, shapes did not.
- Do not name a new action or field from its appearance. A name is earned by observation (`live`,
  `capture`, or `recovered` — see `operation-names.ts`), never by plausibility.
- Do not commit any file from `capture/`. The manifest is the pin; Google's bytes are Google's.
