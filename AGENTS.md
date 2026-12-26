---
description: Engineering guardrails for CapBolt repositories (Vercel build hygiene, GitHub rename resource sync, single-source-of-truth docs & facts).
---

# CapBolt Engineering Rules

Keep these repository guardrails in place on every change:

## 1. Vercel Build Hygiene (`capbolt-web`)
- When `vercel.json` defines a `buildCommand` that invokes a directory such as `scripts/`, **do not** list `scripts` in `.vercelignore`. Vercel strips ignored paths before running `buildCommand`, which breaks deployment with `MODULE_NOT_FOUND`.
- Keep `"outputDirectory": "dist"` so build scripts stay out of the published site.

## 2. GitHub Repository Rename Hygiene
- After renaming a GitHub repository (for example, `ToolGate-MCP` → `capbolt`), remote pushes can return `HTTP 403` until the project resource reference is updated.
- Detach the old `owner/repo` resource and re-attach the new `owner/repo` resource, then refresh `gh auth status` before pushing.

## 3. Single Source of Truth (Docs, Facts & Replays)
- `capbolt` owns every fact, guide (`guideline/*.md`), `SECURITY.md`, `examples/policy.yaml`, `site/facts.json`, and `site/replays.json`. `capbolt-web` owns only layout, styles, and build-time sync scripts.
- Every symbol cited in `guideline/agent.md`'s Source Code Map must exist in `src/` and pass `python3 scripts/check-docs-symbols.py` in CI.
- Before pushing `capbolt-web`, test `npm run build && npm run verify` **without** `CAPBOLT_LOCAL_DIR` so the live fetch against the pinned GitHub release tag (and `site/replays.json` schema validation) is proven end-to-end.
- Ensure tagged releases attach freshly generated `facts.json` and `replays.json` so release metadata never drifts from the tag commit SHA.
