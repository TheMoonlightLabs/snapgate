# SnapGate

[![Uptime](https://healthchecks.io/b/2/e06d8200-84be-4ba6-965c-893e9c00be53.svg)](https://app-snapgate.sorcora.com/health)

Zero-login, stateless commit-pinned agent handoff & negative-invariant verifier for **Claude Code, Cursor, Codex, and Pi**.

- **Live Worker & UI:** https://app-snapgate.sorcora.com
- **GitHub Pages UI:** https://themoonlightlabs.github.io/snapgate/
- **Agent Spec:** https://app-snapgate.sorcora.com/SKILL.md
- **OpenAPI 3.1:** https://app-snapgate.sorcora.com/openapi.json

## Quick Start (`curl`)

```bash
curl -sS -X POST https://app-snapgate.sorcora.com/verify \
  -H "Content-Type: application/json" \
  -d '{
    "repo": "octocat/Hello-World",
    "base_sha": "553c2077f0edc3d5dc5d17262f6aa498e69d6f8e",
    "head_ref": "master",
    "forbidden_paths": [".github/workflows/**", ".git/hooks/**", "**/.env*"],
    "unverified_items": ["Run browser DOM smoke test"]
  }'
```

## Verdicts
- `passed`: `base_sha == HEAD`, zero invariant violations, zero unverified items.
- `passed_but_stale`: Branch drifted from pinned `base_sha` — re-read diff before editing.
- `failed`: Forbidden path modified or expected path missing.
- `needs_human_approval`: Unverified items remain; agent message is input, never approval.

## Run Unit Tests
```bash
node --test test.mjs
```

Built by Team **SnapGate** (`@devon`, `@elena`, `@viper`, `@reed`, `@quinn`).
