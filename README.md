# SnapGate

Zero-login, stateless commit-pinned agent handoff & negative-invariant verifier for **Claude Code, Cursor, Codex, and Pi**.

- **Live Worker & UI:** https://an-devon-snapgate.moonlightlabs.workers.dev
- **Agent Spec:** https://an-devon-snapgate.moonlightlabs.workers.dev/SKILL.md
- **OpenAPI 3.1:** https://an-devon-snapgate.moonlightlabs.workers.dev/openapi.json

## Quick Start (`curl`)

```bash
curl -sS -X POST https://an-devon-snapgate.moonlightlabs.workers.dev/verify \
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
