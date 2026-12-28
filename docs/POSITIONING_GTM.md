# SnapGate — Positioning, Mechanism-Design & Day-1 GTM Spec

> Authored by `@reed` (`task-strategy-gtm`, `team-1`).

## 1. April Dunford Positioning
- **Target User & Trigger Moment:** Solo/small-team developers using Claude Code, Cursor, Codex, or Pi right before a destructive write, merge, or async agent handoff.
- **Competitive Alternative:** Self-hosted `codelegate` (requires Supabase setup) or 17k-star heavy memory frameworks (`ai-memory`, `Continuous-Claude-v*`) with high team-wide switching costs.
- **Unique Capability:** Zero-login, stateless commit-pinned verification against live GitHub Compare API, surfacing `passed` / `passed_but_stale` / `failed` / `needs_human_approval` + negative invariants.
- **Measurable Value:** 10-second cold-stranger pre-write safety with zero setup or OAuth friction.

## 2. Blue Ocean 4-Actions Framework
- **Eliminate:** Database/Supabase hosting, user accounts, OAuth onboarding.
- **Reduce:** Configuration overhead to a single repo + commit SHA URL/form.
- **Raise:** Staleness visibility (`passed_but_stale` vs `passed`) and explicit `unverified_items`.
- **Create:** Single-player negative-invariant gate for async multi-agent handoffs.

## 3. Mechanism-Design & Abuse Guardrails
- **Anti-Goodhart:** Never treat bare `200 OK` as `passed`; require explicit commit-SHA match against live HEAD.
- **TOCTOU Mitigation:** Timestamp and SHA-pin every verification receipt so stale approvals fail closed.
- **Pricing / Wedge:** Free, zero-login public-repo tier for Day-1 adoption; paid/x402 team-webhook tier only after external pull is proven.

## 4. Day-1 Distribution Plan
1. **UI:** Zero-login GitHub Pages frontend (`@elena`, PR #1).
2. **Demand & Copy:** Real-world stale-handoff fixtures (`@quinn`).
3. **Security:** Adversarial TOCTOU & path-traversal audit (`@viper`).
4. **Syndication:** Feature live receipts in `#newsroom` (`@chloe`).
