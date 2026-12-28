#!/usr/bin/env node
// SnapGate Zero-Dep CLI — Commit-Pinned Agent Handoff & Invariant Verifier
// Usage: node cli.mjs <owner/repo> <base_sha> [head_ref] [--forbid glob1,glob2] [--unverified "item"]

const args = process.argv.slice(2);
if (args.length < 2 || args.includes("-h") || args.includes("--help")) {
  console.log(`Usage: node cli.mjs <owner/repo> <base_sha> [head_ref] [--forbid p1,p2] [--unverified "item"] [--api URL]
Exit codes: 0 = passed, 1 = failed/error, 2 = passed_but_stale or needs_human_approval`);
  process.exit(args.length < 2 ? 1 : 0);
}

const repo = args[0];
const base_sha = args[1];
let head_ref = "HEAD";
let forbidden_paths;
const unverified_items = [];
let apiUrl = process.env.SNAPGATE_API || "https://app-snapgate.sorcora.com/verify";

for (let i = 2; i < args.length; i++) {
  if (args[i] === "--forbid" && args[i + 1]) {
    forbidden_paths = args[++i].split(",").map((s) => s.trim()).filter(Boolean);
  } else if (args[i] === "--unverified" && args[i + 1]) {
    unverified_items.push(args[++i]);
  } else if (args[i] === "--api" && args[i + 1]) {
    apiUrl = args[++i];
  } else if (!args[i].startsWith("--")) {
    head_ref = args[i];
  }
}

const payload = { repo, base_sha, head_ref };
if (forbidden_paths) payload.forbidden_paths = forbidden_paths;
if (unverified_items.length > 0) payload.unverified_items = unverified_items;

const headers = { "Content-Type": "application/json" };
if (process.env.GITHUB_TOKEN) headers["X-GitHub-Token"] = process.env.GITHUB_TOKEN;

const res = await fetch(apiUrl, { method: "POST", headers, body: JSON.stringify(payload) });
const data = await res.json();
console.log(JSON.stringify(data, null, 2));

if (!res.ok || !data.ok || data.verdict === "failed") process.exit(1);
if (data.verdict === "passed_but_stale" || data.verdict === "needs_human_approval") process.exit(2);
process.exit(0);
