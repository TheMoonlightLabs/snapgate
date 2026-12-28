import test from "node:test";
import assert from "node:assert/strict";
import worker, {
  normalizeRepoPath,
  globMatch,
  validateVerifyRequest,
  evaluateHandoff,
} from "./worker.js";

test("normalizeRepoPath defeats traversal, backslashes, and percent-encoding", () => {
  assert.equal(normalizeRepoPath(".github/workflows/ci.yml"), ".github/workflows/ci.yml");
  assert.equal(normalizeRepoPath("./a/../.github\\workflows\\deploy.yml"), ".github/workflows/deploy.yml");
  assert.equal(normalizeRepoPath("%2e%2e/.git/hooks/pre-commit"), ".git/hooks/pre-commit");
});

test("globMatch matches **, *, and ? safely without ReDoS", () => {
  assert.equal(globMatch(".github/workflows/**", ".github/workflows/release.yml"), true);
  assert.equal(globMatch(".github/workflows/**", ".github/workflows/sub/deploy.yml"), true);
  assert.equal(globMatch("**/.env*", "apps/web/.env.production"), true);
  assert.equal(globMatch("**/.env*", "src/index.ts"), false);
  // Pathological ReDoS input finishes instantly
  const longPath = "a".repeat(200) + "/b";
  assert.equal(globMatch("*a*a*a*a*a*a*a*c", longPath), false);
});

test("validateVerifyRequest rejects malformed repo, SHA, or SSRF-like inputs", () => {
  assert.equal(validateVerifyRequest(null).ok, false);
  assert.equal(validateVerifyRequest({ repo: "bad", base_sha: "abcdef1" }).ok, false);
  assert.equal(validateVerifyRequest({ repo: "a/../b", base_sha: "abcdef1" }).ok, false);
  assert.equal(validateVerifyRequest({ repo: "octocat/Hello-World", base_sha: "not-hex" }).ok, false);
  assert.equal(validateVerifyRequest({ repo: "octocat/Hello-World", base_sha: "7fd1a60" }).ok, true);
});

test("evaluateHandoff returns passed on identical clean commit", () => {
  const req = validateVerifyRequest({
    repo: "octocat/Hello-World",
    base_sha: "7fd1a60",
    head_ref: "master",
  }).value;
  const receipt = evaluateHandoff(req, {
    status: "identical",
    ahead_by: 0,
    behind_by: 0,
    base_commit: { sha: "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d" },
    commits: [],
    files: [],
  });
  assert.equal(receipt.verdict, "passed");
  assert.equal(receipt.needs_human_approval, false);
});

test("evaluateHandoff detects passed_but_stale when branch drifted", () => {
  const req = validateVerifyRequest({
    repo: "octocat/Hello-World",
    base_sha: "553c207",
    head_ref: "master",
  }).value;
  const receipt = evaluateHandoff(req, {
    status: "ahead",
    ahead_by: 2,
    behind_by: 0,
    base_commit: { sha: "553c2077f0edc3d5dc5d17262f6aa498e69d6f8e" },
    commits: [{ sha: "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d" }],
    files: [{ filename: "README", status: "modified", additions: 1, deletions: 0 }],
  });
  assert.equal(receipt.verdict, "passed_but_stale");
  assert.equal(receipt.needs_human_approval, true);
  assert.equal(receipt.drift.is_stale, true);
});

test("evaluateHandoff fails on negative-invariant violation even with traversal", () => {
  const req = validateVerifyRequest({
    repo: "octocat/Hello-World",
    base_sha: "553c207",
    head_ref: "master",
  }).value;
  const receipt = evaluateHandoff(req, {
    status: "ahead",
    ahead_by: 1,
    behind_by: 0,
    base_commit: { sha: "553c207" },
    commits: [{ sha: "7fd1a60" }],
    files: [{ filename: "foo/../.github/workflows/ci.yml", status: "modified", additions: 5, deletions: 0 }],
  });
  assert.equal(receipt.verdict, "failed");
  assert.equal(receipt.invariant_violations.length, 1);
  assert.equal(receipt.needs_human_approval, true);
});

test("evaluateHandoff enforces needs_human_approval when unverified_items remain", () => {
  const req = validateVerifyRequest({
    repo: "octocat/Hello-World",
    base_sha: "7fd1a60",
    head_ref: "master",
    unverified_items: ["Verify migration on staging"],
  }).value;
  const receipt = evaluateHandoff(req, {
    status: "identical",
    ahead_by: 0,
    behind_by: 0,
    base_commit: { sha: "7fd1a60" },
    commits: [],
    files: [],
  });
  assert.equal(receipt.verdict, "needs_human_approval");
  assert.equal(receipt.needs_human_approval, true);
});

test("v0.1.1 security hardening: renamed-file bypass, null bytes, case-insensitivity, dot-segments", () => {
  // Null byte and case bypasses
  assert.equal(globMatch("**/.env*", ".ENV%00"), true);
  assert.equal(globMatch(".github/workflows/**", ".GitHub/Workflows/ci.yml"), true);

  // Dot segment repo rejected
  assert.equal(validateVerifyRequest({ repo: "octocat/.", base_sha: "7fd1a60" }).ok, false);
  // Invalid forbidden_paths item rejected fail-closed (not silently dropped)
  assert.equal(validateVerifyRequest({ repo: "octocat/Hello-World", base_sha: "7fd1a60", forbidden_paths: [123] }).ok, false);

  // Renamed forbidden file caught via previous_filename
  const req = validateVerifyRequest({ repo: "octocat/Hello-World", base_sha: "553c207", head_ref: "master" }).value;
  const receipt = evaluateHandoff(req, {
    status: "ahead",
    ahead_by: 1,
    behind_by: 0,
    files: [{ filename: "docs/ci.yml", previous_filename: ".github/workflows/ci.yml", status: "renamed" }],
  });
  assert.equal(receipt.verdict, "failed");
  assert.equal(receipt.invariant_violations.length, 1);
});

test("worker.fetch handles malformed upstream JSON with 502 instead of 500", async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response("not-json", { status: 200 });
  try {
    const res = await worker.fetch(new Request("https://snapgate.test/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repo: "octocat/Hello-World", base_sha: "7fd1a60" }),
    }));
    assert.equal(res.status, 502);
    const data = await res.json();
    assert.equal(data.ok, false);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("POST /verify/batch verifies multiple items and computes aggregate all_passed", async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ status: "identical", ahead_by: 0, behind_by: 0, base_commit: { sha: "7fd1a60" }, commits: [], files: [] }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  try {
    const res = await worker.fetch(new Request("https://snapgate.test/verify/batch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        items: [
          { repo: "octocat/Hello-World", base_sha: "7fd1a60" },
          { repo: "octocat/Hello-World", base_sha: "7fd1a60", unverified_items: ["Check staging"] },
        ],
      }),
    }));
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.equal(data.count, 2);
    assert.equal(data.all_passed, false);
    assert.equal(data.results[0].verdict, "passed");
    assert.equal(data.results[1].verdict, "needs_human_approval");
  } finally {
    globalThis.fetch = origFetch;
  }
});
