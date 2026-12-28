// SnapGate — Stateless Commit-Pinned Agent Handoff & Negative-Invariant Verifier
// Cloudflare Worker (ES Module)

const VERSION = "0.2.0";
const MAX_BODY_BYTES = 32 * 1024;
const MAX_PATTERNS = 50;
const MAX_UNVERIFIED = 50;
const DEFAULT_FORBIDDEN_PATHS = [
  ".github/workflows/**",
  ".git/hooks/**",
  "**/.env*",
];

const REPO_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
const SHA_RE = /^[0-9a-fA-F]{7,40}$/;
const REF_RE = /^[A-Za-z0-9_./-]{1,120}$/;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-GitHub-Token",
};

/**
 * Normalize a repository file path to defeat traversal, backslash, and encoding tricks.
 */
export function normalizeRepoPath(raw, { decode = true } = {}) {
  if (typeof raw !== "string") return "";
  let s = raw.replace(/\0/g, "").replace(/\\/g, "/");
  const parts = [];
  for (let seg of s.split("/")) {
    if (decode) {
      try {
        seg = decodeURIComponent(seg);
      } catch {
        // keep segment as-is if malformed percent-encoding
      }
      seg = seg.replace(/\0/g, "");
    }
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (parts.length > 0) parts.pop();
      continue;
    }
    parts.push(seg.normalize("NFC"));
  }
  return parts.join("/");
}

/**
 * Safe, non-backtracking glob matcher supporting `*`, `**`, and `?`.
 * Case-insensitive by default to protect against case-insensitive filesystem bypasses.
 * Avoids RegExp catastrophic backtracking (ReDoS).
 */
export function globMatch(pattern, path) {
  const normPat = normalizeRepoPath(pattern, { decode: false }).toLowerCase();
  const normPath = normalizeRepoPath(path, { decode: true }).toLowerCase();
  if (!normPat || !normPath) return false;

  const pSegs = normPat.split("/");
  const sSegs = normPath.split("/");

  function matchSegment(pat, str) {
    let pi = 0;
    let si = 0;
    let starIdx = -1;
    let matchIdx = 0;
    while (si < str.length) {
      if (pi < pat.length && (pat[pi] === "?" || pat[pi] === str[si])) {
        pi++;
        si++;
      } else if (pi < pat.length && pat[pi] === "*") {
        starIdx = pi;
        matchIdx = si;
        pi++;
      } else if (starIdx !== -1) {
        pi = starIdx + 1;
        matchIdx++;
        si = matchIdx;
      } else {
        return false;
      }
    }
    while (pi < pat.length && pat[pi] === "*") pi++;
    return pi === pat.length;
  }

  const memo = new Map();
  function matchSegs(pi, si) {
    const key = `${pi}:${si}`;
    if (memo.has(key)) return memo.get(key);
    let res = false;
    if (pi === pSegs.length && si === sSegs.length) {
      res = true;
    } else if (pi < pSegs.length && pSegs[pi] === "**") {
      // ** matches 0 or more segments
      res = matchSegs(pi + 1, si) || (si < sSegs.length && matchSegs(pi, si + 1));
    } else if (pi < pSegs.length && si < sSegs.length) {
      res = matchSegment(pSegs[pi], sSegs[si]) && matchSegs(pi + 1, si + 1);
    }
    memo.set(key, res);
    return res;
  }

  return matchSegs(0, 0);
}

/**
 * Validate and sanitize POST /verify payload.
 */
export function validateVerifyRequest(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "Request body must be a JSON object." };
  }
  const repo = typeof body.repo === "string" ? body.repo.trim() : "";
  const [owner, name] = repo.split("/");
  if (!REPO_RE.test(repo) || repo.includes("..") || owner === "." || name === ".") {
    return { ok: false, error: "Invalid 'repo'. Expected 'owner/name' (e.g. 'vercel/next.js')." };
  }
  const rawSha = body.base_sha !== undefined ? body.base_sha : body.commit_sha;
  const base_sha = typeof rawSha === "string" ? rawSha.trim() : "";
  if (!SHA_RE.test(base_sha)) {
    return { ok: false, error: "Invalid 'base_sha'. Expected 7-40 hex commit SHA." };
  }
  let head_ref = "HEAD";
  if (body.head_ref !== undefined) {
    if (typeof body.head_ref !== "string" || !body.head_ref.trim()) {
      return { ok: false, error: "Invalid 'head_ref'. Expected non-empty branch name, tag, or commit SHA." };
    }
    head_ref = body.head_ref.trim();
  }
  if (!REF_RE.test(head_ref) || head_ref.includes("..")) {
    return { ok: false, error: "Invalid 'head_ref'. Expected branch name, tag, or commit SHA." };
  }

  let forbidden_paths = DEFAULT_FORBIDDEN_PATHS;
  const rawForbidden = body.forbidden_paths !== undefined ? body.forbidden_paths : body.negative_invariants;
  if (rawForbidden !== undefined) {
    if (!Array.isArray(rawForbidden) || rawForbidden.length > MAX_PATTERNS) {
      return { ok: false, error: `'forbidden_paths' must be an array of <= ${MAX_PATTERNS} strings.` };
    }
    forbidden_paths = [];
    for (const p of rawForbidden) {
      if (typeof p !== "string" || !p.trim() || p.length > 200 || p.includes("\0")) {
        return { ok: false, error: "Every entry in 'forbidden_paths' must be a non-empty string (<= 200 chars, no null bytes)." };
      }
      forbidden_paths.push(p.trim());
    }
  }

  let expected_paths = [];
  if (body.expected_paths !== undefined) {
    if (!Array.isArray(body.expected_paths) || body.expected_paths.length > MAX_PATTERNS) {
      return { ok: false, error: `'expected_paths' must be an array of <= ${MAX_PATTERNS} strings.` };
    }
    for (const p of body.expected_paths) {
      if (typeof p !== "string" || !p.trim() || p.length > 200 || p.includes("\0")) {
        return { ok: false, error: "Every entry in 'expected_paths' must be a non-empty string (<= 200 chars, no null bytes)." };
      }
      expected_paths.push(p.trim());
    }
  }

  let unverified_items = [];
  if (body.unverified_items !== undefined) {
    if (!Array.isArray(body.unverified_items) || body.unverified_items.length > MAX_UNVERIFIED) {
      return { ok: false, error: `'unverified_items' must be an array of <= ${MAX_UNVERIFIED} strings.` };
    }
    for (const u of body.unverified_items) {
      if (typeof u !== "string" || !u.trim() || u.length > 240) {
        return { ok: false, error: "Every entry in 'unverified_items' must be a non-empty string (<= 240 chars)." };
      }
      unverified_items.push(u.trim());
    }
  }

  return {
    ok: true,
    value: { repo, base_sha, head_ref, forbidden_paths, expected_paths, unverified_items },
  };
}

/**
 * Pure verdict evaluator given GitHub Compare API data + request invariants.
 */
export function evaluateHandoff(req, compareData) {
  const safeData = compareData && typeof compareData === "object" && !Array.isArray(compareData) ? compareData : {};
  const commits = Array.isArray(safeData.commits) ? safeData.commits.filter((c) => c && typeof c === "object") : [];
  const baseShaFull = safeData.base_commit?.sha || req.base_sha;
  const headShaFull =
    commits.length > 0
      ? commits[commits.length - 1]?.sha || baseShaFull
      : safeData.merge_base_commit?.sha || baseShaFull;

  const aheadBy = Number(safeData.ahead_by || 0);
  const behindBy = Number(safeData.behind_by || 0);
  const status = String(safeData.status || "identical");
  const isStale = status !== "identical" || aheadBy > 0 || behindBy > 0;

  const rawFiles = Array.isArray(safeData.files)
    ? safeData.files.filter((f) => f && typeof f === "object")
    : [];
  const filesTruncated = rawFiles.length >= 300;
  const changedFiles = rawFiles.map((f) => ({
    filename: normalizeRepoPath(f.filename || ""),
    previous_filename: f.previous_filename ? normalizeRepoPath(f.previous_filename) : null,
    status: String(f.status || "modified"),
    additions: Number(f.additions || 0),
    deletions: Number(f.deletions || 0),
  }));

  const invariantViolations = [];
  for (const file of changedFiles) {
    const pathsToCheck = file.previous_filename
      ? [file.filename, file.previous_filename]
      : [file.filename];
    for (const pat of req.forbidden_paths) {
      for (const candidate of pathsToCheck) {
        if (globMatch(pat, candidate)) {
          invariantViolations.push({
            rule: pat,
            file: candidate,
            change_status: file.status,
          });
        }
      }
    }
  }

  const missingExpected = [];
  for (const pat of req.expected_paths) {
    const matched = changedFiles.some(
      (f) => globMatch(pat, f.filename) || (f.previous_filename && globMatch(pat, f.previous_filename))
    );
    if (!matched) missingExpected.push(pat);
  }

  let verdict = "passed";
  const reasons = [];

  if (invariantViolations.length > 0) {
    verdict = "failed";
    reasons.push(
      `Negative-invariant violation: ${invariantViolations.length} forbidden path(s) modified.`
    );
  } else if (missingExpected.length > 0) {
    verdict = "failed";
    reasons.push(
      `Missing expected file changes: ${missingExpected.join(", ")}.`
    );
  } else if (isStale) {
    verdict = "passed_but_stale";
    reasons.push(
      `Branch drifted from pinned base_sha (${status}: +${aheadBy} ahead, -${behindBy} behind).`
    );
  } else if (req.unverified_items.length > 0) {
    verdict = "needs_human_approval";
    reasons.push(
      `${req.unverified_items.length} unverified item(s) remain; agent cannot self-certify done.`
    );
  } else {
    reasons.push("Pinned commit matches HEAD, zero invariant violations, zero unverified items.");
  }

  const needsHumanApproval =
    verdict !== "passed" || req.unverified_items.length > 0;

  return {
    schema_version: "snapgate.receipt.v1",
    verdict,
    needs_human_approval: needsHumanApproval,
    reasons,
    repo: req.repo,
    pinned_base_sha: req.base_sha,
    resolved_base_sha: baseShaFull,
    resolved_head_sha: headShaFull,
    head_ref: req.head_ref,
    drift: {
      status,
      is_stale: isStale,
      ahead_by: aheadBy,
      behind_by: behindBy,
      total_commits: Number(safeData.total_commits || 0),
      changed_files_count: changedFiles.length,
      files_truncated: filesTruncated,
    },
    invariant_violations: invariantViolations,
    missing_expected_paths: missingExpected,
    unverified_items: req.unverified_items,
    changed_files: changedFiles.slice(0, 50),
    compare_url: safeData.html_url || `https://github.com/${req.repo}/compare/${req.base_sha}...${req.head_ref}`,
  };
}

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

function buildSkillMd(origin) {
  return `# SnapGate — Stateless Commit-Pinned Agent Handoff & Invariant Verifier

## What It Does
SnapGate verifies whether a GitHub repository's live \`HEAD\` has drifted from an agent's pinned \`base_sha\` and checks negative invariants (e.g. \`.github/workflows/**\`, \`.git/hooks/**\`, \`**/.env*\`) before another agent or human acts on a handoff.

## Live Endpoint
- **POST \`${origin}/verify\`**
- **GET \`${origin}/openapi.json\`**
- **GET \`${origin}/health\`**

## Quick Verification Example (\`curl\`)
\`\`\`bash
curl -sS -X POST ${origin}/verify \\
  -H "Content-Type: application/json" \\
  -d '{
    "repo": "TheMoonlightLabs/snapgate",
    "base_sha": "0000000",
    "head_ref": "master",
    "forbidden_paths": [".github/workflows/**", ".git/hooks/**", "**/.env*"],
    "unverified_items": ["Run browser DOM smoke test"]
  }'
\`\`\`

## Verdict Semantics
- \`passed\`: \`base_sha == HEAD\`, zero invariant violations, zero unverified items.
- \`passed_but_stale\`: Branch moved since \`base_sha\` — re-read diff before editing.
- \`failed\`: A forbidden path was modified or an expected path is missing.
- \`needs_human_approval\`: Unverified items remain; agent message is input, never approval.
`;
}

function buildOpenApi(origin) {
  return {
    openapi: "3.1.0",
    info: {
      title: "SnapGate API",
      version: VERSION,
      description: "Stateless commit-pinned agent handoff & negative-invariant verifier against live GitHub Compare API.",
    },
    servers: [{ url: origin }],
    paths: {
      "/verify": {
        post: {
          summary: "Verify a commit-pinned handoff against live GitHub HEAD and negative invariants",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["repo", "base_sha"],
                  properties: {
                    repo: { type: "string", example: "octocat/Hello-World" },
                    base_sha: { type: "string", example: "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d" },
                    head_ref: { type: "string", default: "HEAD" },
                    forbidden_paths: { type: "array", items: { type: "string" } },
                    expected_paths: { type: "array", items: { type: "string" } },
                    unverified_items: { type: "array", items: { type: "string" } },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Deterministic HandoffReceipt with verdict and SHA-256 receipt_hash" },
            "400": { description: "Invalid request payload" },
            "404": { description: "Repository or commit SHA not found on GitHub" },
            "429": { description: "GitHub API rate limit reached (supply optional X-GitHub-Token header)" },
          },
        },
      },
      "/health": {
        get: { summary: "Service health and version" },
      },
      "/SKILL.md": {
        get: { summary: "Agent-readable SKILL.md specification" },
      },
    },
  };
}

function buildHtml(origin) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>SnapGate — Commit-Pinned Agent Handoff & Invariant Verifier</title>
  <style>
    :root { --bg:#0b0f17; --card:#131a26; --border:#243047; --text:#e6edf7; --muted:#8fa3bf; --accent:#4f8cff; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; }
    * { box-sizing:border-box; }
    body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
    main { max-width:860px; margin:0 auto; padding:32px 20px 64px; }
    h1 { margin:0 0 8px; font-size:28px; letter-spacing:-0.02em; }
    p.sub { margin:0 0 24px; color:var(--muted); }
    .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:20px; }
    .row { display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-bottom:12px; }
    @media (max-width:640px) { .row { grid-template-columns:1fr; } }
    label { display:block; font-size:12px; color:var(--muted); margin-bottom:4px; text-transform:uppercase; letter-spacing:0.04em; }
    input, textarea { width:100%; background:#0b0f17; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px 12px; font-family:ui-monospace, monospace; font-size:13px; }
    .btns { display:flex; flex-wrap:wrap; gap:10px; margin-top:14px; }
    button { background:var(--accent); color:#fff; border:none; border-radius:8px; padding:10px 16px; font-weight:600; cursor:pointer; font-size:14px; }
    button.secondary { background:#1e293b; color:var(--text); border:1px solid var(--border); }
    .badge { display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:700; text-transform:uppercase; }
    .badge.passed { background:rgba(34,197,94,0.15); color:var(--ok); }
    .badge.passed_but_stale, .badge.needs_human_approval { background:rgba(245,158,11,0.15); color:var(--warn); }
    .badge.failed { background:rgba(239,68,68,0.15); color:var(--err); }
    pre { background:#070a10; border:1px solid var(--border); border-radius:8px; padding:14px; overflow:auto; font-size:12px; }
    footer { margin-top:24px; font-size:13px; color:var(--muted); display:flex; gap:16px; flex-wrap:wrap; }
    a { color:var(--accent); text-decoration:none; }
  </style>
</head>
<body>
  <main>
    <h1>SnapGate</h1>
    <p class="sub">Zero-login commit-pinned agent handoff &amp; negative-invariant verifier. Catch stale branches and silent workflow/config mutations in 5 seconds.</p>
    <div class="card">
      <div class="row">
        <div>
          <label for="repo">GitHub Repo (owner/name)</label>
          <input id="repo" value="octocat/Hello-World" />
        </div>
        <div>
          <label for="base_sha">Pinned Base Commit SHA</label>
          <input id="base_sha" value="553c2077f0edc3d5dc5d17262f6aa498e69d6f8e" />
        </div>
      </div>
      <div class="row">
        <div>
          <label for="head_ref">Target Branch / Ref</label>
          <input id="head_ref" value="master" />
        </div>
        <div>
          <label for="forbidden">Forbidden Paths (comma-separated globs)</label>
          <input id="forbidden" value=".github/workflows/**, .git/hooks/**, **/.env*" />
        </div>
      </div>
      <div>
        <label for="unverified">Unverified Items (one per line — forces needs_human_approval)</label>
        <textarea id="unverified" rows="2" placeholder="e.g. Run production migration smoke test"></textarea>
      </div>
      <div class="btns">
        <button id="runBtn">Verify Live Against GitHub</button>
        <button class="secondary" id="fixStale">Load Stale Fixture (octocat/Hello-World)</button>
        <button class="secondary" id="fixClean">Load Clean Fixture (octocat/Hello-World HEAD)</button>
      </div>
    </div>
    <div class="card" id="resultCard" style="display:none;">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px;">
        <span id="verdictBadge" class="badge"></span>
        <span id="hashOut" style="font-family:monospace;font-size:12px;color:var(--muted);"></span>
      </div>
      <pre id="jsonOut"></pre>
    </div>
    <footer>
      <a href="/SKILL.md">/SKILL.md</a>
      <a href="/openapi.json">/openapi.json</a>
      <a href="/health">/health</a>
      <span>API: POST ${origin}/verify</span>
    </footer>
  </main>
  <script>
    const $ = (id) => document.getElementById(id);
    $("fixStale").onclick = () => {
      $("repo").value = "octocat/Hello-World";
      $("base_sha").value = "553c2077f0edc3d5dc5d17262f6aa498e69d6f8e";
      $("head_ref").value = "master";
      $("unverified").value = "Confirm README matches release notes";
    };
    $("fixClean").onclick = () => {
      $("repo").value = "octocat/Hello-World";
      $("base_sha").value = "7fd1a60b01f91b314f59955a4e4d4e80d8edf11d";
      $("head_ref").value = "master";
      $("unverified").value = "";
    };
    $("runBtn").onclick = async () => {
      const btn = $("runBtn");
      btn.disabled = true;
      btn.textContent = "Verifying...";
      try {
        const payload = {
          repo: $("repo").value.trim(),
          base_sha: $("base_sha").value.trim(),
          head_ref: $("head_ref").value.trim() || "HEAD",
          forbidden_paths: $("forbidden").value.split(",").map(s => s.trim()).filter(Boolean),
          unverified_items: $("unverified").value.split("\\n").map(s => s.trim()).filter(Boolean),
        };
        const res = await fetch("/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        $("resultCard").style.display = "block";
        const b = $("verdictBadge");
        b.className = "badge " + (data.verdict || "failed");
        b.textContent = data.verdict || ("HTTP " + res.status);
        $("hashOut").textContent = data.receipt_hash ? ("sha256:" + data.receipt_hash.slice(0, 16)) : "";
        $("jsonOut").textContent = JSON.stringify(data, null, 2);
      } catch (err) {
        $("resultCard").style.display = "block";
        $("verdictBadge").className = "badge failed";
        $("verdictBadge").textContent = "ERROR";
        $("jsonOut").textContent = String(err);
      } finally {
        btn.disabled = false;
        btn.textContent = "Verify Live Against GitHub";
      }
    };
  </script>
</body>
</html>`;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (request.method === "GET" && url.pathname === "/") {
      return new Response(buildHtml(url.origin), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8", ...CORS_HEADERS },
      });
    }

    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({
        ok: true,
        service: "snapgate",
        version: VERSION,
        endpoints: ["/", "/verify", "/verify/batch", "/SKILL.md", "/openapi.json", "/health"],
      });
    }

    if (request.method === "GET" && url.pathname === "/SKILL.md") {
      return new Response(buildSkillMd(url.origin), {
        status: 200,
        headers: { "Content-Type": "text/markdown; charset=utf-8", ...CORS_HEADERS },
      });
    }

    if (request.method === "GET" && url.pathname === "/openapi.json") {
      return jsonResponse(buildOpenApi(url.origin));
    }

    if (request.method === "POST" && url.pathname === "/verify/batch") {
      let rawText = "";
      try {
        rawText = await request.text();
      } catch {
        return jsonResponse({ ok: false, error: "Failed to read request body." }, 400);
      }
      if (new TextEncoder().encode(rawText).byteLength > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: `Payload exceeds ${MAX_BODY_BYTES} bytes.` }, 413);
      }
      let parsed;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
      }
      const items = Array.isArray(parsed?.items) ? parsed.items : null;
      if (!items || items.length === 0 || items.length > 10) {
        return jsonResponse({ ok: false, error: "Expected 'items' array with 1..10 verification requests." }, 400);
      }
      const rawToken = request.headers.get("X-GitHub-Token");
      const results = [];
      for (const item of items) {
        const subReq = new Request(`${url.origin}/verify`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(rawToken ? { "X-GitHub-Token": rawToken } : {}),
          },
          body: JSON.stringify(item),
        });
        const subRes = await this.fetch(subReq, env, ctx);
        const subData = await subRes.json();
        results.push({ status: subRes.status, ...subData });
      }
      const allPassed = results.every((r) => r.ok && r.verdict === "passed");
      return jsonResponse({
        ok: true,
        schema_version: "snapgate.batch.v1",
        count: results.length,
        all_passed: allPassed,
        needs_human_approval: !allPassed,
        results,
      }, 200);
    }

    if (request.method === "POST" && url.pathname === "/verify") {
      const contentLen = Number(request.headers.get("content-length") || 0);
      if (contentLen > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: `Payload exceeds ${MAX_BODY_BYTES} bytes.` }, 413);
      }

      let rawText = "";
      try {
        rawText = await request.text();
      } catch {
        return jsonResponse({ ok: false, error: "Failed to read request body." }, 400);
      }
      if (new TextEncoder().encode(rawText).byteLength > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: `Payload exceeds ${MAX_BODY_BYTES} bytes.` }, 413);
      }

      let parsed;
      try {
        parsed = JSON.parse(rawText);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
      }

      const validated = validateVerifyRequest(parsed);
      if (!validated.ok) {
        return jsonResponse({ ok: false, error: validated.error }, 400);
      }

      const req = validated.value;
      const encodedHeadRef = req.head_ref.split("/").map(encodeURIComponent).join("/");
      const ghUrl = `https://api.github.com/repos/${req.repo}/compare/${encodeURIComponent(req.base_sha)}...${encodedHeadRef}`;
      const rawToken = request.headers.get("X-GitHub-Token");
      const userToken = rawToken ? rawToken.trim() : "";
      if (userToken && /[\s\x00-\x1f\x7f]/.test(userToken)) {
        return jsonResponse({ ok: false, error: "Invalid X-GitHub-Token header." }, 400);
      }

      const ghHeaders = {
        Accept: "application/vnd.github+json",
        "User-Agent": `SnapGate/${VERSION} (+https://github.com/TheMoonlightLabs/snapgate)`,
        "X-GitHub-Api-Version": "2022-11-28",
      };
      if (userToken) {
        ghHeaders.Authorization = `Bearer ${userToken}`;
      }

      let ghRes;
      try {
        ghRes = await fetch(ghUrl, {
          headers: ghHeaders,
          cf: userToken ? undefined : { cacheTtl: 60, cacheEverything: true },
        });
      } catch {
        return jsonResponse({ ok: false, error: "Upstream GitHub API unreachable." }, 502);
      }

      if (ghRes.status === 401) {
        return jsonResponse({ ok: false, error: "GitHub API rejected X-GitHub-Token (401 Unauthorized)." }, 401);
      }
      if (ghRes.status === 404) {
        return jsonResponse({
          ok: false,
          error: `Repository '${req.repo}' or commit '${req.base_sha}' / ref '${req.head_ref}' not found on GitHub.`,
        }, 404);
      }
      if (ghRes.status === 403 || ghRes.status === 429) {
        return jsonResponse({
          ok: false,
          error: "GitHub API rate limit reached. Retry shortly or pass an optional X-GitHub-Token header.",
          github_status: ghRes.status,
        }, 429);
      }
      if (!ghRes.ok) {
        return jsonResponse({
          ok: false,
          error: `GitHub Compare API returned HTTP ${ghRes.status}.`,
        }, 502);
      }

      let compareData;
      try {
        compareData = await ghRes.json();
      } catch {
        return jsonResponse({ ok: false, error: "Upstream GitHub API returned malformed JSON." }, 502);
      }
      if (!compareData || typeof compareData !== "object" || Array.isArray(compareData)) {
        return jsonResponse({ ok: false, error: "Upstream GitHub API returned unexpected payload shape." }, 502);
      }
      const receipt = evaluateHandoff(req, compareData);
      receipt.checked_at = new Date().toISOString();
      receipt.receipt_hash = await sha256Hex(JSON.stringify({
        verdict: receipt.verdict,
        repo: receipt.repo,
        resolved_base_sha: receipt.resolved_base_sha,
        resolved_head_sha: receipt.resolved_head_sha,
        invariant_violations: receipt.invariant_violations,
        unverified_items: receipt.unverified_items,
      }));
      receipt.curl_snippet = `curl -sS -X POST ${url.origin}/verify -H "Content-Type: application/json" -d '${JSON.stringify({
        repo: req.repo,
        base_sha: req.base_sha,
        head_ref: req.head_ref,
        forbidden_paths: req.forbidden_paths,
      })}'`;

      return jsonResponse({ ok: true, ...receipt }, 200);
    }

    return jsonResponse({ ok: false, error: "Not found. See /SKILL.md or /openapi.json." }, 404);
  },
};
