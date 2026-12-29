# Verification record — Trifecta

Independent pre-publish verification, 2026-12-25 (UTC) / 2026-12-26 IST. Purpose: ground truth for every public claim. If a claim below is not marked Verified, do not post it. Re-run before launch day: `python3 -m unittest discover -s tests -v && python3 scripts/scan_public.py`

## Commands run and results

| Command | Result |
| --- | --- |
| `python3 -m unittest discover -s tests -v` | 12 tests, all pass (10 original + 2 redaction tests added in verification) |
| `python3 -m app.server` + POST each `samples/*` to `/api/scan` | See sample table below; `/api/health` ok, `/api/leaderboard` 17 rows |
| `python3 scripts/scan_public.py` | `17 rows (15 individual) · avg all 87.2 · avg individual 90.9 · trifecta 1 · unpinned individual 14/15` |
| Secret-leak probes via API (generic `--password …`, URL userinfo/token) | Leaked before fix; **no leak after fix** (see Fixes) |
| `python3 -m py_compile app/*.py scripts/scan_public.py` | OK |
| Secret-shaped string scan of repo | No real secrets; only the scanner's own detection regexes |
| Source-link check (browser fetch, 2026-12-25) | All 17 leaderboard source URLs resolve; Simon Willison lethal-trifecta URL resolves |

## Sample scores (API, verified)

| Sample | UI label | Score/Grade | Trifecta |
| --- | --- | ---: | --- |
| `samples/safe.json` | Safe config | 100/A | No |
| `samples/risky.json` | Typical dev setup | 26/F | Yes |
| `samples/lethal.json` | Lethal config | 0/F | Yes |
| `samples/risky-skill.md` | Risky SKILL.md | 34/F | Yes |
| `samples/safe-skill.md` | (not in UI) | 100/A | No |

Note the two different "typical" numbers, both correct, do not conflate: UI sample `risky.json` (filesystem at **home** + fetch + GitHub) = **26/F**. Leaderboard composite (filesystem **scoped to project** + fetch + GitHub) = **51/D**.

## Claim-by-claim evidence

| Claim (README/LAUNCH/DEMO) | Verdict | Evidence |
| --- | --- | --- |
| 15 documented individual configs, avg 90.9 | Verified after correction | Recomputed from `data/public_configs.json`; was misstated as "17 documented, avg 87" — 87.2 is the average across all 17 rows including home-dir variant + composite |
| 14 of 15 individual configs unpinned | Verified after correction | Was "16 of 17 documented"; 16/17 counts variant+composite rows |
| Filesystem home dir = 67/C | Verified | Scanner output, leaderboard row |
| Combined fs+fetch+GitHub = 51/D, trifecta complete | Verified | Scanner output; composite of documented examples, labelled as such |
| GitHub official config = 100/A | Verified | Scanner output (docker, env-referenced token) |
| Checks list (trifecta legs, shell, fs scope, write/delete, no-auth/HTTP, plaintext secrets, unpinned, wildcard, read-only-mutates, injection surface, privileged containers) | Verified | Each maps to a check in `app/scanner.py` |
| Configs never stored server-side; no probing/SSRF | Verified | No outbound fetch/socket/subprocess in `app/`; stdlib server logging disabled; 200 KB body cap. Caveat now disclosed: UI stores score/date/fingerprint (SHA-256 prefix) in browser localStorage only |
| Secrets redacted in evidence | Verified after fix | See Fixes; regression tests added |
| Author bio (Sudoviz security founding team, Adeptmind LLM eval + e-commerce search, Anakin YC S21 founding team) | Consistent with Simranjeet's résumé/LinkedIn record held by Muse | Not independently re-verified against external sources in this pass |
| "MCP server breached this month" | **Removed** | Unverified specific incident claim; replaced with generic pattern wording |
| "Most public MCP servers historically shipped without OAuth" | **Removed** | Unverified statistic; replaced with qualitative wording |
| "Several read-only modes have been shown to write" | **Softened** | Now: label ≠ enforcement, check tool list |
| MIT license | Verified | `LICENSE`, © 2026 Simranjeet Singh |
| Placeholders remaining | Only `[LIVE-URL]`, `[REPO-URL]`, `[HANDLE]` in LAUNCH.md | `[CONTACT-PLACEHOLDER]` removed from README |

## Security review of the app

- **XSS:** findings/leaderboard rendered via `esc()`; leaderboard href now restricted to `https://` (was any scheme). Score/grade are server-generated numbers/enums. Report-card SVG contains only server-generated fields.
- **SSRF:** none — scanner never fetches URLs in pasted input; frontend fetches only same-origin `/api/*`.
- **Secret redaction:** fixed (below).
- **Path traversal:** FastAPI `/api/samples/{name}` could read any file under repo root via `../`; fixed to samples dir only. Stdlib server already used basename.
- **Storage/logging:** no server-side storage; request logging disabled in stdlib server. FastAPI/uvicorn access logs (method/path/status) exist if deployed that way — bodies are not logged by default.
- **Input limits:** 200 KB cap both servers.

## Fixes made during verification

1. `_redact()` now redacts generic credential assignments (`--password X`, `token=X`, `"api_key": "X"`), URL userinfo, and secret query params — previously a generic password in a shell arg appeared verbatim in finding evidence.
2. FastAPI sample endpoint restricted to `samples/` directory.
3. Leaderboard link scheme guard (`https://` only).
4. Leaderboard/README/LAUNCH/DEMO claim framing corrected (15 individual + variant + composite; 90.9 individual avg; 14/15 unpinned); `scripts/scan_public.py` regenerates the corrected framing.
5. Removed/softened unverified breach, OAuth-statistic, and read-only claims.
6. Removed `[CONTACT-PLACEHOLDER]`; disclosed localStorage fingerprint in README.
7. Added 2 redaction regression tests (12 total, passing).

## Known limitations

- Static, keyword/signal-based analysis: false positives/negatives possible; README states this.
- Leaderboard configs are minimal documented examples as stored in `data/public_configs.json`, not live server audits; archived reference servers included and labelled.
- `checks_run` is a signal-count heuristic (12/server + injection patterns), not a count of distinct test cases.
- FastAPI path not runtime-tested in this pass (stdlib server was); code reviewed and compiles.
- Author bio and GitHub/LinkedIn handles taken from Simranjeet's own records, not external verification.

## Verdict

**GO for publish** after filling `[LIVE-URL]`/`[REPO-URL]`/`[HANDLE]` and re-running the two commands at the top on launch day.

## GitHub Action verification (2026-12-26 IST)

Added `action.yml` (composite), `app/cli.py`, `.github/workflows/ci.yml`, `.github/workflows/trifecta.yml` (dogfood), `tests/test_cli.py` (9 tests). CLI reuses `app.scanner.scan`; no duplicated logic. Inputs are passed to the shell via env vars, not string interpolation, to avoid script injection.

| Check | Result |
| --- | --- |
| `python3 -m unittest discover -s tests -v` | 21 tests, all pass (12 prior + 9 CLI) |
| CLI safe sample, `--min-score 80 --fail-on-trifecta` | 100/A, exit 0 |
| CLI typical sample (`risky.json`), same flags | 26/F, trifecta complete, exit 1 |
| CLI lethal sample, same flags | 0/F, trifecta complete, exit 1 |
| CLI lethal, no thresholds | exit 0 (report only) |
| CLI missing file | exit 2, clear error |
| `--format json` / `markdown` / `sarif` | JSON parses, `pass` flag correct; markdown table renders; SARIF 2.1.0 parses, 10 results on lethal sample |
| `action.yml` + both workflows | YAML parses (PyYAML) |
| Composite steps simulated locally (same env/args as action.yml, `GITHUB_OUTPUT` + `GITHUB_STEP_SUMMARY` set) | Exit 0 on safe sample; outputs `score=100 grade=A trifecta-complete=false`; markdown summary written |
| Auto-discovery | Finds `.cursor/mcp.json` in a temp workspace (test) |
| Annotations | `::error file=...,line=...` emitted; line is best-effort evidence match |

Limitations: the action has now run on GitHub itself, from the published tag: a workflow using `uses: sjsingh101/trifecta@v1.1.0` scanned `samples/safe.json` (100/100, grade A, pass) and `samples/risky.json` (26/100, grade F, lethal trifecta complete, fail-on-trifecta off) on 2026-12-29 IST; the dogfood workflow here still uses `uses: ./`. The CI snippet in the README and on the site pins `sjsingh101/trifecta@v1.1.0`, which is the current code; the older `v1` and `v1.0.0` tags are still in place for anyone who pinned them earlier. Annotation line numbers are best-effort (evidence token match), not parser-exact. Test-count claims in LINKEDIN.md updated 12/12 to 21/21.

## Pages site + issue scan verification (2026-12-26 IST)

Added: `docs/` GitHub Pages site (client-side scanner), `docs/scanner.js` (full JS port of `app/scanner.py`), `docs/app.js`, `docs/style.css`, `docs/leaderboard.json` (trimmed from `data/leaderboard.json`), `.github/workflows/pages.yml`, `.github/workflows/scan-request.yml`, `.github/ISSUE_TEMPLATE/scan.md`, `scripts/scan_issue.py`, `tests/test_js_parity.py`, `tests/test_scan_issue.py`. CI now installs Node so parity tests run there; CI/dogfood workflows gained `permissions: contents: read`.

Architecture: repo is both angles. Pages serves `docs/` at https://sjsingh101.github.io/trifecta/ (planned URL; needs repo + Settings > Pages > Source: GitHub Actions, then first deploy). Scanner runs entirely in the browser; no backend, no upload. Issue flow: issue titled `[scan] ...` or `/trifecta` comment with a config in a code block triggers `scan-request.yml`, which comments the report and labels `trifecta-pass`/`trifecta-fail` (+ `trifecta-complete` when applicable). Pass = score >= 80 and no complete trifecta.

Security decisions:

- Pages: CSP meta (`default-src 'none'`, script/style/connect `'self'` only), no external scripts/fonts/trackers, rendering via `textContent`/`createElement` only (grep: no `innerHTML`/`eval`), leaderboard links allowlisted to `https://github.com/`, report-card SVG values XML-escaped. Pasted configs never leave the browser and are not stored.
- Issue scan: issue/comment text via env vars, never shell interpolation; first fenced code block only, 64 KB body / 32 KB config caps; static analysis only, config commands never executed or contacted; permissions `contents: read` + `issues: write`; concurrency one run per issue; 5-minute timeout; bot comments cannot retrigger (requires `/trifecta` prefix + non-bot sender); labels validated against an allowlist in shell before `gh` calls. No `pull_request_target`, no untrusted checkout; fork PRs use the Action in their own CI (documented in README).
- Comment injection: scanner redacts secrets in evidence; `scan_issue.py` additionally escapes markdown/HTML, pipes, backticks, and splits `@mentions` with a zero-width space in every user-controlled string.
- Actions pinned to major tags (`checkout@v4`, `setup-python@v5`, `setup-node@v4`, `configure-pages@v5`, `upload-pages-artifact@v3`, `deploy-pages@v4`), consistent with existing workflows. Full SHA pinning recommended at publish (e.g. via Dependabot); SHAs were not invented here because they could not be verified offline.

| Check | Result |
| --- | --- |
| `python3 -m unittest discover -s tests` | 35 tests, all pass (34 prior + 1 docs UI scan-button regression) |
| JS/Python parity | Score, grade, trifecta, legs, finding (id, severity, server) multiset identical on 5 samples + all 17 leaderboard configs + 3 adversarial configs (secret, http token URL, read-only-mutates). Headline: safe 100, typical 26, lethal 0, risky skill 34, combined 51 |
| Issue extraction, malicious inputs | Shell metachars inert (simulated workflow step: `/tmp/pwned` not created); secret + password absent from comment, `[REDACTED]` present; markdown/@mention/HTML injection neutralised, table rows intact; oversized config and huge body rejected without crash; no-fence gets instructions comment |
| Workflow/action YAML | All parse (PyYAML); permissions minimal as above |
| `node --check docs/scanner.js docs/app.js` | OK |
| Pages files served locally | `/`, scanner.js, app.js, style.css, leaderboard.json all HTTP 200 |
| Leaderboard reproduction | `scripts/scan_public.py` unchanged output |
| Launch copy | Post ~173 words, article ~531, no background line; test-count claims updated to 35/35; planned repo/Pages URLs filled in |

Limitations: Pages deploy and issue-scan workflow have not run on GitHub yet; that happens after publish (repo creation, Pages source setting, `v1` tag for the Action). JS parity covers score/grade/ legs/findings; evidence strings may differ in JSON spacing from Python. The browser report has no SHA fingerprint (Python-only). Issue-scan abuse control relies on GitHub rate limits plus the caps above; a determined spammer can still open many issues, each costing one short workflow run.

## Official servers scan verification (2026-12-26 IST)

Source: https://mcpservers.org/official. The directory listed 1,359 official servers when the scan started and 1,364 when it finished; it grew during the scan. All 46 listing pages were covered and all 1,364 detail pages were extracted, sequentially, with backoff on HTTP 429 responses. Extraction data: `data/official-scan/full-page-01.json` to `full-page-46.json` (45 pages of 30 listings plus a final page of 14 = 1,364 entries, 1,364 unique detail URLs). Final state recorded in `data/official-scan/progress.json`.

Configs scanned: 1,009 of 1,364 listings — 511 from the first documented `mcpServers` JSON block, 493 from a documented remote URL where no such JSON block was present, 5 from another documented config. 355 listings had no extractable config on their detail page and were not config-scanned. Claim wording: all 1,364 listings checked, 1,009 documented configs scanned. Not "1,364 configs scanned".

Original results: average 80.4/100, median 77, grades 218 A / 56 B / 714 C / 19 D / 2 F, worst Cloudinary 2/F, TechFabric 47/F. Worst ~20 then verified against vendor docs/GitHub (OUTREACH.md): mostly false positives. OAuth discovery invisible in config text, intentionally public read-only servers, stacked no-auth across multi-server configs, loopback plain HTTP, placeholder secrets, retrieval matching eval, example matching exa, remote endpoint auto-counted as untrusted content. Scanner fixed in Python and JS with regression tests (62/62). Intermediate re-scored results (superseded by full verification below): average 92.9/100, median 92, grades 987 A / 15 B / 7 C, no visible auth 679/1,009 (67.3%), unpinned 180/1,009 (17.8%), trifecta complete 1/1,009, two legs 12/1,009. Do not post original or intermediate numbers.

Caveats: config text only — remote OAuth auth is invisible in config text, so no-auth means not visible, not absent; this caveat must travel with the no-visible-auth number everywhere it is posted. Keyword-based leg detection can misfire on names. Multi-server documented configs are scored as one session.

Bug found and fixed during this scan: the scanner did not recognise `serverUrl`/`httpUrl` config keys, so a remote config using `serverUrl` scored 100/A with no findings. Fixed in `app/scanner.py` and `docs/scanner.js`, regression test added. Manual check: extracted configs inspected against detail-page notes; placeholders only, no real secrets in `data/official-scan/`.

## Runner detection fix (2026-12-26 IST)

User-found bug: combined filesystem+fetch+GitHub config scored 51/D with `npx -y @modelcontextprotocol/server-filesystem`, but 59 with `npm -y ...` because the unpinned-npx finding (-8, medium) disappeared. `npm -y <package>` is not a valid package runner (npx / npm exec is), so the scanner was rewarding a typo.

Fix in `app/scanner.py` and `docs/scanner.js` (parity): tokenised runner parsing detects unpinned auto-install via `npx`, `npm exec`/`npm x`, `pnpm dlx`, `yarn dlx`, `bunx`/`bun x`, `uvx`, and `pipx run`; exact pins (`pkg@1.2.3`, `@scope/pkg@1.2.3`, `pkg==1.2.3`) and `npx --no-install` are not flagged, ranges/`@latest` are. Invalid runner use (`npm -y <package>`, `npm <scope/package>`) gets an `invalid-runner` medium finding (-8) with evidence and remediation to use a real runner with a pinned version.

| Check | Result |
| --- | --- |
| Combined config, filesystem via `npx` | 51/D before and after |
| Combined config, filesystem via `npm` typo | 59 before, 51/D after (`invalid-runner` on filesystem) |
| `npm exec --yes -- @scope/pkg`, `pnpm dlx`, `yarn dlx`, `bunx`, `pipx run` unpinned | Each flagged, 92/A single-server |
| Pinned `npx -y pkg@1.2.3` and other pinned runners | Not flagged |
| `python3 -m unittest discover -s tests` | 38 tests, all pass (35 prior + 3 runner regressions; JS parity cases added for npm typo, npm exec, pinned npx, dlx/bunx/pipx) |
| Leaderboard reproduction | Unchanged: 17 rows (15 individual), avg individual 90.9, combined 51/D, unpinned individual 14/15 |


## Full remaining-results verification (2026-12-27 IST)

Scope, exact coverage: all 22 non-A configs and all 12 two-leg
configs and the 1 trifecta-complete config from the intermediate
scan were manually checked (23 unique servers, 42 findings);
all 180 unpinned configs were categorised programmatically and
36 vendors web-checked; no-visible-auth was checked on a
reproducible stratified random sample of 66 (seed 20261227,
method x name-initial strata) plus a census of all 11 sub-92
no-auth rows. This is not manual verification of all 1,009.

Findings: 6 of 7 intermediate C grades were scanner artifacts.
Iris shell-exec was `iris-eval` matching `eval`; secret-path
2/2 false positives (`.aws` in a package name, `.env` in a
hostname); env-secret-inline 3/3 placeholder instructions;
wildcard 1/2 false positive (`WP_USER: admin`); broad-path
`--repos .` was cwd, not root; WhatsApp Agent trifecta-complete
was manufactured by remote-endpoint-as-exfiltration plus the
word "Inbox" (vendor is read-only, human-gated drafts, OAuth).
Unpinned: 180 configs / 183 findings, 0 parser false positives
in the 36-vendor sample; ~72% real current unpinned, ~24%
superseded by hosted/native alternatives, ~3% installer pins
(Iris); 28 findings are the shared `mcp-remote` bridge.
Scanner also missed docker/go/deno/second-package unpinned
installs. No-auth sample: OAuth 49/66 (74.2%), public/read-only
13/66 (19.7%), API key omitted 4/66 (6.1%), unclear 0, real
concern 0. OAuth+public 93.9% (Wilson 95% CI 85.4-97.6%);
unclear 0/66 (CI 0-5.5%), so sampling bounds but cannot prove
zero. Config-text auth false positives were 3/679 (0.44%):
auth objects and second-server headers the scanner missed.

Fixes, Python + JS parity, 62/62 tests including parity over
all 1,009 official configs: substring boundaries, placeholder
lexicon, structured auth detection, mcp-remote args parsing,
secret-in-URL parameter names, docker/go/deno/uv unpinned,
unpinned aggregation, remote endpoint no longer an exfiltration
leg, distinct-evidence legs, redaction of leg evidence.

Final results (`python3 scripts/scan_official.py`): average
93.0/100, median 92, grades 994 A / 12 B / 3 C / 0 D / 0 F,
no visible auth 686/1,009 (68.0%), unpinned 190/1,009 (18.8%),
trifecta complete 0, two legs 0 under distinct-evidence keyword
rules. Leg counts are config-text keyword observations, not
capability audits. Lowest: Terminal MCP 75/C (intentional
shell), AppleScript BB 77/C, IBM Instana 77/C. Public 15-config
set re-scored: average 91.5, 15/15 unpinned (GitHub official
config uses an unpinned Docker image), combined 51/D unchanged.
