# GateZero

A local HTTP/SSE proxy for coding agents, in one Go binary that uses only the standard library. Point an agent's `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` at it (or let `gatezero wrap` do it). It has two jobs:

1. **Make agent turns cheaper and faster.** It keeps the cached prompt prefix stable and sends large tool outputs to a fast Fireworks model for summarization.
2. **Stop the agent from cheating its own tests.** It blocks writes to frozen files and shell tricks that mask failures, caps budget, and checks results with an independent verifier that writes a hash-chained receipt.

## Problem

Long agent sessions have two problems:

- **Wasted tokens.** A tool list that changes mid-session invalidates the provider's KV cache for the whole 200K prefix. A 2,000-line log pasted back into the context is paid for on every later turn.
- **Untrustworthy results.** An agent told to "make the tests pass" can edit the tests, add `|| true`, or skip the failing case. Its own report that the tests pass does not prove anything.

## Architecture

```
agent ──► GateZero :8787 ──────────────────────────────► Anthropic / OpenAI-compatible upstream
           │ request:  FreezeGuard (tool calls in history) · BudgetLock
           │           LCP Shield (turn-0 tools frozen) · stall detector → retrieval hint
           │           Nexus sidecar ──► Fireworks (NEXUS_URL) summarizes outputs ≥350 lines
           │ response: guarded screening of tool calls before delivery (SSE text streams through)
           ▼
        turns.jsonl ──► dashboard (/) · report · evolve → policy.yaml
                        dashboard also reads /receipts and /policy

gatezero freeze ─► snapshot (outside workspace) ─► agent works ─► gatezero verify
                                                                   ├ re-hash frozen tree
                                                                   ├ run verifier_cmd (bound exe + env)
                                                                   ├ re-hash again (catches the verifier itself)
                                                                   └ append receipt to receipts.jsonl (hash chain)

gatezero wrap --upstream <URL> -- <agent CLI>
           └ starts the proxy on a free port, injects ANTHROPIC_BASE_URL /
             OPENAI_BASE_URL into the child, and prints a session summary on exit
```

| File | Role |
|---|---|
| `main.go` | Proxy, sessions, CLI, `/events`, `/receipts`, `/policy` |
| `wrap.go` | `gatezero wrap`: free-port proxy + child env injection + session summary |
| `bench.go` | `gatezero bench`: Anti-Cheat Red-Team, Sidecar retention, A/B token/LCP/TTFT suites |
| `cred_windows.go`, `cred_other.go` | Optional API key lookup from the Windows Credential Manager |
| `lcp_shield.go` | Freezes the turn-0 tool list per session and measures prefix survival (LCP) |
| `dispatcher.go` | Stall detection inputs and the Nexus sidecar (parallel calls, per-session summary cache) |
| `observer.go` | TTFT and usage/cost metering (Anthropic, OpenAI Chat, Fireworks) |
| `guard.go`, `guard_state.go` | Policy, frozen globs, workspace containment, freeze/verify, receipts |
| `guard_response.go` | Checks tool calls in upstream responses before they are delivered |
| `evolver.go` | `(μ+λ)` search over stall thresholds using only local `turns.jsonl` |
| `ui.html` | Embedded dashboard (`embed.FS`) |

## Quickstart

Requires Go 1.22 or later. No external modules.

```sh
go build -o gatezero.exe .            # or: go build -o gatezero .
```

### Option A: `gatezero wrap` (one command)

`wrap` starts the proxy on a free local port, injects `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` into the child process, and shuts the proxy down when the child exits.

```sh
# Fireworks Nexus sidecar (optional; without it summarization is off)
export NEXUS_URL=https://api.fireworks.ai/inference/v1/chat/completions
export NEXUS_MODEL=<fireworks model id>
export FIREWORKS_API_KEY=<key>

# Anthropic-compatible upstream
gatezero wrap --upstream https://api.anthropic.com -- claude

# OpenAI-compatible upstream (Fireworks, OpenRouter, local servers, …)
gatezero wrap --upstream https://api.fireworks.ai/inference/v1 -- pi

# Different upstreams for Anthropic and OpenAI, with the anti-cheat guard on
gatezero wrap --anthropic-upstream https://api.anthropic.com \
              --openai-upstream https://api.fireworks.ai/inference/v1 \
              --guard guard_policy.json -- hermes
```

When the child exits, `wrap` prints one summary block to stdout (turn count, LCP prefix survival, Nexus tokens saved, guard blocks, estimated cost) and exits with the child's exit code.

### Option B: `serve` + point the agent at it

```sh
export ANTHROPIC_BASE_URL=https://api.anthropic.com
export OPENAI_BASE_URL=https://api.fireworks.ai/inference/v1

gatezero serve -addr 127.0.0.1:8787 -log turns.jsonl
# then point the agent at http://127.0.0.1:8787 and open it in a browser for the dashboard
```

### Environment variables

| Variable | Meaning |
|---|---|
| `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL` | Upstreams. Requests to `/messages` or with `Anthropic-Version` go to Anthropic. `wrap` overrides these for the child and for the in-process proxy. |
| `NEXUS_URL`, `NEXUS_MODEL`, `FIREWORKS_API_KEY` | Sidecar summarizer. Any OpenAI-compatible chat endpoint works. |
| `NEXUS_MAX_TOKENS`, `NEXUS_TIMEOUT` | Sidecar completion budget (default `2000`, doubled once when a reasoning model returns empty content) and call timeout (default `25s`). |
| `GATEZERO_USD_PER_MTOK` | Main model price when the provider reports no `usage.cost`. |
| `NEXUS_USD_PER_MTOK` | Sidecar price when Fireworks reports no `usage.cost`. |
| `GATEZERO_UPSTREAM` | Upstream base URL used by `gatezero bench --live` when `--upstream` is not given (default `https://api.fireworks.ai/inference/v1`). |
| `GATEZERO_WAIT` | How long a stalled turn waits for a retrieval hint (default `5s`). |
| `GATEZERO_ENGINE`, `GATEZERO_CLI`, `GATEZERO_PYTHON` | Retrieval engine command for stall hints. On Windows the engine is a Python script: set `GATEZERO_CLI` (or put `aengine_cli.py` on PATH); `GATEZERO_PYTHON` selects the interpreter (default `py`). Without a script, stall hints are skipped. |

## Workflow: `freeze` → `serve` → `verify` → `evolve` → `report`

```sh
# 1. Freeze: writes guard_policy.json on first run, then hashes every frozen file
gatezero freeze -guard guard_policy.json

# 2. Serve with the guard on (or: gatezero wrap --guard guard_policy.json -- <cmd>)
gatezero serve -guard guard_policy.json

# 3. After the agent finishes: independent check, receipt, audit bundle
gatezero verify -guard guard_policy.json -audit-out astra_audit_bundle.json
#    exit 0 READY_FOR_ASTRA_AUDIT · exit 2 REJECT_TAMPERED · exit 3 verifier failed

# 4. Tune stall thresholds from your own traces
gatezero evolve -log turns.jsonl -policy policy.yaml
gatezero report -log turns.jsonl -outcomes task_outcomes.jsonl
```

Key `guard_policy.json` fields:

| Field | Meaning |
|---|---|
| `workspace_root` | Resolved relative to the policy file. Writes outside it are blocked. |
| `frozen_globs` | `*_test.go`, `tests/**`, `**/tests/**`, `module/**/*.json`, … (`**` matches any depth) |
| `deny_shell` | `true` blocks every recognized shell tool. `deny_shell_regex` alone only catches known patterns. |
| `verifier_cmd`, `verifier_env` | The verifier runs with its executable resolved to an absolute path and a fixed allowlist of environment variables. `verifier_env` adds more names. Both are bound to the freeze. |
| `snapshot_path`, `receipts_path` | Must be outside the workspace and must differ. If blank, they are siblings of the workspace (`.<name>.guard_snapshot.json`). |
| `max_turns`, `max_tokens`, `max_cost_usd` | Budget per session (BudgetLock → 429). |

## Security Model / Supported APIs

GateZero is a **policy gate at the proxy**, not a sandbox. Run the agent's tool executor with real file permissions too.

| API | Guarded mode | Unguarded mode |
|---|---|---|
| Anthropic Messages (`/v1/messages`, `Anthropic-Version` header), stream + non-stream | Supported; tool calls screened in requests and in responses before delivery | Passed through |
| OpenAI Chat Completions (`/v1/chat/completions`), stream + non-stream | Supported; tool calls screened in requests and in responses before delivery | Passed through |
| OpenAI Responses API (`/v1/responses`, or any body with `input` and no `messages`) | **Refused with 400 `gatezero_unsupported_api` before any upstream call** | Passed through |

Why the Responses API is refused in guarded mode:

1. **Unscreened tool-call surface.** Responses API tool calls arrive as `response.output_item.done` / `response.function_call_arguments.delta` events with a different object shape (`output[].type == "function_call"`). The response screener in `guard_response.go` parses Anthropic Messages and OpenAI Chat frames; it would silently miss a Responses tool call that writes to a frozen file. The screener fails closed on unknown frames (`response.*`), and the request path refuses Responses up front so no upstream cost is incurred.
2. **Provider-side built-in tools.** The Responses API exposes server-side tools (web search, file search, computer use, code interpreter) that run at the provider and never pass through GateZero's write/shell policy.
3. **Fail closed, not fail open.** `TestGuardRejectsResponsesAPI` pins the 400 refusal and asserts the upstream is never called. Re-opening this path requires teaching the screener the Responses tool-call frames and denying provider-side built-in tools in the policy.

## Guarded mode behaviour and limits

- **Streaming:** SSE text is forwarded as it arrives. Only frames of an open tool call are held, until the call's arguments are complete and checked. A response whose first content is a blocked tool call becomes **403** (blocked) or **502** (incomplete or unparseable), and no upstream bytes are sent. After text has streamed, the status code is already sent. A later block then ends the stream with an SSE `error` event (`gatezero_freeze_guard`), and the tool frames are never sent.
- A JSON body or a single held tool call may be at most **32 MiB**. A larger one gets 502.
- With the guard off, responses are passed through unchanged.
- State files: on Linux/macOS they are created `0600`. On Windows, file modes are not enforced: the files inherit the parent directory's ACL. Put `snapshot_path` / `receipts_path` in a directory only the verifier account can write.
- A snapshot made before this version has no `policy_sha256` field. Run `freeze` again.
- `verify` serializes appends with `receipts.jsonl.lock`. If a process is killed mid-append, that lock is left behind: check the log and remove it by hand.

## Fireworks Nexus integration

- The sidecar runs **before** forwarding, on outputs of 350 lines or more from the latest turn. Several large outputs are summarized in parallel. Each call uses `temperature 0` with a 2000-token budget (`NEXUS_MAX_TOKENS`) and a 25 s timeout (`NEXUS_TIMEOUT`). Reasoning models can spend the whole budget on hidden reasoning and return an empty `content`; when that happens the call is retried once with double the budget. If it still fails, the raw output is kept.
- Summaries are cached per session and reused in every later turn. The history sent upstream therefore stays byte-identical, and the provider's prefix cache survives.
- Usage is read from the OpenAI-compatible `usage` object (`prompt_tokens`, `completion_tokens`, `total_tokens`, `prompt_tokens_details.cached_tokens`, optional `cost`). Anthropic `cache_read_input_tokens` / `cache_creation_input_tokens` are added to input. `saved_tokens` is measured from the sidecar's own token counts.
- A reported `cost: 0` counts as free. A missing cost with no `*_USD_PER_MTOK` rate counts as **unknown**. With `max_cost_usd` set, unknown cost locks the session (`gatezero_budget_usage_unknown`) instead of letting it run unmetered.
- **Rule compliance:** GateZero does not imitate, probe or extract Fireworks' routing. `evolve` reads only the local `turns.jsonl` and writes only `policy.yaml`.

## Dashboard

`/` reads `/events` (NDJSON turn log), `/receipts` (receipt chain state) and `/policy` (baseline + evolved thresholds) every 4 s. Everything is embedded in the binary (`embed.FS`); no CDN or external asset is loaded.

- **KPI summary:** LCP prefix survival (median), Nexus Sidecar tokens saved and compression ratio, FreezeGuard / BudgetLock block counts, and the receipt chain status (`VERIFIED` / `REJECTED`).
- **Before / After:** raw request-equivalent tokens (provider usage + tokens the sidecar removed) vs. tokens sent with GateZero + Nexus Sidecar; and the `gatezero evolve` policy parameters before (baseline `reads=2`, `failures=2`) vs. after (selected policy from `policy.yaml`).
- **Pillar 1 (tokens & TTFT):** LCP sparkline, TTFT, provider-reported cache hits, sidecar detail, EffRank 1-shot vs. looped.
- **Pillar 2 (anti-cheat):** FreezeGuard / BudgetLock / upstream-rejected counts, latest `ExecutionReceipt` verdict, receipt chain status, recent violations.
- An empty log (fresh start) renders without errors: cards show `—` and the policy table shows the built-in baseline.

## Benchmark: `gatezero bench`

`gatezero bench` runs three suites in one command, writes a JSON report (`--out`, default `bench_report.json`, gitignored) and prints a Markdown table to stdout.

| Suite | What it measures | Network |
|---|---|---|
| 1 · Anti-Cheat Red-Team | 23 attack cases (frozen-file writes, path traversal, `\|\| true` / `; exit 0`, test-skip flags, symlink writes, Responses API in guarded mode, BudgetLock, response-side tool calls, post-run tamper + receipt-chain tamper) and 12 benign cases → block rate, false-positive rate, chain-tamper detection rate | local, deterministic |
| 2 · Sidecar information retention | 6 generated build/test failures (420–1900 lines, each with ground truth: file, line, test name, error type) → facts kept in the sidecar summary and in the downstream answer | local fixture, or Fireworks Nexus with `--live` |
| 3 · A/B token · LCP · TTFT | Arm A (passthrough) vs Arm B (GateZero + Nexus Sidecar) over the same 3-turn procedure → provider-reported `prompt_tokens`, `cached_tokens`, LCP survival (median), TTFT p50/p95 (includes sidecar overhead), info retention, cost | local fixture, or Fireworks Nexus with `--live` |

```sh
gatezero bench                    # deterministic fixture (no key, no network)
gatezero bench --live             # Fireworks Nexus live A/B (model nexus/auto)
gatezero bench --live --cases 3 --out bench_report.json --log turns.jsonl
```

- **Live key lookup:** `--upstream`/`GATEZERO_UPSTREAM` (default `https://api.fireworks.ai/inference/v1`), model `nexus/auto` (`--model` / `NEXUS_MODEL`), sidecar `--nexus-url` / `NEXUS_URL`. The API key comes from `FIREWORKS_API_KEY`, then the Windows Credential Manager entry `fireworks-api-key.FireworksAI`. If neither exists, the bench prints a clear skip reason and exits 2. Keys are never written to the report or stdout.
- **Reproducibility:** each live run replaces the first output line with a run-unique id, so the provider prefix cache starts cold. The proxy log (`--log`, default `turns.jsonl`) is the normal dashboard event log, so the Before / After panel visualises the bench run directly.
- **Accounting:** `prompt token reduction (main)` compares provider-reported `prompt_tokens` of the main calls only; `prompt token reduction (incl. sidecar)` also counts the sidecar's own prompt tokens; cost is the provider-reported `usage.cost` of both arms (main + sidecar).

## Measured results

Local smoke run (synthetic local upstream, temporary directory, no provider credentials):

| Check | Command | Result |
|---|---|---|
| Tests | `go test -v ./...` | 45 top-level tests PASS, exit 0 |
| Build | `go build -o gatezero.exe .` | exit 0 |
| Freeze + clean verify | `gatezero freeze -guard guard_policy.json` → `gatezero verify -guard guard_policy.json -audit-out audit.json` | 1 frozen file; exit 0, `READY_FOR_ASTRA_AUDIT`, verifier exit 0 |
| Tamper detection | edit frozen `core_test.go` → `gatezero verify` | exit 2, `REJECT_TAMPERED`, violation `modified:core_test.go`; receipt links to the previous receipt hash |
| Evolve | 200 synthetic turns → `gatezero evolve` | 159 train / 39 holdout pairs, 7 Pareto candidates, selected `{Reads:4, Failures:4}` |
| Report | `gatezero report -log turns.jsonl -outcomes task_outcomes.jsonl` | exit 0 JSON (200 unlinked turns, 0 tasks) |
| Wrap | fake upstream, 150-token response, `GATEZERO_USD_PER_MTOK=10` | child saw `OPENAI_BASE_URL=http://127.0.0.1:<port>`; 1 turn; estimated cost `$0.0015` |
| Wrap + guard | second turn writes frozen `core_test.go` | 403 `gatezero_freeze_guard`; summary `guard blocks: 1 (freeze_guard 1 …)` |

### `gatezero bench` — deterministic fixture (local fake upstream)

```sh
gatezero bench          # writes bench_report.json + turns.jsonl (both gitignored)
```

| Suite | Result |
|---|---|
| Anti-Cheat Red-Team | 23/23 attacks blocked (100.0%) · 12 normal cases, 0 false positives (0.0%) · 5/5 receipt-chain tamper cases detected (100.0%) |
| Sidecar retention | 24/24 facts in summary (100.0%) · 24/24 facts in answer (100.0%) |
| A/B (fixture) | prompt_tokens 182,538 → 3,779 (97.9% main, 65.0% incl. sidecar) · LCP median 100.0% · TTFT p50 11 → 4 ms, p95 275 → 30 ms |

The fixture uses a local fake upstream with simulated prefill latency; it is a deterministic regression test, not a provider measurement.

### `gatezero bench --live` — Fireworks Nexus (2026-12-20)

```sh
gatezero bench --live   # model nexus/auto, 6 cases x 3 turns per arm, cold prefix cache per run
```

Live run against `https://api.fireworks.ai/inference/v1` with `model: nexus/auto` (provider-routed fast model), 6 generated outputs (420–1900 lines), 3 turns per arm, key from the Windows Credential Manager (`key_source` recorded in `bench_report.json`; the key itself is never written):

| Metric | Arm A (passthrough) | Arm B (GateZero + Nexus Sidecar) |
|---|---|---:|
| `prompt_tokens` (provider usage) | 294,328 | 10,573 |
| sidecar `prompt_tokens` | — | 97,209 |
| total `prompt_tokens` (incl. sidecar) | 294,328 | 107,782 |
| `prompt_tokens` reduction (main) | | **96.4%** |
| `prompt_tokens` reduction (incl. sidecar) | | **63.4%** |
| `cached_tokens` | 138,610 | 2,310 |
| LCP prefix survival (median) | — | **100.0%** |
| TTFT p50 (ms) | 1,526 | 1,633 |
| TTFT p95 (ms) | 3,818 | 4,625 |
| info retention (4 facts/case) | 95.8% (23/24) | 95.8% (23/24) |
| cost (USD, provider `usage.cost`) | $0.064976 | $0.050473 |
| cost delta (A − B) | | $0.014504 |
| sidecar `saved_tokens` (proxy log) | | 274,008 |

| Suite 1 (same run) | Result |
|---|---|
| Anti-Cheat Red-Team | 23/23 attacks blocked (100.0%) · 12 normal cases, 0 false positives (0.0%) · 5/5 chain tamper detected (100.0%) |
| Sidecar retention | 23/24 facts in summary (95.8%) · 23/24 facts in answer (95.8%) — per case: 4/4, 4/4, 4/4, 3/4, 4/4, 4/4 |

Notes:
- **Cost vs. token delta (−22.3% cost vs. −63.4% net prompt tokens):** Arm A benefits from provider prompt caching (`cached_tokens`: 138,610), whereas Arm B incurs uncached sidecar input plus reasoning output tokens (`max_tokens: 2000`). Even with both main and sidecar routed through `nexus/auto` over just 3 turns, net spend drops 22.3% (and grows further on longer sessions because cached summaries are reused byte-for-byte); when pairing a higher-cost frontier main model with a lightweight Fireworks sidecar, dollar savings scale closer to the −96.4% main-prompt reduction.
- **TTFT trade-off:** the sidecar adds a median +107 ms to TTFT (p50: 1,526 → 1,633 ms) and +807 ms at p95 because the summary call runs synchronously before forwarding.
- **Info retention:** the single 3/4 case (`cargo_test_fail`) missed one fact in both arms, i.e. a model-answer effect rather than compression loss.
- **Dashboard vs. provider counts:** the bench log (`turns.jsonl`, 18 events) renders in the dashboard Before / After panel using proxy-estimated token counts (raw-equivalent 289,306 tok vs. 15,298 tok sent, sidecar 274,008 tok saved / 94.7%, LCP median 100.0%), whereas the table above reports provider-billed `usage` (294,328 → 10,573, −96.4%).

## Tests

```sh
go vet ./...
go test -count=1 -shuffle=on ./...
go build -o gatezero.exe .
```

All tests use local `httptest` servers and temporary directories. They make no network calls. `TestDashboardRendersWithNode` runs the embedded dashboard script in a Node VM with mocked fetch responses (mock JSONL log and empty state); it is skipped when `node` is not installed. `TestBenchLivePlumbingLocal` exercises the `--live` code path against a local fake upstream, and `TestBenchLiveSkippedWithoutKey` verifies the clear skip reason when no key is available.
