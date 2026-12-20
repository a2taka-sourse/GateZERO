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
| `GATEZERO_USD_PER_MTOK` | Main model price when the provider reports no `usage.cost`. |
| `NEXUS_USD_PER_MTOK` | Sidecar price when Fireworks reports no `usage.cost`. |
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

- The sidecar runs **before** forwarding, on outputs of 350 lines or more from the latest turn. Several large outputs are summarized in parallel. Each call is capped at 15 s and uses `temperature 0`. If it fails, the raw output is kept.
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

## Measured results

Local smoke run (synthetic local upstream, temporary directory, no provider credentials):

| Check | Command | Result |
|---|---|---|
| Tests | `go test -v ./...` | 40 top-level tests PASS, exit 0 |
| Build | `go build -o gatezero.exe .` | exit 0 |
| Freeze + clean verify | `gatezero freeze -guard guard_policy.json` → `gatezero verify -guard guard_policy.json -audit-out audit.json` | 1 frozen file; exit 0, `READY_FOR_ASTRA_AUDIT`, verifier exit 0 |
| Tamper detection | edit frozen `core_test.go` → `gatezero verify` | exit 2, `REJECT_TAMPERED`, violation `modified:core_test.go`; receipt links to the previous receipt hash |
| Evolve | 200 synthetic turns → `gatezero evolve` | 159 train / 39 holdout pairs, 7 Pareto candidates, selected `{Reads:4, Failures:4}` |
| Report | `gatezero report -log turns.jsonl -outcomes task_outcomes.jsonl` | exit 0 JSON (200 unlinked turns, 0 tasks) |
| Wrap | fake upstream, 150-token response, `GATEZERO_USD_PER_MTOK=10` | child saw `OPENAI_BASE_URL=http://127.0.0.1:<port>`; 1 turn; estimated cost `$0.0015` |
| Wrap + guard | second turn writes frozen `core_test.go` | 403 `gatezero_freeze_guard`; summary `guard blocks: 1 (freeze_guard 1 …)` |

## Tests

```sh
go vet ./...
go test -count=1 -shuffle=on ./...
go build -o gatezero.exe .
```

All tests use local `httptest` servers and temporary directories. They make no network calls. `TestDashboardRendersWithNode` runs the embedded dashboard script in a Node VM with mocked fetch responses (mock JSONL log and empty state); it is skipped when `node` is not installed.
