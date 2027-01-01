# Dustbringer (`bonjoski/dustbringer`)

[![CI](https://github.com/bonjoski/dustbringer/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/dustbringer/actions/workflows/ci.yml)
[![Paved-Road](https://github.com/bonjoski/dustbringer/actions/workflows/paved-road.yml/badge.svg)](https://github.com/bonjoski/dustbringer/actions/workflows/paved-road.yml)
[![CodeQL](https://github.com/bonjoski/dustbringer/actions/workflows/codeql.yml/badge.svg)](https://github.com/bonjoski/dustbringer/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/bonjoski/dustbringer?color=blue)](https://github.com/bonjoski/dustbringer/releases)
[![Go Version](https://img.shields.io/badge/go-1.27%2B-00ADD8.svg?logo=go)](https://golang.org)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![Sigstore Cosign](https://img.shields.io/badge/Signed_with-Sigstore_Cosign-blueviolet.svg)](https://docs.sigstore.dev)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Zero-SaaS](https://img.shields.io/badge/SaaS-Zero_(100%25_Local)-blueviolet.svg)](#security--operational-guarantees)

> [!NOTE]
> **Developer Tooling & Safe Harbor Scope:** `dustbringer` is a 100% local, single-developer workstation utility built on standard OS primitives with zero cloud backends, zero network telemetry, and zero enterprise fleet control planes.

## Overview & Architecture

**Dustbringer** is a zero-CGo Go 1.27+ interactive counterfactual security fuzzer and regression test synthesizer. It turns `git diff` or a [`shadesmar`](https://github.com/bonjoski/shadesmar) `shadesmar.graph.v1` architectural export into an automated local red-teamer across defensive validators, struct methods, `http.Handler` endpoints, and existing `Fuzz*` targets.

```mermaid
flowchart TD
    Diff["git diff --no-ext-diff &lt;base&gt;<br/>(Hardened Git, fsmonitor=false)"] --> Targeter["internal/target: Multi-Surface AST Targeter<br/>(Functions • Methods • http.Handler • Fuzz*)"]
    Shadesmar["shadesmar export --json<br/>(--targets-from -)"] --> Targeter
    Targeter --> Grammar["internal/mutate: Deterministic Attack Grammar<br/>(Path/NFKC, SSRF IP, ReDoS, HPP, Parser)"]
    Targeter -.->|"--llm / --llm-prepare / mcp"| LLM["internal/mutate: Loopback Ollama or Zero-Key MCP<br/>(&lt;untrusted_artifact&gt; AST Branch Mutator)"]
    Grammar --> Sandbox["internal/sandbox: Ephemeral COW + airlock / aegisbox<br/>(zz_dustbringer_harness_test.go + httptest)"]
    LLM --> Sandbox
    Sandbox -->|0 Bypasses| Receipt["internal/oracle: dustbringer-proof-v1 Receipt<br/>(Targets × Payload Classes Verified)"]
    Sandbox -->|Bypass / Panic / ReDoS| Minimize["internal/minimize + internal/explain<br/>(ddmin Shrinker, Runtime Quirk & *_dustbringer_security_test.go)"]
    Receipt -.->|--emit-coppermind| Coppermind["coppermind remember<br/>(dead_end / guardrail)"]
```

### Multi-Surface Targeter & Defensive Archetypes

| Surface / Archetype | Target Signature Heuristics |
| :--- | :--- |
| **`function` / `method`** | Standalone functions and receiver methods accepting `string`, `[]byte`, `[]rune`, `io.Reader`, `*url.URL`, `url.URL`, `netip.Addr`, `netip.Prefix`, or `net.IP` across `path_sanitizer`, `ssrf_validator`, `auth_regex`, and `parser` archetypes. |
| **`http_handler` (`http_endpoint`)** | Functions or methods accepting `(http.ResponseWriter, *http.Request)` for `httptest.NewRecorder()` endpoint fuzzing (auth-strip, HPP, host/header injection, path traversal, duplicate JSON keys, oversized body, XSS echo, stack trace leak). |
| **`go_fuzz`** | Existing `func Fuzz*(f *testing.F)` targets in modified packages for curated adversarial seed injection. |

## Install

```bash
# Official Homebrew tap (macOS / Linux)
brew install bonjoski/tap/dustbringer

# Or build from source (zero CGo, Go 1.27+)
go install github.com/bonjoski/dustbringer/cmd/dustbringer@latest
```

## 💡 Core Use Cases & Recipes

| Guide | Focus |
| :--- | :--- |
| **[01 — Diff Counterfactual Fuzzing & Shadesmar Import](docs/use-cases/01-diff-counterfactual-fuzzing.md)** | Fuzz modified validators, `http.Handler` routes, and `Fuzz*` targets from `git diff` or `shadesmar export --json`. |
| **[02 — Emit Minimized Security Regression Tests](docs/use-cases/02-emit-security-regression-tests.md)** | Delta-debug shrink bypasses (`ddmin`), explain Go/OS/HTTP runtime quirks, and write `*_dustbringer_security_test.go`. |
| **[03 — Gate 2 Profile C Security Gauntlet](docs/use-cases/03-gate2-profile-c-gauntlet.md)** | Time-bounded `--gauntlet 60s --json` Proof-of-Defense receipts, loopback `--llm` / zero-key `mcp`, and `--emit-coppermind`. |

1. **Verify local toolchain, sandbox availability, and loopback safety:**
   ```bash
   dustbringer doctor --json
   ```
2. **Fuzz defensive surfaces in a git diff and emit regression tests:**
   ```bash
   dustbringer check --repo . --diff main --emit-tests --json
   ```
3. **Import architectural targets directly from Shadesmar:**
   ```bash
   shadesmar export --repo . --json | dustbringer check --repo . --targets-from - --json
   ```
4. **Run a 60s Gate 2 Profile C gauntlet with Proof-of-Defense receipt & Coppermind memory emission:**
   ```bash
   dustbringer check --repo . --diff main --gauntlet 60s --emit-coppermind --json
   ```
5. **Enable optional local loopback branch-guided mutation (`127.0.0.1` / `::1` only):**
   ```bash
   dustbringer check --repo . --diff main --llm --llm-model gemma4 --json
   # Or zero-API-key host evaluation via --llm-prepare / --llm-submit or STDIO `dustbringer mcp`
   # (`dustbringer mcp` accepts `--log-format=json|text` and `--log-level=debug|info|warn|error`, emitted strictly to stderr)
   ```

## Security & Operational Guarantees

| Guarantee | Mechanism |
| :--- | :--- |
| **Hop Tax** | **`0.00ms` daily hot-path overhead.** Runs strictly on-demand during PR review, pre-commit checks, or security gauntlets. |
| **Untrusted Code Isolation** | Never executes `go test` or `go generate` unsandboxed on the host. Runs inside ephemeral COW clones (`oathgate` / confined fallback) within Tier 1 `airlock --profile airgap` or Tier 2 `aegisbox` microVMs (`WAN=DENY`), with scrubbed env (`GOPROXY=off`, secrets stripped) and fail-closed exit `126` when sandboxes are absent. |
| **Confinement (`internal/target`, `--emit-tests`)** | All source reads and `*_dustbringer_security_test.go` writes use `os.OpenRoot` (`O_NOFOLLOW`, symlink-refused, `2 MiB` source cap, `4 MiB` `--targets-from` cap) and managed-header checks so human-authored tests are never overwritten. |
| **Hardened Git** | Git diffs run with `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ALLOW_PROTOCOL=`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`, and strict ASCII ref validation. |
| **Loopback & Prompt Fencing** | `--ollama-url` / `OLLAMA_HOST` pin strictly to `127.0.0.1`, `::1`, or `localhost` (proxies/redirects blocked, fail-closed `exit 10`); AST snippets are fenced inside `<untrusted_artifact>` delimiters; `--llm-prepare` mints single-use HMAC-SHA512 `eval_token`s. |
| **$N=8$ Concurrency & Caps** | Per-call/target timeouts with `PGID` `SIGKILL` teardown prevent ReDoS/fork-bomb hangs; Tier 2 microVMs are bounded by a cross-process 2-slot `flock` semaphore. |
| **PPMS v1 / EPVP 1.0 Policy** | Embedded `policy.manifest.json`, `dustbringer policy manifest\|validate --stdin`, and fail-closed `BONJOSKI_POLICY_DUSTBRINGER` startup & sandbox enforcement (`64 KiB` cap). |

## License

Apache 2.0 — see [LICENSE](LICENSE).
