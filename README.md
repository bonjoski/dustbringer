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
    Diff["git diff --no-ext-diff &lt;base&gt;<br/>(Hardened Git, fsmonitor=false)"] --> Targeter["pkg/target: Multi-Surface AST Targeter<br/>(Functions • Methods • http.Handler • Fuzz*)"]
    Shadesmar["shadesmar export --json<br/>(--targets-from -)"] --> Targeter
    Targeter --> Mutate["pkg/mutate: Deterministic Attack Grammar<br/>(Path/NFKC, SSRF IP, ReDoS, HPP, Parser)"]
    Mutate --> Sandbox["pkg/sandbox: Ephemeral COW + airlock / aegisbox<br/>(_dustbringer_harness_test.go + httptest)"]
    Sandbox --> Receipt["pkg/oracle: dustbringer-proof-v1 Receipt<br/>+ Delta-Debug Minimization & *_dustbringer_security_test.go"]
```

### Multi-Surface Targeter & Defensive Archetypes

| Surface / Archetype | Target Signature Heuristics |
| :--- | :--- |
| **`function` / `method`** | Standalone functions and receiver methods accepting `string`, `[]byte`, `[]rune`, `io.Reader`, `*url.URL`, `url.URL`, `netip.Addr`, `netip.Prefix`, or `net.IP` across `path_sanitizer`, `ssrf_validator`, `auth_regex`, and `parser` archetypes. |
| **`http_handler` (`http_endpoint`)** | Functions or methods accepting `(http.ResponseWriter, *http.Request)` for `httptest.NewRecorder()` endpoint fuzzing. |
| **`go_fuzz`** | Existing `func Fuzz*(f *testing.F)` targets in modified packages for curated adversarial seed injection. |

## Install

```bash
# Official Homebrew tap (macOS / Linux)
brew install bonjoski/tap/dustbringer

# Or build from source (zero CGo, Go 1.27+)
go install github.com/bonjoski/dustbringer/cmd/dustbringer@latest
```

## 💡 Core Use Cases & Recipes

See **[01 — Diff Counterfactual Fuzzing & Shadesmar Target Import](docs/use-cases/01-diff-counterfactual-fuzzing.md)** for full details.

1. **Verify local toolchain, sandbox availability, and loopback safety:**
   ```bash
   dustbringer doctor --json
   ```
2. **Inspect targetable defensive surfaces in a git diff:**
   ```bash
   dustbringer check --diff main --json
   ```
3. **Import architectural targets directly from Shadesmar:**
   ```bash
   shadesmar export --repo . --json | dustbringer check --targets-from - --json
   ```

## Security & Operational Guarantees

| Guarantee | Mechanism |
| :--- | :--- |
| **Hop Tax** | **`0.00ms` daily hot-path overhead.** Runs strictly on-demand during PR review, pre-commit checks, or security gauntlets. |
| **Confinement (`pkg/target`)** | All repo source reads run strictly through `os.OpenRoot` (`2 MiB` per-file cap, symlink-refused); `--targets-from` input is capped at `4 MiB`. |
| **Hardened Git** | Git diffs run with `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ALLOW_PROTOCOL=`, `core.fsmonitor=false`, `core.hooksPath=/dev/null`, and strict ASCII ref validation. |
| **Loopback Pinning (`doctor`)** | Any configured `OLLAMA_HOST` must resolve strictly to `127.0.0.1`, `::1`, or `localhost` (fail-closed `exit 10` otherwise). |
| **$N=8$ Concurrency** | Target discovery and JSON import are stateless and race-free across parallel agent worktrees. |

## License

Apache 2.0 — see [LICENSE](LICENSE).
