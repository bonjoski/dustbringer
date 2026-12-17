# Use Case 03: Gate 2 Profile C Security Gauntlet & Proof-of-Defense Receipts

> **Tool:** `dustbringer` (`bonjoski/dustbringer`)  
> **Scope:** 100% local workstation execution

---

## Goal

Run a time-bounded pre-commit counterfactual security gauntlet (`--gauntlet 60s`), optionally augment deterministic attack grammars with loopback branch-guided mutation (`--llm` or zero-key MCP `dustbringer_mutate_prepare` / `dustbringer_mutate_submit`), record a verifiable `dustbringer-proof-v1` JSON receipt, and optionally persist sanitized findings to `coppermind` (`--emit-coppermind`).

## Workflow

### 1. Run a Time-Bounded Pre-Commit Gauntlet

```bash
dustbringer check --repo . --diff main --gauntlet 60s --json
```

`--gauntlet <duration>` bounds total execution and delta-debugging minimization time across all discovered targets. Even when all defenses hold, Dustbringer emits a deterministic `dustbringer-proof-v1` JSON receipt proving which targets, payload classes, and sandbox tier were verified:

```json
{
  "schema_version": "dustbringer-proof-v1",
  "diff_base": "main",
  "targets_tested": 3,
  "payloads_run": 114,
  "payload_classes": [
    "path_url_encoded",
    "ssrf_ipv4_mapped_v6",
    "http_hpp",
    "http_duplicate_json"
  ],
  "bypasses_found": 0,
  "duration_ms": 842,
  "sandbox_tier": "airlock"
}
```

### 2. Optional Loopback Branch-Guided Mutation (`--llm` or Zero-Key MCP)

To probe custom branches that deterministic grammars do not reach (such as magic token comparisons or domain-specific state checks):

- **Local Loopback Ollama (`--llm`):**
  ```bash
  dustbringer check --repo . --diff main --llm --llm-model gemma4 --gauntlet 60s --json
  ```
  Source snippets are fenced inside `<untrusted_artifact>` delimiters, HTTP redirects and proxy env vars are blocked, and `--ollama-url` / `OLLAMA_HOST` must resolve strictly to `127.0.0.1`, `::1`, or `localhost` (failing closed with exit code `10` otherwise).

- **Zero-Key Host / MCP Prepare-Submit Flow:**
  ```bash
  # 1. Extract <untrusted_artifact>-fenced branch contexts + single-use HMAC-SHA512 eval_token
  dustbringer check --repo . --diff main --llm-prepare > packet.json

  # 2. Submit host-evaluated candidate inputs (or invoke dustbringer mcp over STDIO)
  dustbringer check --repo . --diff main --llm-submit candidates.json --gauntlet 60s --json
  ```
  LLM-proposed candidates are strictly additive—they can never suppress deterministic attack grammar payloads or bypass the sandboxed oracle.

### 3. Optional Coppermind Memory Emission (`--emit-coppermind`)

```bash
dustbringer check --repo . --diff main --gauntlet 60s --emit-coppermind --json
```

When `--emit-coppermind` is passed, Dustbringer pipes sanitized, secret-free `dead_end` memories (for broken targets) or `guardrail` memories (for clean Proof-of-Defense baselines) into `coppermind remember` scoped to the repository (`--coppermind-project`, `--coppermind-scope`).

## Multi-Agent Concurrency & Fail-Closed Guarantees

- **$N=8$ Parallel Worktrees:** Each `dustbringer check` run creates an isolated `0700` COW workspace clone (`oathgate` or confined regular-file fallback) and coordinates Tier 2 `aegisbox` microVMs through a cross-process 2-slot `flock` semaphore (`$XDG_STATE_HOME/dustbringer/vm-slot-{0,1}.lock` or `~/.dustbringer/`).
- **Zero Host Execution by Default:** Without `airlock` or `aegisbox` on `PATH`, `dustbringer check` fails closed with exit code `126` (`ERR_SANDBOX_UNAVAILABLE`) unless explicit `--unsafe-no-sandbox` is passed on a trusted local repository.
- **Process-Group Teardown:** Target timeouts and `CTRL+C` cancellations terminate the entire sandboxed process group (`PGID` `SIGKILL`) so runaway child processes or ReDoS loops never leak across agent sessions.
