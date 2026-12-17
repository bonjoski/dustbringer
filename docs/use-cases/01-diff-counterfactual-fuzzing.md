# Use Case 01: Diff Counterfactual Fuzzing & Shadesmar Target Import

> **Tool:** `dustbringer` (`bonjoski/dustbringer`)  
> **Scope:** 100% local workstation execution

---

## Goal

Automatically identify defensive functions, struct methods, `http.Handler` endpoints, and existing `Fuzz*` targets touched by a branch diff or mapped by [`shadesmar`](https://github.com/bonjoski/shadesmar), and produce a deterministic `dustbringer-proof-v1` JSON receipt.

## Workflow

### 1. Check Toolchain & Sandbox Readiness

```bash
dustbringer doctor --json
```

`doctor` verifies `go`, `git`, `airlock`, `aegisbox`, and `oathgate` availability, and confirms that `OLLAMA_HOST` (if set) is strictly pinned to a loopback address (`127.0.0.1`, `::1`, or `localhost`). Non-loopback endpoints fail closed with exit code `10`.

### 2. Discover Defensive Targets in a Git Diff

```bash
dustbringer check --repo . --diff main --json
```

Dustbringer runs a hardened `git diff --no-ext-diff --unified=0` (with `core.fsmonitor=false`, `core.hooksPath=/dev/null`, and strict ASCII ref validation), reads modified `.go` files exclusively via `os.OpenRoot`, and matches changed AST declarations across:
- `function` & `method` validators (`path_sanitizer`, `ssrf_validator`, `auth_regex`, `parser`)
- `http_handler` (`(http.ResponseWriter, *http.Request)`) endpoints
- `go_fuzz` (`func Fuzz*(f *testing.F)`) targets

### 3. Import Targets from `shadesmar export --json`

```bash
shadesmar export --repo . --json | dustbringer check --repo . --targets-from - --json
```

`--targets-from` enforces a strict `4 MiB` cap, validates `schema_version == "shadesmar.graph.v1"`, rejects traversal paths or symlinks escaping the repository root, and resolves each node's file and line range back to its enclosing Go declaration.
