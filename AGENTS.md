# `dustbringer` AI Agent Guidelines

> **Repository:** `bonjoski/dustbringer` (🟢 `PUBLIC_OSS` Safe Harbor)  
> **Scope:** `bonjoski/dustbringer` (`.coppermind.yaml`)

## Architectural Invariants

1. **Zero Cloud / Zero Telemetry:** `dustbringer` runs 100% locally on the developer workstation. Optional `--llm` Ollama calls must pin strictly to loopback (`127.0.0.1` or `::1`), disable proxies/redirects, fence source snippets inside `<untrusted_artifact>` delimiters, and fail closed (`exit 10`) on any non-loopback target.
2. **Never Execute Untrusted Repo Code on Host:** Never run `go test` or `go generate` directly on the host workspace while fuzzing untrusted PR diffs. Target execution must run inside an ephemeral COW workspace confined within `airlock --profile airgap` or `aegisbox` microVM (`WAN=DENY`), failing closed (`exit 126`) when no sandbox binary is available unless explicit `--unsafe-no-sandbox` break-glass is passed.
3. **Hardened Git & File Ingestion (`pkg/target`):** Invoke `git` solely with `--no-pager -c core.fsmonitor=false -c core.quotepath=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never` and validate git refs with a strict ASCII allowlist before passing them to `git`. Confine all repository file reads inside `os.OpenRoot` (refusing symlinks), cap Go source files at `2 MiB`, and cap `--targets-from` JSON input at `4 MiB`.
4. **Fail-Closed Test Emission (`--emit-tests`):** Confine generated `*_dustbringer_security_test.go` writes inside `os.OpenRoot` (`O_NOFOLLOW`) without overwriting human-authored tests.
5. **Commit, Documentation & Release Discipline:** Keep `README.md`, `llms.txt`, `AGENTS.md`, and `docs/use-cases/*.md` synchronized with zero private-repo or employer references. Never `git commit` without explicit user approval and the mandatory pre-commit Coppermind lens gate; sign all commits (`git commit -S`, GPG key `7BB5B44244E586B0`); bump `VERSION` + `pkg/version/version.go` and sync `bonjoski/homebrew-tap` on release.

## CLI Commands (`UB-CLI-v2`)

- `check`: Scan modified Go validators, struct methods, `http.Handler` endpoints, and `Fuzz*` targets (`--repo`, `--diff`, `--targets-from`, `--emit-tests`, `--gauntlet`, `--llm`, `--ollama-url`, `--llm-model`, `--llm-prepare`, `--llm-submit`, `--llm-token`, `--state-dir`, `--emit-coppermind`, `--coppermind-project`, `--coppermind-scope`, `--json`, `--unsafe-no-sandbox`).
- `doctor`: Verify `go`, `git`, `airlock`, `aegisbox`, `oathgate`, `coppermind`, and loopback `OLLAMA_HOST` pinning (`--json`).
- `mcp`: Run zero-API-key STDIO MCP server (`dustbringer_mutate_prepare`, `dustbringer_mutate_submit`).
- `policy`: Inspect embedded PPMS v1 `policy.manifest.json` (`manifest [--json]`) or validate EPVP 1.0 JSON envelopes (`validate --stdin`); startup honors `BONJOSKI_POLICY_DUSTBRINGER` fail-closed.
- `version`: Print `dustbringer` semantic version.

## Commands

```bash
go vet ./...
go test -race -count=1 ./...
make build
make vulncheck
```
