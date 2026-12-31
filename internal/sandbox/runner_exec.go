package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

func execInSandbox(
	ctx context.Context,
	wsRootDir, pkgWorkDir, tier, binPath string,
	risk PackageRisk,
	goBin string,
	goArgs []string,
	opts ExecOptions,
) (stdoutStr, stderrStr string, err error) {
	if tier == TierAegisbox {
		slot, lockErr := AcquireVMSlot(ctx, opts.StateDir)
		if lockErr != nil {
			return "", "", fmt.Errorf("acquire microVM flock slot: %w", lockErr)
		}
		defer func() {
			_ = slot.Release()
		}()
	}

	var cmd *exec.Cmd
	switch tier {
	case TierAirlock:
		envBin, err := exec.LookPath("env")
		if err != nil {
			envBin = "/usr/bin/env"
		}
		disableCGO := opts.DisableRace || runtime.GOOS == "darwin"
		cgoVal := "1"
		if disableCGO {
			cgoVal = "0"
		}
		inner := innerSandboxEnvArgs(envBin, cgoVal, goBin, opts.MaxMemoryMB, goArgs)
		alArgs := []string{
			"run",
			"--profile", "airgap",
			"--strict-home",
			"--non-interactive",
			"--no-vet",
			"--workspace", wsRootDir,
			"--",
		}
		alArgs = append(alArgs, inner...)
		//nolint:gosec // G204: executing resolved airlock binary with confined workspace args
		cmd = exec.CommandContext(ctx, binPath, alArgs...)
		cmd.Env = scrubbedSandboxEnv(disableCGO, false, 0)
		cmd.Dir = pkgWorkDir

	case TierAegisbox:
		disableCGO := !risk.HasCGO && opts.DisableRace
		cgoVal := "1"
		if disableCGO {
			cgoVal = "0"
		}
		inner := innerSandboxEnvArgs("env", cgoVal, "go", opts.MaxMemoryMB, goArgs)
		//nolint:gosec // G204: executing resolved aegisbox binary with confined workspace args
		cmd = exec.CommandContext(
			ctx,
			binPath,
			"exec",
			"--airgap",
			"--profile", "airgap",
			"--skip-vet",
			"--",
			shellQuoteArgs(inner),
		)
		cmd.Env = scrubbedSandboxEnv(disableCGO, true, 0)
		cmd.Dir = wsRootDir

	case TierUnsafeLocal:
		disableCGO := !risk.HasCGO && (opts.DisableRace || runtime.GOOS == "darwin")
		//nolint:gosec // G204: executing resolved go binary inside confined workspace
		cmd = exec.CommandContext(ctx, goBin, goArgs...)
		cmd.Env = scrubbedSandboxEnv(disableCGO, false, opts.MaxMemoryMB)
		cmd.Dir = pkgWorkDir

	default:
		return "", "", fmt.Errorf("unknown sandbox tier %q", tier)
	}

	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	return outBuf.String(), errBuf.String(), runErr
}

func innerSandboxEnvArgs(envBin, cgoVal, goExe string, maxMemoryMB int, goArgs []string) []string {
	inner := []string{
		envBin,
		"CGO_ENABLED=" + cgoVal,
		"GOPROXY=off",
		"GOSUMDB=off",
		"GONOSUMDB=*",
		"GOTELEMETRY=off",
		"GOFLAGS=-buildvcs=false",
	}
	if maxMemoryMB > 0 {
		inner = append(inner, fmt.Sprintf("GOMEMLIMIT=%dMiB", maxMemoryMB))
	}
	inner = append(inner, goExe)
	return append(inner, goArgs...)
}

func scrubbedSandboxEnv(disableCGO, forMicroVM bool, maxMemoryMB int) []string {
	allow := map[string]bool{
		"PATH": true,
		"HOME": true,
		"USER": true,
		"LANG": true,
		"TERM": true,
	}
	if !forMicroVM {
		allow["TMPDIR"] = true
		allow["GOCACHE"] = true
		allow["GOPATH"] = true
		allow["GOMODCACHE"] = true
		allow["GOROOT"] = true
	}
	var env []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || !allow[k] {
			continue
		}
		env = append(env, kv)
	}
	cgo := "1"
	if disableCGO {
		cgo = "0"
	}
	env = append(env,
		"CGO_ENABLED="+cgo,
		"GOPROXY=off",
		"GOSUMDB=off",
		"GONOSUMDB=*",
		"GOTELEMETRY=off",
		"GOFLAGS=-buildvcs=false",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	)
	if maxMemoryMB > 0 {
		env = append(env, fmt.Sprintf("GOMEMLIMIT=%dMiB", maxMemoryMB))
	}
	return env
}

// ParseHarnessObservationsForFuzz exposes observation line parsing for fuzz testing.
func ParseHarnessObservationsForFuzz(stdout, nonce string) (int, error) {
	m, err := parseHarnessObservations(stdout, nonce)
	return len(m), err
}

func parseHarnessObservations(stdout, nonce string) (map[[2]int]rawHarnessObs, error) {
	prefix := "DUSTBRINGER_OBS_" + nonce + ":"
	out := make(map[[2]int]rawHarnessObs)
	scanner := bufio.NewScanner(strings.NewReader(stdout))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		idx := strings.Index(line, prefix)
		if idx < 0 {
			continue
		}
		payload := strings.TrimSpace(line[idx+len(prefix):])
		var obs rawHarnessObs
		if err := json.Unmarshal([]byte(payload), &obs); err != nil {
			return nil, fmt.Errorf("decode harness observation JSON: %w", err)
		}
		out[[2]int{obs.TargetIdx, obs.MutationIdx}] = obs
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan harness stdout: %w", err)
	}
	return out, nil
}

func buildObservationFromRaw(target oracle.TargetFunc, mut mutate.Mutation, raw rawHarnessObs) oracle.Observation {
	rawBytes := make([]byte, len(mut.RawBytes))
	copy(rawBytes, mut.RawBytes)
	return oracle.Observation{
		Target:          target,
		PayloadClass:    mut.Class,
		InputExpr:       mut.InputExpr,
		RawBytes:        rawBytes,
		Panicked:        raw.Panicked,
		PanicValue:      raw.PanicValue,
		TimedOut:        raw.TimedOut,
		Duration:        time.Duration(raw.DurationNS),
		AllocBytes:      raw.AllocBytes,
		HasErrorReturn:  raw.HasErrorReturn,
		ReturnedError:   raw.ReturnedError,
		ErrorText:       raw.ErrorText,
		HasBoolReturn:   raw.HasBoolReturn,
		ReturnedBool:    raw.ReturnedBool,
		HasStringReturn: raw.HasStringReturn,
		ReturnedString:  raw.ReturnedString,
		HTTPStatus:      raw.HTTPStatus,
		HTTPHeaders:     raw.HTTPHeaders,
		HTTPBody:        raw.HTTPBody,
	}
}

func isSandboxFailure(tier, output string) bool {
	if tier != TierAegisbox && tier != TierAirlock {
		return false
	}
	lower := strings.ToLower(output)
	return strings.Contains(lower, "microvm isolation unavailable") ||
		strings.Contains(lower, "hypervisor not supported") ||
		strings.Contains(lower, "aeg-01") ||
		strings.Contains(lower, "airlock_cli_") ||
		strings.Contains(lower, "sandbox unavailable")
}

func resolveBinary(override, name string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return exec.LookPath(override)
	}
	return exec.LookPath(name)
}

func randomHexNonce(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func shellQuoteArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(quoted, " ")
}

func firstNonEmptyLine(sources ...string) string {
	for _, s := range sources {
		for _, line := range strings.Split(s, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}
