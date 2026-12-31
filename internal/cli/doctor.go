package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/bonjoski/dustbringer/internal/epvp"
	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/pkg/version"
)

type toolCheck struct {
	Name    string `json:"name"`
	Found   bool   `json:"found"`
	Path    string `json:"path,omitempty"`
	Version string `json:"version,omitempty"`
}

type doctorReport struct {
	Version    string      `json:"version"`
	Status     string      `json:"status"`
	OllamaHost string      `json:"ollama_host,omitempty"`
	OllamaOK   bool        `json:"ollama_loopback_ok"`
	Tools      []toolCheck `json:"tools"`
}

func runDoctor(ctx context.Context, args []string, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
	fs := newFlagSet("doctor")
	jsonOut := fs.Bool("json", false, "emit doctor diagnostics as JSON")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil || helpShown {
		return err
	}

	ollamaHost := strings.TrimSpace(os.Getenv("OLLAMA_HOST"))
	if ollamaHost != "" {
		if _, err := mutate.ValidateAndPinLoopbackURL(ollamaHost); err != nil {
			return &FixForwardError{
				Code:     "ERR_NON_LOOPBACK_OLLAMA",
				Message:  err.Error(),
				Hint:     "unset OLLAMA_HOST or pin it strictly to 127.0.0.1 / ::1 / localhost",
				ExitCode: exitFailClose,
			}
		}
		if policyActive {
			if err := activePolicy.CheckEndpoint(ollamaHost); err != nil {
				return mapTargetErr(err)
			}
		}
	}

	tools := []toolCheck{
		probeTool(ctx, "go", "version"),
		probeTool(ctx, "git", "--version"),
		probeTool(ctx, "airlock", "--version"),
		probeTool(ctx, "aegisbox", "--version"),
		probeTool(ctx, "oathgate", "--version"),
		probeTool(ctx, "coppermind", "--version"),
	}

	status := "ok"
	if !tools[0].Found || !tools[1].Found {
		status = "missing_toolchain"
	} else if !tools[2].Found && !tools[3].Found {
		status = "sandbox_unavailable"
	}

	report := doctorReport{
		Version:    version.Version,
		Status:     status,
		OllamaHost: ollamaHost,
		OllamaOK:   true,
		Tools:      tools,
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	_, _ = fmt.Fprintf(stdout, "dustbringer doctor v%s (%s)\n", report.Version, report.Status)
	for _, tc := range report.Tools {
		state := "missing"
		if tc.Found {
			state = tc.Path
			if tc.Version != "" {
				state = fmt.Sprintf("%s (%s)", tc.Path, tc.Version)
			}
		}
		_, _ = fmt.Fprintf(stdout, "  %-10s %s\n", tc.Name+":", state)
	}
	if ollamaHost != "" {
		_, _ = fmt.Fprintf(stdout, "  ollama:    %s (loopback verified)\n", ollamaHost)
	}
	return nil
}

func probeTool(ctx context.Context, name, versionFlag string) toolCheck {
	p, err := exec.LookPath(name)
	if err != nil {
		return toolCheck{Name: name, Found: false}
	}
	tc := toolCheck{Name: name, Found: true, Path: p}

	runCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	//nolint:gosec // G204: probing fixed allowlisted tool binaries with constant version flags
	out, err := exec.CommandContext(runCtx, p, versionFlag).Output()
	if err == nil {
		line := strings.TrimSpace(string(out))
		if idx := strings.IndexByte(line, '\n'); idx >= 0 {
			line = line[:idx]
		}
		tc.Version = line
	}
	return tc
}
