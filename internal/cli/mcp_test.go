package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestMCPStdoutPurity(t *testing.T) {
	prevLogger := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
	})

	tmpRepo := t.TempDir()
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
	}, "\n") + "\n"

	var outBuf, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"mcp", "--repo", tmpRepo, "--log-format", "json", "--log-level", "debug"}, strings.NewReader(requests), &outBuf, &errBuf)
	if code != exitOK {
		t.Fatalf("expected exitOK (%d), got %d (stderr=%q)", exitOK, code, errBuf.String())
	}

	rawOut := strings.TrimSpace(outBuf.String())
	if rawOut == "" {
		t.Fatal("expected JSON-RPC responses on stdout, got empty output")
	}

	lines := strings.Split(rawOut, "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC response lines, got %d: %q", len(lines), rawOut)
	}
	for i, line := range lines {
		var env struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("line %d is not valid JSON (%v): %q", i+1, err, line)
		}
		if env.JSONRPC != "2.0" {
			t.Fatalf("line %d missing jsonrpc 2.0: %q", i+1, line)
		}
		if len(env.Result) == 0 && len(env.Error) == 0 {
			t.Fatalf("line %d missing both result and error: %q", i+1, line)
		}
	}
}

func TestMCPLogFlagValidation(t *testing.T) {
	prevLogger := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(prevLogger)
	})

	validCases := []struct {
		format string
		level  string
	}{
		{"json", "debug"},
		{"JSON", "INFO"},
		{"text", "warn"},
		{"Text", "Error"},
	}
	for _, tc := range validCases {
		logger, err := newMCPLogger(tc.format, tc.level)
		if err != nil {
			t.Fatalf("expected valid (%s, %s), got error: %v", tc.format, tc.level, err)
		}
		if logger == nil {
			t.Fatalf("expected non-nil logger for (%s, %s)", tc.format, tc.level)
		}
	}

	invalidCases := [][]string{
		{"mcp", "--log-format", "xml"},
		{"mcp", "--log-level", "trace"},
		{"mcp", "--log-format", ""},
		{"mcp", "--log-level", "verbose"},
	}
	for _, args := range invalidCases {
		var outBuf, errBuf bytes.Buffer
		code := Run(context.Background(), args, strings.NewReader(""), &outBuf, &errBuf)
		if code != exitUsage {
			t.Fatalf("args %v: expected exitUsage (%d), got %d", args, exitUsage, code)
		}
		if outBuf.Len() != 0 {
			t.Fatalf("args %v: expected zero bytes on stdout, got %q", args, outBuf.String())
		}
	}
}
