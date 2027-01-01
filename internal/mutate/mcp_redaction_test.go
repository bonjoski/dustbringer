package mutate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/bonjoski/kit/logging"
	"github.com/bonjoski/kit/redact"
)

func TestHostMutationEvaluatorSigningKeyRedaction(t *testing.T) {
	wantHidden := []byte("hmac-" + "synthetic-" + "key-99")
	ev := &HostMutationEvaluator{
		signingKey: redact.NewSecret(wantHidden),
	}

	for _, s := range []string{
		ev.signingKey.String(),
		fmt.Sprint(ev.signingKey),
		fmt.Sprintf("%v", ev.signingKey),
		fmt.Sprintf("%#v", ev.signingKey),
	} {
		if s != "[REDACTED]" {
			t.Fatalf("expected [REDACTED], got %q", s)
		}
		if strings.Contains(s, string(wantHidden)) {
			t.Fatalf("secret leaked in fmt output: %q", s)
		}
	}

	marshaled, err := json.Marshal(ev.signingKey)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(marshaled) != `"[REDACTED]"` {
		t.Fatalf("expected JSON \"[REDACTED]\", got %s", marshaled)
	}

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{
			Format: format,
			Level:  slog.LevelInfo,
			Writer: &buf,
		})
		logger.Info("evaluator initialized", slog.Any("signing_key", ev.signingKey))
		logged := buf.String()
		if !strings.Contains(logged, "[REDACTED]") {
			t.Fatalf("format %s: expected [REDACTED] in log output, got %q", format, logged)
		}
		if strings.Contains(logged, string(wantHidden)) {
			t.Fatalf("format %s: secret leaked in log output: %q", format, logged)
		}
	}

	if !bytes.Equal(ev.signingKey.Reveal(), wantHidden) {
		t.Fatalf("Reveal() did not return original key")
	}
}
