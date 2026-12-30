package mutate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/dustbringer/pkg/oracle"
	"github.com/bonjoski/kit/safehttp"
)

const (
	// DefaultOllamaURL is the default strict loopback Ollama endpoint.
	DefaultOllamaURL = "http://127.0.0.1:11434"
	// DefaultOllamaModel is the default local Ollama model used when --llm-model is omitted.
	DefaultOllamaModel = "gemma4"
	// DefaultOllamaTimeout caps each local Ollama branch-mutation HTTP request at 15 seconds.
	DefaultOllamaTimeout = 15 * time.Second
	// MaxOllamaResponseBytes caps Ollama HTTP response payloads at 256 KiB (anti-DoS).
	MaxOllamaResponseBytes = 256 * 1024
	// MaxOllamaConcurrent bounds concurrent Ollama mutation requests to 2 workers (N=8 protection).
	MaxOllamaConcurrent = 2

	// MaxLLMCandidatesPerTarget bounds how many LLM-proposed mutations are accepted per target.
	MaxLLMCandidatesPerTarget = 12
	// MaxLLMPayloadBytes caps a single LLM-proposed string or HTTP body payload (4 KiB).
	MaxLLMPayloadBytes = 4 << 10
	// MaxLLMHeaders caps header entries on a single LLM-proposed HTTP mutation.
	MaxLLMHeaders = 16
	// MaxLLMHeaderBytes caps individual HTTP header names and values from LLM output.
	MaxLLMHeaderBytes = 512
)

var (
	// ErrNonLoopbackURL rejects any non-loopback, external, DNS-dependent, or metadata Ollama URL fail-closed (exit 10).
	ErrNonLoopbackURL = errors.New("non-loopback Ollama URL refused fail-closed (strict 127.0.0.1/::1 only)")
	// ErrRedirectBlocked refuses HTTP redirects fail-closed so loopback calls can never bounce off-box.
	ErrRedirectBlocked = errors.New("HTTP redirect from Ollama endpoint refused fail-closed")
	// ErrInvalidLLMCandidates indicates malformed or schema-violating candidate mutation JSON.
	ErrInvalidLLMCandidates = errors.New("invalid LLM candidate mutations JSON")

	ollamaSemaphore = make(chan struct{}, MaxOllamaConcurrent)
)

// PinnedLoopbackEndpoint represents a validated, DNS-free loopback endpoint pinned to 127.0.0.1 or ::1.
type PinnedLoopbackEndpoint struct {
	RawURL     string `json:"raw_url"`
	Scheme     string `json:"scheme"`
	Host       string `json:"host"`
	Port       string `json:"port"`
	PinnedIP   string `json:"pinned_ip"`
	PinnedAddr string `json:"pinned_addr"`
	Path       string `json:"path"`
}

// OllamaOptions configures optional local loopback Ollama/llama.cpp branch-guided mutation.
type OllamaOptions struct {
	Endpoint string
	Model    string
	Timeout  time.Duration
}

// LLMCandidateHTTP describes an optional HTTP request candidate emitted by an LLM mutator.
type LLMCandidateHTTP struct {
	Method  string            `json:"method"`
	Target  string            `json:"target"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// LLMCandidate models one candidate counterfactual input returned by Ollama or MCP submit.
type LLMCandidate struct {
	TargetKey    string            `json:"target_key"`
	PayloadClass string            `json:"payload_class,omitempty"`
	Rationale    string            `json:"rationale,omitempty"`
	Value        string            `json:"value,omitempty"`
	HTTP         *LLMCandidateHTTP `json:"http,omitempty"`
}

type llmCandidateEnvelope struct {
	EvalToken  string         `json:"eval_token,omitempty"`
	Candidates []LLMCandidate `json:"candidates"`
}

// LLMGenerationResult summarizes mutations produced by local loopback Ollama.
type LLMGenerationResult struct {
	Model             string                `json:"model"`
	PinnedAddress     string                `json:"pinned_address"`
	PromptBytes       int                   `json:"prompt_bytes"`
	AddedCount        int                   `json:"added_count"`
	MutationsByTarget map[string][]Mutation `json:"mutations_by_target"`
}

// ValidateAndPinLoopbackURL strictly validates rawURL and pins it to 127.0.0.1 or ::1
// with zero DNS resolution, rejecting remote hosts, metadata IPs, userinfo, and exotic IP encodings.
func ValidateAndPinLoopbackURL(rawURL string) (*PinnedLoopbackEndpoint, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty URL", ErrNonLoopbackURL)
	}
	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid URL: %v", ErrNonLoopbackURL, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: unsupported scheme %q (allowed: http, https)", ErrNonLoopbackURL, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo in URL is forbidden", ErrNonLoopbackURL)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: query or fragment in Ollama URL is forbidden", ErrNonLoopbackURL)
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrNonLoopbackURL)
	}

	var pinnedIP string
	switch {
	case host == "127.0.0.1":
		pinnedIP = "127.0.0.1"
	case strings.EqualFold(host, "localhost"):
		// Pin localhost directly to 127.0.0.1 without invoking OS/network DNS.
		pinnedIP = "127.0.0.1"
	default:
		ip := net.ParseIP(host)
		if ip != nil && ip.To4() == nil && ip.Equal(net.IPv6loopback) {
			pinnedIP = "::1"
		} else {
			return nil, fmt.Errorf("%w: host %q is not strict 127.0.0.1 or ::1", ErrNonLoopbackURL, host)
		}
	}

	port := strings.TrimSpace(u.Port())
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("%w: invalid port %q", ErrNonLoopbackURL, port)
	}

	p := strings.TrimSpace(u.Path)
	switch p {
	case "", "/", "/api/chat", "/v1/chat/completions":
	default:
		return nil, fmt.Errorf("%w: unsupported Ollama path %q", ErrNonLoopbackURL, p)
	}

	return &PinnedLoopbackEndpoint{
		RawURL:     trimmed,
		Scheme:     scheme,
		Host:       host,
		Port:       port,
		PinnedIP:   pinnedIP,
		PinnedAddr: net.JoinHostPort(pinnedIP, port),
		Path:       p,
	}, nil
}

// NewPinnedLoopbackHTTPClient builds an HTTP client via bonjoski/kit/safehttp that disables proxies,
// blocks all HTTP redirects with ErrRedirectBlocked, bypasses DNS by dialing pinned.PinnedAddr directly,
// and enforces strict 127.0.0.1/::1 checks at socket Control time.
func NewPinnedLoopbackHTTPClient(pinned *PinnedLoopbackEndpoint, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultOllamaTimeout
	}
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if err := safehttp.LoopbackControl(network, address, c); err != nil {
				return fmt.Errorf("%w: %w", ErrNonLoopbackURL, err)
			}
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid dial target %q", ErrNonLoopbackURL, address)
			}
			ip := net.ParseIP(h)
			if ip == nil {
				return fmt.Errorf("%w: non-IP dial target %q", ErrNonLoopbackURL, address)
			}
			if ip4 := ip.To4(); ip4 != nil {
				if !ip4.Equal(net.IPv4(127, 0, 0, 1)) {
					return fmt.Errorf("%w: socket dial refused for %s", ErrNonLoopbackURL, h)
				}
				return nil
			}
			if !ip.Equal(net.IPv6loopback) {
				return fmt.Errorf("%w: socket dial refused for %s", ErrNonLoopbackURL, h)
			}
			return nil
		},
	}

	transport := &http.Transport{
		Proxy: nil, // Never route loopback traffic through HTTP_PROXY / HTTPS_PROXY.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", pinned.PinnedAddr)
		},
		DisableKeepAlives: true,
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
}

// GenerateBranchMutationsOllama queries a strictly pinned 127.0.0.1/::1 Ollama/llama.cpp
// endpoint with <untrusted_artifact>-fenced AST branch packets and converts candidate outputs
// into literal-quoted Mutation values.
func GenerateBranchMutationsOllama(ctx context.Context, contexts []BranchTargetContext, opts OllamaOptions) (*LLMGenerationResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" {
		endpoint = DefaultOllamaURL
	}
	pinned, err := ValidateAndPinLoopbackURL(endpoint)
	if err != nil {
		return nil, err
	}

	model := SanitizePromptText(opts.Model, 128, true)
	if model == "" {
		model = DefaultOllamaModel
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultOllamaTimeout
	}

	if len(contexts) == 0 {
		return &LLMGenerationResult{
			Model:             model,
			PinnedAddress:     pinned.PinnedAddr,
			MutationsByTarget: map[string][]Mutation{},
		}, nil
	}

	sysPrompt, userPrompt, promptBytes := BuildBranchPromptPacket(contexts)

	select {
	case ollamaSemaphore <- struct{}{}:
		defer func() { <-ollamaSemaphore }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := NewPinnedLoopbackHTTPClient(pinned, timeout)
	rawReply, err := callLoopbackChatAPI(reqCtx, client, pinned, model, sysPrompt, userPrompt)
	if err != nil {
		return nil, err
	}

	targets := make([]oracle.TargetFunc, len(contexts))
	for i, c := range contexts {
		targets[i] = c.Target
	}
	byTarget, count, err := ParseAndBuildLLMMutations(rawReply, targets)
	if err != nil {
		return nil, err
	}

	return &LLMGenerationResult{
		Model:             model,
		PinnedAddress:     pinned.PinnedAddr,
		PromptBytes:       promptBytes,
		AddedCount:        count,
		MutationsByTarget: byTarget,
	}, nil
}

type ollamaChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ollamaChatRequest struct {
	Model    string              `json:"model"`
	Messages []ollamaChatMessage `json:"messages"`
	Stream   bool                `json:"stream"`
	Format   string              `json:"format,omitempty"`
}

type ollamaChatResponse struct {
	Message struct {
		Content string `json:"content"`
	} `json:"message"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error string `json:"error,omitempty"`
}

func callLoopbackChatAPI(
	ctx context.Context,
	client *http.Client,
	pinned *PinnedLoopbackEndpoint,
	model, sysPrompt, userPrompt string,
) (string, error) {
	paths := []string{pinned.Path}
	if pinned.Path == "" || pinned.Path == "/" {
		paths = []string{"/api/chat", "/v1/chat/completions"}
	}

	var lastErr error
	for idx, p := range paths {
		reqBody := ollamaChatRequest{
			Model: model,
			Messages: []ollamaChatMessage{
				{Role: "system", Content: sysPrompt},
				{Role: "user", Content: userPrompt},
			},
			Stream: false,
		}
		if p == "/api/chat" {
			reqBody.Format = "json"
		}
		payload, err := json.Marshal(reqBody)
		if err != nil {
			return "", err
		}

		targetURL := fmt.Sprintf("%s://%s%s", pinned.Scheme, pinned.PinnedAddr, p)
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
		if err != nil {
			return "", err
		}
		httpReq.ContentLength = int64(len(payload))
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := client.Do(httpReq)
		if err != nil {
			if errors.Is(err, ErrRedirectBlocked) || errors.Is(err, ErrNonLoopbackURL) {
				return "", err
			}
			return "", fmt.Errorf("loopback Ollama request failed: %w", err)
		}

		body, readErr := safehttp.ReadBounded(resp.Body, MaxOllamaResponseBytes)
		_ = resp.Body.Close()
		if readErr != nil {
			if errors.Is(readErr, safehttp.ErrBodyTooLarge) {
				return "", fmt.Errorf("ollama response exceeded %d byte cap", MaxOllamaResponseBytes)
			}
			return "", fmt.Errorf("failed reading Ollama response: %w", readErr)
		}

		if resp.StatusCode == http.StatusNotFound && idx < len(paths)-1 {
			lastErr = fmt.Errorf("ollama endpoint %s returned HTTP 404", p)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", fmt.Errorf("ollama returned HTTP %d", resp.StatusCode)
		}

		var parsed ollamaChatResponse
		if err := json.Unmarshal(body, &parsed); err != nil {
			return "", fmt.Errorf("failed decoding Ollama JSON response: %w", err)
		}
		if parsed.Error != "" {
			return "", fmt.Errorf("ollama error: %s", SanitizePromptText(parsed.Error, 256, true))
		}
		if strings.TrimSpace(parsed.Message.Content) != "" {
			return parsed.Message.Content, nil
		}
		if len(parsed.Choices) > 0 && strings.TrimSpace(parsed.Choices[0].Message.Content) != "" {
			return parsed.Choices[0].Message.Content, nil
		}
		return "", fmt.Errorf("ollama returned empty message content")
	}

	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("ollama request failed")
}

// ParseAndBuildLLMMutations extracts JSON candidate mutations from model output,
// validates schemas/bounds, quotes all literals safely, and maps valid mutations by TargetKey.
func ParseAndBuildLLMMutations(rawJSON string, targets []oracle.TargetFunc) (map[string][]Mutation, int, error) {
	extracted := extractJSONObject(rawJSON)
	if strings.TrimSpace(extracted) == "" {
		return nil, 0, fmt.Errorf("%w: expected JSON object matching %s", ErrInvalidLLMCandidates, LLMMutationSchema)
	}
	var env llmCandidateEnvelope
	if err := json.Unmarshal([]byte(extracted), &env); err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrInvalidLLMCandidates, err)
	}

	targetByKey := make(map[string]oracle.TargetFunc, len(targets))
	for _, t := range targets {
		targetByKey[oracle.TargetKey(t)] = t
	}

	byTarget := make(map[string][]Mutation)
	seenByTarget := make(map[string]map[string]struct{})
	total := 0

	for idx, cand := range env.Candidates {
		tk := strings.TrimSpace(cand.TargetKey)
		if tk == "" && len(targets) == 1 {
			tk = oracle.TargetKey(targets[0])
		}
		t, ok := targetByKey[tk]
		if !ok {
			continue
		}
		if len(byTarget[tk]) >= MaxLLMCandidatesPerTarget {
			continue
		}

		mut, valid := buildMutationFromCandidate(idx, t, cand)
		if !valid {
			continue
		}

		if seenByTarget[tk] == nil {
			seenByTarget[tk] = make(map[string]struct{})
		}
		dedupeKey := mut.Class + "\x00" + mut.InputExpr
		if _, dup := seenByTarget[tk][dedupeKey]; dup {
			continue
		}
		seenByTarget[tk][dedupeKey] = struct{}{}
		byTarget[tk] = append(byTarget[tk], mut)
		total++
	}

	return byTarget, total, nil
}

func buildMutationFromCandidate(idx int, t oracle.TargetFunc, cand LLMCandidate) (Mutation, bool) {
	class := sanitizeLLMClass(cand.PayloadClass)
	desc := SanitizePromptText(cand.Rationale, 160, true)
	if desc == "" {
		desc = "LLM branch-guided counterfactual probe"
	}
	id := fmt.Sprintf("llm-%02d", idx+1)

	if t.Surface == oracle.SurfaceHTTPHandler || t.Archetype == oracle.ArchetypeHTTPEndpoint {
		if cand.HTTP != nil {
			spec, ok := sanitizeHTTPSpec(cand.HTTP)
			if !ok {
				return Mutation{}, false
			}
			return newHTTPMutation(id, class, desc, spec), true
		}
		spec, ok := sanitizeHTTPSpec(&LLMCandidateHTTP{
			Method: "GET",
			Target: cand.Value,
		})
		if !ok {
			return Mutation{}, false
		}
		return newHTTPMutation(id, class, desc, spec), true
	}

	if cand.HTTP != nil && cand.Value == "" {
		return Mutation{}, false
	}
	val := cand.Value
	if len(val) > MaxLLMPayloadBytes {
		val = val[:MaxLLMPayloadBytes]
	}
	if class == ClassAuthReDoS && len(val) > oracle.ReDoSMaxInputBytes {
		class = ClassLLMBranchProbe
	}
	return newStringMutation(id, t.Archetype, class, desc, val), true
}

func sanitizeHTTPSpec(in *LLMCandidateHTTP) (HTTPRequestSpec, bool) {
	if in == nil {
		return HTTPRequestSpec{}, false
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	switch method {
	case "", "GET":
		method = "GET"
	case "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
	default:
		return HTTPRequestSpec{}, false
	}

	reqTarget := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(in.Target))
	if reqTarget == "" {
		reqTarget = "/"
	}
	if strings.Contains(reqTarget, "://") || strings.ContainsAny(reqTarget, " \t\v\f") {
		return HTTPRequestSpec{}, false
	}
	if !strings.HasPrefix(reqTarget, "/") {
		reqTarget = "/" + reqTarget
	}
	if len(reqTarget) > MaxLLMPayloadBytes {
		reqTarget = reqTarget[:MaxLLMPayloadBytes]
	}
	parsedURI, err := url.ParseRequestURI(reqTarget)
	if err != nil || parsedURI.Scheme != "" || parsedURI.Host != "" {
		return HTTPRequestSpec{}, false
	}

	var headers map[string]string
	if len(in.Headers) > 0 {
		headers = make(map[string]string)
		for k, v := range in.Headers {
			if len(headers) >= MaxLLMHeaders {
				break
			}
			cleanK := sanitizeHTTPHeaderToken(k, MaxLLMHeaderBytes)
			if cleanK == "" {
				continue
			}
			cleanV := sanitizeHTTPHeaderValue(v, MaxLLMHeaderBytes)
			headers[cleanK] = cleanV
		}
	}

	var body []byte
	if len(in.Body) > 0 {
		b := in.Body
		if len(b) > MaxLLMPayloadBytes {
			b = b[:MaxLLMPayloadBytes]
		}
		body = []byte(b)
	}

	return HTTPRequestSpec{
		Method:  method,
		Target:  reqTarget,
		Headers: headers,
		Body:    body,
	}, true
}

func sanitizeHTTPHeaderToken(s string, maxLen int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlphaNum || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func sanitizeHTTPHeaderValue(s string, maxLen int) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\x00' || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return truncateUTF8(clean, maxLen)
}

func sanitizeLLMClass(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ClassLLMBranchProbe
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 48; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			b.WriteByte(c)
		}
	}
	out := b.String()
	if out == "" {
		return ClassLLMBranchProbe
	}
	switch out {
	case ClassPathTraversal, ClassPathURLEncoded, ClassPathDoubleEncoded, ClassPathNFKC,
		ClassPathBackslash, ClassPathNullByte, ClassPathDriveUNC, ClassPathSensitiveTarget,
		ClassSSRFLoopback, ClassSSRFIPv4MappedV6, ClassSSRFAltIPBase, ClassSSRFMetadata,
		ClassSSRFUserinfo, ClassSSRFSchemeSmuggle, ClassSSRFPrivateNet,
		ClassAuthEmptyWhitespace, ClassAuthReDoS, ClassAuthNFKCHomoglyph,
		ClassAuthCaseDelimiter, ClassAuthTokenConfusion,
		ClassParserDeepNesting, ClassParserDuplicateJSON, ClassParserNumericUTF8,
		ClassParserEntityExpansion, ClassParserDelimiterSmuggle,
		ClassHTTPAuthStrip, ClassHTTPHPP, ClassHTTPHeaderInjection, ClassHTTPPathTraversal,
		ClassHTTPDuplicateJSON, ClassHTTPOversizedBody, ClassHTTPXSSEcho,
		ClassLLMBranchProbe:
		return out
	default:
		if strings.HasPrefix(out, "llm_") {
			return out
		}
		return "llm_" + out
	}
}

func extractJSONObject(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "```") {
		if nl := strings.IndexByte(trimmed, '\n'); nl >= 0 {
			trimmed = trimmed[nl+1:]
		}
		if end := strings.LastIndex(trimmed, "```"); end >= 0 {
			trimmed = trimmed[:end]
		}
		trimmed = strings.TrimSpace(trimmed)
	}
	start := strings.IndexByte(trimmed, '{')
	if start < 0 {
		return ""
	}
	depth := 0
	inString := false
	escaped := false
	for i := start; i < len(trimmed); i++ {
		ch := trimmed[i]
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inString = false
			}
			continue
		}
		switch ch {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return trimmed[start : i+1]
			}
		}
	}
	return ""
}
