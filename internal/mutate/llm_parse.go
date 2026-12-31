package mutate

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/bonjoski/dustbringer/internal/oracle"
)

// ParseAndBuildLLMMutations extracts JSON candidate mutations from model output,
// validates schemas/bounds, quotes all literals safely, and maps valid mutations by TargetKey.
func ParseAndBuildLLMMutations(rawJSON string, targets []oracle.TargetFunc) (map[string][]Mutation, int, error) {
	extracted := extractJSONObject(rawJSON)
	if strings.TrimSpace(extracted) == "" {
		return nil, 0, fmt.Errorf("%w: expected JSON object matching %s", ErrInvalidLLMCandidates, LLMMutationSchema)
	}
	var env llmCandidateEnvelope
	if err := json.Unmarshal([]byte(extracted), &env); err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrInvalidLLMCandidates, err)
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
