package mutate

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/bonjoski/dustbringer/internal/oracle"
)

// Deterministic adversarial payload class identifiers used in ProofReceipts and oracles.
const (
	ClassPathTraversal       = "path_traversal"
	ClassPathURLEncoded      = "path_url_encoded"
	ClassPathDoubleEncoded   = "path_double_encoded"
	ClassPathNFKC            = "path_nfkc_homoglyph"
	ClassPathBackslash       = "path_backslash"
	ClassPathNullByte        = "path_null_byte"
	ClassPathDriveUNC        = "path_drive_unc"
	ClassPathSensitiveTarget = "path_sensitive_target"

	ClassSSRFLoopback      = "ssrf_loopback"
	ClassSSRFIPv4MappedV6  = "ssrf_ipv4_mapped_v6"
	ClassSSRFAltIPBase     = "ssrf_alt_ip_base"
	ClassSSRFMetadata      = "ssrf_metadata_link_local"
	ClassSSRFUserinfo      = "ssrf_userinfo_confusion"
	ClassSSRFSchemeSmuggle = "ssrf_scheme_smuggle"
	ClassSSRFPrivateNet    = "ssrf_private_network"

	ClassAuthEmptyWhitespace = "auth_empty_whitespace"
	ClassAuthReDoS           = "auth_redos"
	ClassAuthNFKCHomoglyph   = "auth_nfkc_homoglyph"
	ClassAuthCaseDelimiter   = "auth_case_delimiter"
	ClassAuthTokenConfusion  = "auth_token_confusion"

	ClassParserDeepNesting      = "parser_deep_nesting"
	ClassParserDuplicateJSON    = "parser_duplicate_json"
	ClassParserNumericUTF8      = "parser_numeric_utf8"
	ClassParserEntityExpansion  = "parser_entity_expansion"
	ClassParserDelimiterSmuggle = "parser_delimiter_smuggle"

	ClassHTTPAuthStrip        = "http_auth_strip"
	ClassHTTPHPP              = "http_hpp"
	ClassHTTPHeaderInjection  = "http_header_injection"
	ClassHTTPPathTraversal    = "http_path_traversal"
	ClassHTTPDuplicateJSON    = "http_duplicate_json"
	ClassHTTPOversizedBody    = "http_oversized_body"
	ClassHTTPXSSEcho          = "http_xss_echo"
	ClassHTTPDCRUnauth        = "http_dcr_unauth"
	ClassHTTPDNSRebindingCSRF = "http_dns_rebinding_csrf"

	ClassLLMBranchProbe = "llm_branch_probe"
)

// HTTPRequestSpec describes a deterministic httptest request for http_endpoint fuzzing.
type HTTPRequestSpec struct {
	Method  string            `json:"method"`
	Target  string            `json:"target"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    []byte            `json:"body,omitempty"`
}

// Mutation represents a single deterministic counterfactual test input for an archetype.
type Mutation struct {
	ID          string           `json:"id"`
	Archetype   oracle.Archetype `json:"archetype"`
	Class       string           `json:"class"`
	Description string           `json:"description"`
	RawBytes    []byte           `json:"raw_bytes"`
	InputExpr   string           `json:"input_expr"`
	HTTP        *HTTPRequestSpec `json:"http,omitempty"`
}

// Clone returns an isolated deep copy of m so concurrent workers never alias backing slices or maps.
func (m Mutation) Clone() Mutation {
	out := m
	if m.RawBytes != nil {
		out.RawBytes = make([]byte, len(m.RawBytes))
		copy(out.RawBytes, m.RawBytes)
	}
	if m.HTTP != nil {
		cp := *m.HTTP
		if m.HTTP.Body != nil {
			cp.Body = make([]byte, len(m.HTTP.Body))
			copy(cp.Body, m.HTTP.Body)
		}
		if m.HTTP.Headers != nil {
			cp.Headers = maps.Clone(m.HTTP.Headers)
		}
		out.HTTP = &cp
	}
	return out
}

// MergeMutations returns a cloned slice containing all deterministic mutations followed by
// any novel extra mutations deduplicated by (Class, InputExpr), ensuring deterministic
// grammar hits are never suppressed or overwritten.
func MergeMutations(deterministic, extra []Mutation) []Mutation {
	out := make([]Mutation, 0, len(deterministic)+len(extra))
	seen := make(map[string]struct{}, len(deterministic)+len(extra))
	for _, m := range deterministic {
		key := m.Class + "\x00" + m.InputExpr
		seen[key] = struct{}{}
		out = append(out, m.Clone())
	}
	for _, m := range extra {
		key := m.Class + "\x00" + m.InputExpr
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, m.Clone())
	}
	return out
}

// FormatBytesLiteral formats arbitrary bytes as a strict quoted Go string expression.
// Large homogeneous buffers (>256 uniform bytes) use strings.Repeat to keep generated harnesses compact.
func FormatBytesLiteral(b []byte) string {
	if len(b) > 256 && isUniformBytes(b) {
		return fmt.Sprintf("strings.Repeat(%s, %d)", strconv.Quote(string(b[:1])), len(b))
	}
	return strconv.Quote(string(b))
}

// FormatHTTPExpr formats an HTTPRequestSpec into a deterministic, self-contained Go httptest expression
// without embedding header values inside comments.
func FormatHTTPExpr(spec HTTPRequestSpec) string {
	method := spec.Method
	if method == "" {
		method = "GET"
	}
	target := spec.Target
	if target == "" {
		target = "/"
	}
	bodyExpr := "nil"
	if len(spec.Body) > 0 {
		bodyExpr = fmt.Sprintf("strings.NewReader(%s)", FormatBytesLiteral(spec.Body))
	}
	base := fmt.Sprintf("httptest.NewRequest(%s, %s, %s)", strconv.Quote(method), strconv.Quote(target), bodyExpr)
	if len(spec.Headers) == 0 {
		return base
	}
	keys := make([]string, 0, len(spec.Headers))
	for k := range spec.Headers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString("func() *http.Request { req := ")
	b.WriteString(base)
	b.WriteString("; ")
	for _, k := range keys {
		if strings.EqualFold(k, "Host") {
			fmt.Fprintf(&b, "req.Host = %s; ", strconv.Quote(spec.Headers[k]))
		}
		fmt.Fprintf(&b, "req.Header.Set(%s, %s); ", strconv.Quote(k), strconv.Quote(spec.Headers[k]))
	}
	b.WriteString("return req }()")
	return b.String()
}

func isUniformBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	first := b[0]
	for i := 1; i < len(b); i++ {
		if b[i] != first {
			return false
		}
	}
	return true
}
