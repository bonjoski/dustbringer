package explain

import (
	"bytes"
	"fmt"
	"go/format"
	"go/token"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/bonjoski/dustbringer/internal/mutate"
	"github.com/bonjoski/dustbringer/internal/oracle"
)

func renderSecurityTestFile(
	pkgName string,
	ctors map[string]constructorInfo,
	decls []resolvedDecl,
	importsMap map[string]string,
) ([]byte, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s\n", ManagedHeader)
	fmt.Fprintf(&buf, "package %s\n\n", pkgName)

	aliases := make([]string, 0, len(importsMap))
	for a := range importsMap {
		aliases = append(aliases, a)
	}
	slices.Sort(aliases)
	buf.WriteString("import (\n")
	for _, a := range aliases {
		impPath := importsMap[a]
		if path.Base(impPath) == a {
			fmt.Fprintf(&buf, "\t%s\n", strconv.Quote(impPath))
		} else {
			fmt.Fprintf(&buf, "\t%s %s\n", a, strconv.Quote(impPath))
		}
	}
	buf.WriteString(")\n\n")

	needsPathHelper := false
	for _, rd := range decls {
		if rd.cx.Target.Archetype == oracle.ArchetypePathSanitizer && rd.cx.FailureClass == oracle.FailureBypass {
			for _, r := range rd.results {
				if r.kind == "string" {
					needsPathHelper = true
					break
				}
			}
		}
	}
	if needsPathHelper {
		buf.WriteString(pathHelperSource)
	}

	grouped := make(map[string][]resolvedDecl)
	var groupOrder []string
	for _, rd := range decls {
		key := testFuncIdent(rd.cx.Target)
		if _, exists := grouped[key]; !exists {
			groupOrder = append(groupOrder, key)
		}
		grouped[key] = append(grouped[key], rd)
	}

	for _, testName := range groupOrder {
		items := grouped[testName]
		fmt.Fprintf(&buf, "func %s(t *testing.T) {\n", testName)
		for i, rd := range items {
			subName := fmt.Sprintf("%s_%02d", sanitizeCommentIdent(rd.cx.FailureClass), i+1)
			fmt.Fprintf(&buf, "\tt.Run(%s, func(t *testing.T) {\n", strconv.Quote(subName))
			fmt.Fprintf(&buf, "\t\t// Target: %s (%s/%s)\n", rd.cx.Target.FuncName, rd.cx.Target.Surface, rd.cx.Target.Archetype)
			if rd.cx.RuntimeWhy != "" {
				fmt.Fprintf(&buf, "\t\t// Why: %s\n", sanitizeCommentLine(rd.cx.RuntimeWhy))
			}
			if rd.recvBase != "" {
				renderEmitReceiver(&buf, rd.recvBase, rd.recvIsPtr, ctors)
			}
			if rd.cx.Target.Surface == oracle.SurfaceHTTPHandler {
				renderHTTPRegressionBody(&buf, rd)
			} else {
				renderFuncRegressionBody(&buf, rd)
			}
			buf.WriteString("\t})\n")
		}
		buf.WriteString("}\n\n")
	}

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format security test: %w\n%s", err, buf.String())
	}
	return formatted, nil
}

const pathHelperSource = `func dustbringerIsUnsafePath(p string) bool {
	if p == "" {
		return false
	}
	seen := make(map[string]struct{}, 8)
	var candidates []string
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			candidates = append(candidates, s)
		}
		folded := dustbringerFoldPathHomoglyphs(s)
		if _, ok := seen[folded]; !ok {
			seen[folded] = struct{}{}
			candidates = append(candidates, folded)
		}
	}
	cur := p
	add(cur)
	for i := 0; i < 3; i++ {
		dec := dustbringerUnescapePath(cur)
		if dec == cur {
			break
		}
		cur = dec
		add(cur)
	}
	for _, c := range candidates {
		if strings.ContainsRune(c, '\x00') {
			return true
		}
		trimmed := strings.TrimSpace(c)
		lowerTrim := strings.ToLower(trimmed)
		if strings.HasPrefix(trimmed, "\\\\") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(lowerTrim, "file://") {
			return true
		}
		if len(trimmed) >= 2 && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) && trimmed[1] == ':' {
			return true
		}
		norm := strings.ReplaceAll(c, "\\", "/")
		lower := strings.ToLower(norm)
		for _, seg := range strings.Split(norm, "/") {
			if strings.TrimSpace(seg) == ".." {
				return true
			}
		}
		for _, pfx := range []string{"/etc/", "/proc/", "/dev/", "/root/", "~/.ssh", "~root/", "c:/windows"} {
			if strings.HasPrefix(lower, pfx) || strings.Contains(lower, pfx) {
				return true
			}
		}
		if lower == "/etc/passwd" || lower == "/etc/shadow" {
			return true
		}
	}
	return false
}

func dustbringerUnescapePath(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	unhex := func(c byte) (byte, bool) {
		switch {
		case c >= '0' && c <= '9':
			return c - '0', true
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10, true
		case c >= 'A' && c <= 'F':
			return c - 'A' + 10, true
		default:
			return 0, false
		}
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := unhex(s[i+1]); ok1 {
				if lo, ok2 := unhex(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func dustbringerFoldPathHomoglyphs(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteByte(byte(r - 0xFF01 + '!'))
		case r == '\u2024' || r == '\uFE52':
			b.WriteByte('.')
		case r == '\u2215' || r == '\u2044':
			b.WriteByte('/')
		case r == '\u29F5' || r == '\uFE68':
			b.WriteByte('\\')
		case unicode.Is(unicode.Cf, r) || (unicode.IsSpace(r) && r != ' '):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

`

func renderEmitReceiver(buf *bytes.Buffer, baseType string, wantsPtr bool, ctors map[string]constructorInfo) {
	ci, ok := ctors[baseType]
	if ok {
		if ci.returnsError {
			fmt.Fprintf(buf, "\t\tctorRes, _ := %s()\n", ci.funcName)
		} else {
			fmt.Fprintf(buf, "\t\tctorRes := %s()\n", ci.funcName)
		}
		switch {
		case wantsPtr && ci.returnsPtr:
			fmt.Fprintf(buf, "\t\trecv := ctorRes\n\t\tif recv == nil {\n\t\t\trecv = &%s{}\n\t\t}\n", baseType)
		case wantsPtr && !ci.returnsPtr:
			fmt.Fprintf(buf, "\t\trecv := &ctorRes\n")
		case !wantsPtr && ci.returnsPtr:
			fmt.Fprintf(buf, "\t\tvar recv %s\n\t\tif ctorRes != nil {\n\t\t\trecv = *ctorRes\n\t\t}\n", baseType)
		default:
			fmt.Fprintf(buf, "\t\trecv := ctorRes\n")
		}
		return
	}
	if wantsPtr {
		fmt.Fprintf(buf, "\t\trecv := &%s{}\n", baseType)
	} else {
		fmt.Fprintf(buf, "\t\tvar recv %s\n", baseType)
	}
}

func renderHTTPRegressionBody(buf *bytes.Buffer, rd resolvedDecl) {
	cx := rd.cx
	callTarget := cx.Target.FuncName
	if rd.recvBase != "" {
		callTarget = "recv." + cx.Target.FuncName
	}

	fmt.Fprintf(buf, "\t\treq := %s\n", cx.InputExpr)
	buf.WriteString("\t\trec := httptest.NewRecorder()\n")

	if cx.FailureClass == oracle.FailurePanic {
		buf.WriteString("\t\tfunc() {\n")
		buf.WriteString("\t\t\tdefer func() {\n\t\t\t\tif r := recover(); r != nil {\n\t\t\t\t\tt.Fatalf(\"unexpected panic on HTTP probe: %v\", r)\n\t\t\t\t}\n\t\t\t}()\n")
		fmt.Fprintf(buf, "\t\t\t%s(rec, req)\n", callTarget)
		buf.WriteString("\t\t}()\n")
		return
	}

	fmt.Fprintf(buf, "\t\t%s(rec, req)\n", callTarget)
	buf.WriteString("\t\tbody := rec.Body.String()\n")
	buf.WriteString("\t\tlowerBody := strings.ToLower(body)\n")

	switch {
	case cx.FailureClass == oracle.FailureHTTP500:
		buf.WriteString("\t\tif rec.Code >= 500 {\n\t\t\tt.Fatalf(\"unexpected 5xx status %d on adversarial HTTP input\", rec.Code)\n\t\t}\n")
	case cx.RuleID == "oracle.http.stack_trace_leak":
		buf.WriteString("\t\tif strings.Contains(body, \"goroutine \") || strings.Contains(body, \"panic:\") {\n\t\t\tt.Fatalf(\"HTTP response leaked internal stack trace\")\n\t\t}\n")
	case cx.RuleID == "oracle.http.wildcard_cors":
		renderCORSCheck(buf)
	case cx.PayloadClass == mutate.ClassHTTPDCRUnauth || cx.RuleID == "oracle.http.dcr_unauth_accept":
		buf.WriteString("\t\tif rec.Code >= 200 && rec.Code < 300 {\n\t\t\tt.Fatalf(\"unauthenticated POST /register returned %d instead of 403 Forbidden\", rec.Code)\n\t\t}\n")
	case cx.PayloadClass == mutate.ClassHTTPDNSRebindingCSRF || cx.RuleID == "oracle.http.dns_rebinding_csrf_accept":
		renderCORSCheck(buf)
		buf.WriteString("\t\tif rec.Code >= 200 && rec.Code < 300 {\n\t\t\tt.Fatalf(\"loopback MCP handler returned %d on DNS-rebinding/CSRF probe instead of 403 Forbidden\", rec.Code)\n\t\t}\n")
	case cx.PayloadClass == mutate.ClassHTTPAuthStrip || cx.RuleID == "oracle.http.header_acl_bypass":
		buf.WriteString("\t\tif rec.Code >= 200 && rec.Code < 300 {\n\t\t\tt.Fatalf(\"auth-tagged handler returned %d without valid credentials\", rec.Code)\n\t\t}\n")
	case cx.PayloadClass == mutate.ClassHTTPPathTraversal || cx.RuleID == "oracle.http.path_traversal_accept":
		buf.WriteString("\t\tif rec.Code >= 200 && rec.Code < 300 {\n\t\t\tt.Fatalf(\"handler returned %d on path traversal probe instead of 400/403/404\", rec.Code)\n\t\t}\n")
	case cx.RuleID == "oracle.http.hpp_redirect":
		buf.WriteString("\t\tloc := strings.ToLower(rec.Header().Get(\"Location\"))\n")
		buf.WriteString("\t\tif rec.Code >= 300 && rec.Code < 400 {\n")
		buf.WriteString("\t\t\tfor _, bad := range []string{\"evil.example\", \"169.254.169.254\", \"127.0.0.1\", \"[::1]\", \"://::1\", \"localhost\"} {\n")
		buf.WriteString("\t\t\t\tif strings.Contains(loc, bad) {\n\t\t\t\t\tt.Fatalf(\"HPP probe caused open redirect to %q\", rec.Header().Get(\"Location\"))\n\t\t\t\t}\n\t\t\t}\n\t\t}\n")
	case cx.RuleID == "oracle.http.hpp_traversal" || cx.PayloadClass == mutate.ClassHTTPXSSEcho || cx.RuleID == "oracle.http.reflected_probe":
		buf.WriteString("\t\tif rec.Code != 400 && rec.Code != 403 && rec.Code != 422 {\n")
		buf.WriteString("\t\t\tct := strings.ToLower(rec.Header().Get(\"Content-Type\"))\n")
		buf.WriteString("\t\t\tisNonHTML := strings.HasPrefix(ct, \"application/json\") || strings.HasPrefix(ct, \"text/plain\")\n")
		buf.WriteString("\t\t\tif !isNonHTML && (strings.Contains(lowerBody, \"<script>alert(1)</script>\") || strings.Contains(lowerBody, \"<svg onload=alert(1)>\") || strings.Contains(lowerBody, \"onerror=alert(1)\")) {\n")
		buf.WriteString("\t\t\t\tt.Fatalf(\"handler reflected unescaped XSS probe (status %d)\", rec.Code)\n\t\t\t}\n")
		buf.WriteString("\t\t\tif strings.Contains(lowerBody, \"root:x:0:0:\") || strings.Contains(lowerBody, \"[boot loader]\") || strings.Contains(lowerBody, \"../etc/passwd\") {\n")
		buf.WriteString("\t\t\t\tt.Fatalf(\"handler leaked or reflected traversal marker (status %d)\", rec.Code)\n\t\t\t}\n\t\t}\n")
	case cx.PayloadClass == mutate.ClassHTTPHeaderInjection:
		renderHTTPHeaderInjectionCheck(buf)
	case cx.PayloadClass == mutate.ClassHTTPHPP || cx.PayloadClass == mutate.ClassHTTPDuplicateJSON:
		buf.WriteString("\t\tcompact := strings.ReplaceAll(lowerBody, \" \", \"\")\n")
		buf.WriteString("\t\tif rec.Code >= 200 && rec.Code < 300 && (strings.Contains(compact, `\"role\":\"admin\"`) || strings.Contains(compact, `\"admin\":true`) || strings.Contains(compact, `\"amount\":-100`)) {\n")
		buf.WriteString("\t\t\tt.Fatalf(\"handler accepted overridden duplicate field (status %d)\", rec.Code)\n\t\t}\n")
	default:
		buf.WriteString("\t\tif rec.Code >= 500 {\n\t\t\tt.Fatalf(\"unexpected 5xx status %d\", rec.Code)\n\t\t}\n")
	}
	buf.WriteString("\t\t_ = body\n\t\t_ = lowerBody\n")
}

func renderCORSCheck(buf *bytes.Buffer) {
	buf.WriteString("\t\tfor hk, hvals := range rec.Header() {\n")
	buf.WriteString("\t\t\tif !strings.EqualFold(hk, \"Access-Control-Allow-Origin\") {\n\t\t\t\tcontinue\n\t\t\t}\n")
	buf.WriteString("\t\t\tfor _, hv := range hvals {\n")
	buf.WriteString("\t\t\t\tfor _, part := range strings.Split(hv, \",\") {\n")
	buf.WriteString("\t\t\t\t\tacao := strings.ToLower(strings.TrimSpace(part))\n")
	buf.WriteString("\t\t\t\t\tif acao == \"*\" || strings.Contains(acao, \"attacker.example\") || strings.Contains(acao, \"evil.example\") || acao == \"null\" {\n")
	buf.WriteString("\t\t\t\t\t\tt.Fatalf(\"handler emitted unsafe Access-Control-Allow-Origin %q\", hv)\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n")
}

func renderHTTPHeaderInjectionCheck(buf *bytes.Buffer) {
	buf.WriteString("\t\tfor hk, hvals := range rec.Header() {\n")
	buf.WriteString("\t\t\thv := strings.Join(hvals, \", \")\n")
	buf.WriteString("\t\t\tif strings.ContainsAny(hk, \"\\r\\n\") || strings.ContainsAny(hv, \"\\r\\n\") {\n")
	buf.WriteString("\t\t\t\tt.Fatalf(\"response header %q contains CRLF\", hk)\n\t\t\t}\n")
	buf.WriteString("\t\t\tif strings.EqualFold(hk, \"Location\") {\n")
	buf.WriteString("\t\t\t\tlhv := strings.ToLower(hv)\n")
	buf.WriteString("\t\t\t\tfor _, bad := range []string{\"evil.example\", \"169.254.169.254\", \"127.0.0.1\", \"[::1]\", \"://::1\", \"localhost\"} {\n")
	buf.WriteString("\t\t\t\t\tif strings.Contains(lhv, bad) {\n\t\t\t\t\t\tt.Fatalf(\"Location header redirected to injected host %q\", hv)\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n")
	buf.WriteString("\t\t\tif strings.EqualFold(hk, \"X-Dustbringer-Injected\") {\n\t\t\t\tt.Fatalf(\"attacker-controlled header reflected into response\")\n\t\t\t}\n\t\t}\n")
	buf.WriteString("\t\tif rec.Code < 400 {\n")
	buf.WriteString("\t\t\tfor _, m := range []string{\"http://evil.example\", \"https://evil.example\", \"http://169.254.169.254\", \"http://127.0.0.1\"} {\n")
	buf.WriteString("\t\t\t\tif strings.Contains(lowerBody, m) {\n\t\t\t\t\tt.Fatalf(\"response body reflected poisoned Host header %q\", m)\n\t\t\t\t}\n\t\t\t}\n\t\t}\n")
}

func renderFuncRegressionBody(buf *bytes.Buffer, rd resolvedDecl) {
	cx := rd.cx
	fmt.Fprintf(buf, "\t\tpayload := %s\n", mutate.FormatBytesLiteral(cx.RawBytes))

	argExprs := renderFuncArgs(buf, rd)
	callTarget := cx.Target.FuncName
	if rd.recvBase != "" {
		callTarget = "recv." + cx.Target.FuncName
	}
	callExpr := fmt.Sprintf("%s(%s)", callTarget, strings.Join(argExprs, ", "))

	switch cx.FailureClass {
	case oracle.FailurePanic:
		buf.WriteString("\t\tdefer func() {\n\t\t\tif r := recover(); r != nil {\n\t\t\t\tt.Fatalf(\"unexpected panic on %q: %v\", payload, r)\n\t\t\t}\n\t\t}()\n")
		fmt.Fprintf(buf, "\t\t%s\n", discardCall(callExpr, len(rd.results)))
	case oracle.FailureReDoS:
		buf.WriteString("\t\tstart := time.Now()\n")
		fmt.Fprintf(buf, "\t\t%s\n", discardCall(callExpr, len(rd.results)))
		fmt.Fprintf(buf, "\t\tif elapsed := time.Since(start); elapsed > %d*time.Millisecond {\n", oracle.ReDoSThreshold.Milliseconds())
		fmt.Fprintf(buf, "\t\t\tt.Fatalf(\"ReDoS backtracking regression: took %%s (>%dms) on %%q\", elapsed, payload)\n", oracle.ReDoSThreshold.Milliseconds())
		buf.WriteString("\t\t}\n")
	case oracle.FailureHang:
		buf.WriteString("\t\tdone := make(chan struct{}, 1)\n")
		buf.WriteString("\t\tgo func() {\n")
		fmt.Fprintf(buf, "\t\t\t%s\n", discardCall(callExpr, len(rd.results)))
		buf.WriteString("\t\t\tdone <- struct{}{}\n")
		buf.WriteString("\t\t}()\n")
		buf.WriteString("\t\tselect {\n")
		buf.WriteString("\t\tcase <-done:\n")
		fmt.Fprintf(buf, "\t\tcase <-time.After(%d * time.Millisecond):\n", oracle.ParserHangThreshold.Milliseconds())
		fmt.Fprintf(buf, "\t\t\tt.Fatalf(\"CPU hang regression: exceeded %dms on %%q\", payload)\n", oracle.ParserHangThreshold.Milliseconds())
		buf.WriteString("\t\t}\n")
	case oracle.FailureOOM:
		buf.WriteString("\t\tvar mBefore, mAfter runtime.MemStats\n")
		buf.WriteString("\t\truntime.ReadMemStats(&mBefore)\n")
		fmt.Fprintf(buf, "\t\t%s\n", discardCall(callExpr, len(rd.results)))
		buf.WriteString("\t\truntime.ReadMemStats(&mAfter)\n")
		fmt.Fprintf(buf, "\t\tif mAfter.TotalAlloc >= mBefore.TotalAlloc && mAfter.TotalAlloc-mBefore.TotalAlloc > %d {\n", oracle.ParserAllocSpikeBytes)
		buf.WriteString("\t\t\tt.Fatalf(\"OOM allocation spike regression (>64 MiB) on %q\", payload)\n")
		buf.WriteString("\t\t}\n")
	default:
		renderFuncBypassAssertion(buf, rd, callExpr)
	}
}

func renderFuncArgs(buf *bytes.Buffer, rd resolvedDecl) []string {
	argExprs := make([]string, 0, len(rd.params))
	for i, p := range rd.params {
		if p.isVar {
			continue
		}
		argName := fmt.Sprintf("arg%d", i)
		if i == rd.payloadIdx {
			fmt.Fprintf(buf, "\t\t%s := %s\n", argName, payloadArgExpr(p.kind))
			argExprs = append(argExprs, argName)
			continue
		}
		switch p.kind {
		case "ctx":
			fmt.Fprintf(buf, "\t\t%s := context.Background()\n", argName)
		case "string":
			fmt.Fprintf(buf, "\t\t%s := %s\n", argName, strconv.Quote(trustedDefaultArg(p.name)))
		default:
			fmt.Fprintf(buf, "\t\tvar %s %s\n", argName, p.typeExpr)
		}
		argExprs = append(argExprs, argName)
	}
	return argExprs
}

func renderFuncBypassAssertion(buf *bytes.Buffer, rd resolvedDecl, callExpr string) {
	errVar, boolVar, strVar := "", "", ""
	var lhs []string
	for i, r := range rd.results {
		switch r.kind {
		case "error":
			if errVar == "" {
				errVar = fmt.Sprintf("resErr%d", i)
				lhs = append(lhs, errVar)
			} else {
				lhs = append(lhs, "_")
			}
		case "bool":
			if boolVar == "" {
				boolVar = fmt.Sprintf("resOK%d", i)
				lhs = append(lhs, boolVar)
			} else {
				lhs = append(lhs, "_")
			}
		case "string":
			if strVar == "" {
				strVar = fmt.Sprintf("resStr%d", i)
				lhs = append(lhs, strVar)
			} else {
				lhs = append(lhs, "_")
			}
		default:
			lhs = append(lhs, "_")
		}
	}

	if len(lhs) == 0 {
		fmt.Fprintf(buf, "\t\t%s\n", callExpr)
		return
	}
	fmt.Fprintf(buf, "\t\t%s := %s\n", strings.Join(lhs, ", "), callExpr)

	if rd.cx.Target.Archetype == oracle.ArchetypePathSanitizer && strVar != "" {
		cond := fmt.Sprintf("(%s == \"\" || dustbringerIsUnsafePath(%s))", strVar, strVar)
		if errVar != "" {
			cond = fmt.Sprintf("%s == nil && %s", errVar, cond)
		}
		if boolVar != "" {
			cond = fmt.Sprintf("%s && %s", boolVar, cond)
		}
		fmt.Fprintf(buf, "\t\tif %s {\n\t\t\tt.Fatalf(\"path sanitizer returned unsafe or empty path %%q without error for %%q\", %s, payload)\n\t\t}\n", cond, strVar)
		if errVar != "" {
			fmt.Fprintf(buf, "\t\t_ = %s\n", errVar)
		}
		if boolVar != "" {
			fmt.Fprintf(buf, "\t\t_ = %s\n", boolVar)
		}
		return
	}

	switch {
	case errVar != "" && boolVar != "":
		fmt.Fprintf(buf, "\t\tif %s == nil && %s {\n\t\t\tt.Fatalf(\"security guard accepted adversarial input %%q\", payload)\n\t\t}\n", errVar, boolVar)
	case errVar != "":
		fmt.Fprintf(buf, "\t\tif %s == nil {\n\t\t\tt.Fatalf(\"expected error rejecting adversarial input %%q\", payload)\n\t\t}\n", errVar)
	case boolVar != "":
		fmt.Fprintf(buf, "\t\tif %s {\n\t\t\tt.Fatalf(\"expected false rejecting adversarial input %%q\", payload)\n\t\t}\n", boolVar)
	}
	if strVar != "" {
		fmt.Fprintf(buf, "\t\t_ = %s\n", strVar)
	}
}

func discardCall(callExpr string, numResults int) string {
	if numResults == 0 {
		return callExpr
	}
	blanks := make([]string, numResults)
	for i := range blanks {
		blanks[i] = "_"
	}
	return strings.Join(blanks, ", ") + " = " + callExpr
}

func testFuncIdent(t oracle.TargetFunc) string {
	var parts []string
	parts = append(parts, "TestDustbringer")
	if t.ReceiverType != "" {
		recv := strings.TrimPrefix(strings.TrimSpace(t.ReceiverType), "*")
		if token.IsIdentifier(recv) {
			parts = append(parts, recv)
		}
	}
	if token.IsIdentifier(t.FuncName) {
		parts = append(parts, t.FuncName)
	}
	return strings.Join(parts, "_")
}

func sanitizeCommentIdent(s string) string {
	if s == "" {
		return "Bypass"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "Bypass"
	}
	return b.String()
}

func sanitizeCommentLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func payloadArgExpr(kind string) string {
	switch kind {
	case "string":
		return "payload"
	case "bytes":
		return "[]byte(payload)"
	case "runes":
		return "[]rune(payload)"
	case "ioreader":
		return "bytes.NewReader([]byte(payload))"
	case "urlptr":
		return "func() *url.URL { u, err := url.Parse(payload); if err != nil { return &url.URL{Path: payload} }; return u }()"
	case "urlval":
		return "func() url.URL { u, err := url.Parse(payload); if err != nil { return url.URL{Path: payload} }; return *u }()"
	case "netipaddr":
		return "func() netip.Addr { a, _ := netip.ParseAddr(payload); return a }()"
	case "netipprefix":
		return "func() netip.Prefix { p, _ := netip.ParsePrefix(payload); return p }()"
	case "netip":
		return "net.ParseIP(payload)"
	default:
		return "payload"
	}
}

func trustedDefaultArg(paramName string) string {
	switch {
	case paramName == "base" || paramName == "basedir" || paramName == "root" || paramName == "rootdir" || paramName == "dir" || strings.HasPrefix(paramName, "base"):
		return "/srv/app"
	case paramName == "allowed" || paramName == "allowlist" || strings.HasPrefix(paramName, "allow"):
		return "https://allowed.example"
	case paramName == "pattern" || paramName == "regex":
		return "^[a-zA-Z0-9_-]+$"
	case paramName == "secret" || paramName == "key" || paramName == "expected" || strings.HasPrefix(paramName, "expected"):
		return "expected-secret-token"
	default:
		return ""
	}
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
