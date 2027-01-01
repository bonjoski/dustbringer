package mutate

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/dustbringer/internal/oracle"
	"github.com/bonjoski/kit/redact"
)

const (
	// DefaultMutationTokenTTL is the lifetime of a single-use HMAC-bound mutation eval_token.
	DefaultMutationTokenTTL = 15 * time.Minute

	// MutationSubmitTool is the canonical MCP tool that accepts host-evaluated counterfactual candidates.
	MutationSubmitTool = "dustbringer_mutate_submit"

	// MutationPrepareTool is the canonical MCP tool that emits bounded branch prompts + eval_token.
	MutationPrepareTool = "dustbringer_mutate_prepare"

	mutationTokenPrefix = "dbmut1"
	mutationReplayCount = 16
	hmacKeyFileName     = "llm-hmac.key"
	replayFileName      = "llm-replay.json"
	replayLockFileName  = "llm-replay.lock"
	maxReplayEntries    = 512
)

var (
	// ErrMutationTokenInvalid indicates a malformed, untrusted, or signature-mismatched eval_token.
	ErrMutationTokenInvalid = errors.New("mutation eval_token invalid or forged")
	// ErrMutationTokenExpired indicates an eval_token has passed its expiration timestamp.
	ErrMutationTokenExpired = errors.New("mutation eval_token expired")
	// ErrMutationTokenReplayed indicates an eval_token was already redeemed.
	ErrMutationTokenReplayed = errors.New("mutation eval_token already redeemed (replay rejected)")
	// ErrMutationTokenTargetMismatch indicates submitted targets do not match the bound eval_token.
	ErrMutationTokenTargetMismatch = errors.New("mutation eval_token target set mismatch")
	// ErrUnsafeStateDir indicates a symlink or unsafe permissions in the evaluator state directory.
	ErrUnsafeStateDir = errors.New("unsafe evaluator state directory (fail-closed)")
)

// MutationTokenClaims represents the HMAC-SHA512 signed payload of a zero-key MCP eval_token.
type MutationTokenClaims struct {
	TokenID      string    `json:"tid"`
	DiffBase     string    `json:"diff,omitempty"`
	TargetKeys   []string  `json:"targets"`
	PromptSHA512 string    `json:"psha"`
	IssuedAt     time.Time `json:"iat"`
	ExpiresAt    time.Time `json:"exp"`
}

// PrepareMutationOptions configures zero-key host-evaluated branch-mutation prompt preparation.
type PrepareMutationOptions struct {
	RepoDir  string
	DiffBase string
	Targets  []oracle.TargetFunc
}

// PreparedMutationBundle is returned by --llm-prepare and dustbringer_mutate_prepare.
type PreparedMutationBundle struct {
	EvalToken    string                `json:"eval_token,omitempty"`
	Skipped      bool                  `json:"skipped"`
	SkipReason   string                `json:"skip_reason,omitempty"`
	ExpiresAt    time.Time             `json:"expires_at,omitempty"`
	DiffBase     string                `json:"diff_base,omitempty"`
	TargetCount  int                   `json:"target_count"`
	TargetKeys   []string              `json:"target_keys,omitempty"`
	PromptBytes  int                   `json:"prompt_bytes"`
	SystemPrompt string                `json:"system_prompt,omitempty"`
	UserPrompt   string                `json:"user_prompt,omitempty"`
	OutputSchema string                `json:"output_schema,omitempty"`
	SubmitTool   string                `json:"submit_tool,omitempty"`
	Contexts     []BranchTargetContext `json:"contexts,omitempty"`
}

// SubmitMutationResult captures verified host-evaluated candidate mutations mapped by TargetKey.
type SubmitMutationResult struct {
	DiffBase          string                `json:"diff_base,omitempty"`
	TargetKeys        []string              `json:"target_keys"`
	AddedCount        int                   `json:"added_count"`
	MutationsByTarget map[string][]Mutation `json:"mutations_by_target"`
}

type mutationReplayShard struct {
	mu   sync.Mutex
	used map[string]time.Time
}

// HostMutationEvaluator compiles <4 KiB <untrusted_artifact>-fenced AST branch packets
// and verifies single-use HMAC-SHA512 eval_tokens for zero-API-key MCP prepare/submit.
type HostMutationEvaluator struct {
	stateDir     string
	signingKey   redact.Secret[[]byte]
	ttl          time.Duration
	nowFn        func() time.Time
	persistMu    sync.Mutex
	replayShards [mutationReplayCount]mutationReplayShard
}

// NewHostMutationEvaluator constructs an evaluator using an ephemeral in-memory 256-bit
// CSPRNG key (when stateDir == "") or a 0600 key inside stateDir for cross-process CLI parity.
func NewHostMutationEvaluator(stateDir string) (*HostMutationEvaluator, error) {
	var key []byte
	cleanState := strings.TrimSpace(stateDir)
	if cleanState != "" {
		abs, err := ensureSecureEvaluatorStateDir(cleanState)
		if err != nil {
			return nil, err
		}
		cleanState = abs
		key, err = loadOrCreateHMACKey(abs)
		if err != nil {
			return nil, err
		}
	} else {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate ephemeral mutation HMAC key: %w", err)
		}
	}

	ev := &HostMutationEvaluator{
		stateDir:   cleanState,
		signingKey: redact.NewSecret(key),
		ttl:        DefaultMutationTokenTTL,
		nowFn:      time.Now,
	}
	for i := range ev.replayShards {
		ev.replayShards[i].used = make(map[string]time.Time)
	}
	return ev, nil
}

// SetTTL overrides the eval_token TTL (primarily for testing).
func (e *HostMutationEvaluator) SetTTL(d time.Duration) {
	if d > 0 {
		e.ttl = d
	}
}

// SetNowFunc overrides the clock source (primarily for deterministic expiry tests).
func (e *HostMutationEvaluator) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		e.nowFn = fn
	}
}

func (e *HostMutationEvaluator) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn().UTC()
	}
	return time.Now().UTC()
}

// Prepare extracts sanitized AST branch contexts inside os.OpenRoot, builds a <4 KiB
// <untrusted_artifact>-fenced prompt packet, and mints a single-use HMAC-SHA512 eval_token.
func (e *HostMutationEvaluator) Prepare(opts PrepareMutationOptions) (*PreparedMutationBundle, error) {
	sortedTargets := oracle.SortTargets(opts.Targets)
	if len(sortedTargets) == 0 {
		return &PreparedMutationBundle{
			Skipped:     true,
			SkipReason:  "no_targets_discovered",
			DiffBase:    opts.DiffBase,
			TargetCount: 0,
			TargetKeys:  []string{},
		}, nil
	}

	contexts, err := ExtractBranchContexts(opts.RepoDir, sortedTargets)
	if err != nil {
		return nil, err
	}

	sysPrompt, userPrompt, promptBytes := BuildBranchPromptPacket(contexts)
	targetKeys := make([]string, len(contexts))
	for i, c := range contexts {
		targetKeys[i] = c.TargetKey
	}
	slices.Sort(targetKeys)

	promptSum := sha512.Sum512([]byte(sysPrompt + "\n" + userPrompt))
	tidBytes := make([]byte, 12)
	if _, err := rand.Read(tidBytes); err != nil {
		return nil, fmt.Errorf("generate mutation token ID: %w", err)
	}

	now := e.now()
	exp := now.Add(e.ttl)
	claims := MutationTokenClaims{
		TokenID:      "mtok_" + hex.EncodeToString(tidBytes),
		DiffBase:     opts.DiffBase,
		TargetKeys:   targetKeys,
		PromptSHA512: hex.EncodeToString(promptSum[:]),
		IssuedAt:     now,
		ExpiresAt:    exp,
	}
	token, err := e.signToken(claims)
	if err != nil {
		return nil, err
	}

	return &PreparedMutationBundle{
		EvalToken:    token,
		Skipped:      false,
		ExpiresAt:    exp,
		DiffBase:     opts.DiffBase,
		TargetCount:  len(contexts),
		TargetKeys:   targetKeys,
		PromptBytes:  promptBytes,
		SystemPrompt: sysPrompt,
		UserPrompt:   userPrompt,
		OutputSchema: LLMMutationSchema,
		SubmitTool:   MutationSubmitTool,
		Contexts:     contexts,
	}, nil
}

// Submit verifies the single-use HMAC-SHA512 eval_token (falling back to rawJSON's embedded
// eval_token when evalToken is empty), validates candidate JSON against the bound targets,
// and returns sanitized literal-quoted Mutations grouped by TargetKey.
func (e *HostMutationEvaluator) Submit(evalToken, rawJSON string, targets []oracle.TargetFunc) (*SubmitMutationResult, error) {
	tok := strings.TrimSpace(evalToken)
	if tok == "" {
		extracted := extractJSONObject(rawJSON)
		if extracted != "" {
			var probe struct {
				EvalToken string `json:"eval_token"`
			}
			if err := json.Unmarshal([]byte(extracted), &probe); err == nil {
				tok = strings.TrimSpace(probe.EvalToken)
			}
		}
	}

	claims, err := e.verifyAndRedeemToken(tok, targets)
	if err != nil {
		return nil, err
	}

	byTarget, count, err := ParseAndBuildLLMMutations(rawJSON, targets)
	if err != nil {
		return nil, err
	}

	return &SubmitMutationResult{
		DiffBase:          claims.DiffBase,
		TargetKeys:        claims.TargetKeys,
		AddedCount:        count,
		MutationsByTarget: byTarget,
	}, nil
}

func (e *HostMutationEvaluator) signToken(claims MutationTokenClaims) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha512.New, e.signingKey.Reveal())
	mac.Write([]byte(mutationTokenPrefix + "." + encoded))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return mutationTokenPrefix + "." + encoded + "." + sig, nil
}

func (e *HostMutationEvaluator) verifyAndRedeemToken(token string, targets []oracle.TargetFunc) (*MutationTokenClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != mutationTokenPrefix {
		return nil, ErrMutationTokenInvalid
	}
	mac := hmac.New(sha512.New, e.signingKey.Reveal())
	mac.Write([]byte(parts[0] + "." + parts[1]))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[2]), []byte(expectedSig)) {
		return nil, ErrMutationTokenInvalid
	}

	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrMutationTokenInvalid
	}
	var claims MutationTokenClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, ErrMutationTokenInvalid
	}

	now := e.now()
	if now.After(claims.ExpiresAt) {
		return nil, ErrMutationTokenExpired
	}
	if strings.TrimSpace(claims.TokenID) == "" {
		return nil, ErrMutationTokenInvalid
	}

	if len(targets) > 0 {
		allowed := make(map[string]struct{}, len(claims.TargetKeys))
		for _, k := range claims.TargetKeys {
			allowed[k] = struct{}{}
		}
		for _, t := range targets {
			if _, ok := allowed[oracle.TargetKey(t)]; !ok {
				return nil, fmt.Errorf("%w: target %s not bound in eval_token", ErrMutationTokenTargetMismatch, oracle.TargetKey(t))
			}
		}
	}

	if err := e.consumeReplay(claims.TokenID, claims.ExpiresAt, now); err != nil {
		return nil, err
	}
	return &claims, nil
}

func (e *HostMutationEvaluator) consumeReplay(tokenID string, expiresAt, now time.Time) error {
	if e.stateDir != "" {
		e.persistMu.Lock()
		defer e.persistMu.Unlock()
		return consumePersistentReplay(e.stateDir, tokenID, expiresAt, now)
	}
	idx := fnv1aMutationShard(tokenID)
	shard := &e.replayShards[idx]
	shard.mu.Lock()
	defer shard.mu.Unlock()

	if prevExp, exists := shard.used[tokenID]; exists && !now.After(prevExp) {
		return ErrMutationTokenReplayed
	}
	if len(shard.used) > 256 {
		for id, exp := range shard.used {
			if now.After(exp) {
				delete(shard.used, id)
			}
		}
	}
	shard.used[tokenID] = expiresAt
	return nil
}

func fnv1aMutationShard(s string) int {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return int(h & (mutationReplayCount - 1))
}

func ensureSecureEvaluatorStateDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve state dir %q: %w", dir, err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", fmt.Errorf("create state dir %q: %w", abs, err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("lstat state dir %q: %w", abs, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("%w: %q is symlink or non-directory", ErrUnsafeStateDir, abs)
	}
	if info.Mode().Perm() != 0o700 {
		if err := os.Chmod(abs, 0o700); err != nil {
			return "", fmt.Errorf("chmod state dir %q: %w", abs, err)
		}
	}
	return abs, nil
}

func loadOrCreateHMACKey(stateDir string) ([]byte, error) {
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return nil, fmt.Errorf("open state dir root %q: %w", stateDir, err)
	}
	defer root.Close()

	for attempt := 0; attempt < 4; attempt++ {
		if linfo, err := root.Lstat(hmacKeyFileName); err == nil {
			if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
				return nil, fmt.Errorf("%w: %s is symlink or non-regular file", ErrUnsafeStateDir, hmacKeyFileName)
			}
			f, err := root.OpenFile(hmacKeyFileName, os.O_RDONLY|noFollowFlag, 0)
			if err != nil {
				return nil, fmt.Errorf("open HMAC key: %w", err)
			}
			finfo, ferr := f.Stat()
			raw, rerr := io.ReadAll(io.LimitReader(f, 128))
			_ = f.Close()
			if ferr != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
				return nil, fmt.Errorf("%w: %s changed or non-regular", ErrUnsafeStateDir, hmacKeyFileName)
			}
			if rerr != nil {
				return nil, fmt.Errorf("read HMAC key: %w", rerr)
			}
			decoded, derr := hex.DecodeString(strings.TrimSpace(string(raw)))
			if derr != nil || len(decoded) != 32 {
				return nil, fmt.Errorf("%w: malformed HMAC key in %s", ErrUnsafeStateDir, hmacKeyFileName)
			}
			return decoded, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("lstat HMAC key: %w", err)
		}

		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate HMAC key: %w", err)
		}
		f, err := root.OpenFile(hmacKeyFileName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|noFollowFlag, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return nil, fmt.Errorf("create HMAC key: %w", err)
		}
		encoded := hex.EncodeToString(key) + "\n"
		_, werr := f.WriteString(encoded)
		cerr := f.Close()
		if werr != nil || cerr != nil {
			return nil, fmt.Errorf("write HMAC key: %w", errors.Join(werr, cerr))
		}
		return key, nil
	}
	return nil, fmt.Errorf("%w: exhausted retries loading HMAC key", ErrUnsafeStateDir)
}

func consumePersistentReplay(stateDir, tokenID string, expiresAt, now time.Time) error {
	root, err := os.OpenRoot(stateDir)
	if err != nil {
		return fmt.Errorf("open state dir root %q: %w", stateDir, err)
	}
	defer root.Close()

	lock, err := acquireStateLock(root, replayLockFileName)
	if err != nil {
		return err
	}
	defer lock.release()

	used, err := readReplayLedger(root)
	if err != nil {
		return err
	}
	if prevExp, exists := used[tokenID]; exists && !now.After(prevExp) {
		return ErrMutationTokenReplayed
	}
	pruneAndRecordReplay(used, tokenID, expiresAt, now)
	return writeReplayLedger(root, used)
}

func readReplayLedger(root *os.Root) (map[string]time.Time, error) {
	used := make(map[string]time.Time)
	const maxReplayBytes = 256 * 1024
	linfo, err := root.Lstat(replayFileName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return used, nil
		}
		return nil, fmt.Errorf("%w: lstat replay ledger %s: %w", ErrUnsafeStateDir, replayFileName, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is symlink or non-regular", ErrUnsafeStateDir, replayFileName)
	}
	rf, rerr := root.OpenFile(replayFileName, os.O_RDONLY|noFollowFlag, 0)
	if rerr != nil {
		return nil, fmt.Errorf("%w: open replay ledger %s: %w", ErrUnsafeStateDir, replayFileName, rerr)
	}
	finfo, serr := rf.Stat()
	data, readErr := io.ReadAll(io.LimitReader(rf, maxReplayBytes+1))
	_ = rf.Close()
	if serr != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%w: replay ledger %s changed or non-regular", ErrUnsafeStateDir, replayFileName)
	}
	if readErr != nil {
		return nil, fmt.Errorf("%w: read replay ledger %s: %w", ErrUnsafeStateDir, replayFileName, readErr)
	}
	if len(data) > maxReplayBytes {
		return nil, fmt.Errorf("%w: replay ledger %s exceeds %d byte cap", ErrUnsafeStateDir, replayFileName, maxReplayBytes)
	}
	if len(bytesTrimSpace(data)) > 0 {
		if uerr := json.Unmarshal(data, &used); uerr != nil {
			return nil, fmt.Errorf("%w: corrupt replay ledger %s: %w", ErrUnsafeStateDir, replayFileName, uerr)
		}
	}
	return used, nil
}

func pruneAndRecordReplay(used map[string]time.Time, tokenID string, expiresAt, now time.Time) {
	for id, exp := range used {
		if now.After(exp) {
			delete(used, id)
		}
	}
	if len(used) >= maxReplayEntries {
		type entry struct {
			id  string
			exp time.Time
		}
		entries := make([]entry, 0, len(used))
		for id, exp := range used {
			entries = append(entries, entry{id: id, exp: exp})
		}
		slices.SortFunc(entries, func(a, b entry) int {
			return a.exp.Compare(b.exp)
		})
		for i := 0; i <= len(entries)-maxReplayEntries; i++ {
			delete(used, entries[i].id)
		}
	}
	used[tokenID] = expiresAt
}

func writeReplayLedger(root *os.Root, used map[string]time.Time) error {
	encoded, err := json.Marshal(used)
	if err != nil {
		return err
	}
	nonceBytes := make([]byte, 8)
	if _, err := rand.Read(nonceBytes); err != nil {
		return fmt.Errorf("generate replay temp nonce: %w", err)
	}
	tmpName := fmt.Sprintf(".%s.tmp.%d.%s", replayFileName, os.Getpid(), hex.EncodeToString(nonceBytes))
	tf, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|noFollowFlag, 0o600)
	if err != nil {
		return fmt.Errorf("create temp replay file: %w", err)
	}
	if _, werr := tf.Write(encoded); werr != nil {
		_ = tf.Close()
		_ = root.Remove(tmpName)
		return werr
	}
	if cerr := tf.Close(); cerr != nil {
		_ = root.Remove(tmpName)
		return cerr
	}
	if rerr := root.Rename(tmpName, replayFileName); rerr != nil {
		_ = root.Remove(tmpName)
		return rerr
	}
	return nil
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}
