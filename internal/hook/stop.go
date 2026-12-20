package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/platform"
	"github.com/tuannt/multi-anti/internal/quota"
	"github.com/tuannt/multi-anti/internal/selector"
	"github.com/tuannt/multi-anti/internal/store"
)

const (
	transcriptTailBytes     = 16 * 1024
	stopHookDedupWindow     = 15 * time.Second
	stopSwitchRefreshBudget = 4 * time.Second
	maxReasonLen            = 160
)

// HandleStop checks for quota exhaustion, auth/token expiry, or account verification blocks on Stop events,
// transitions the failing account, stages the next ready account, and records a HookSwitchSignal for the launcher.
func (h *Handler) HandleStop(ctx context.Context, stdin []byte) ([]byte, error) {
	var input HookInput
	if err := parseJSONTolerant(stdin, &input); err != nil {
		return marshalStopAllow("")
	}

	trigger, retryDur, errSnippet := detectStopSwitchError(input)
	if trigger == "" || h.store == nil {
		if h.store != nil {
			_ = RefreshStatusLineCache(ctx, h.store, h.selector, h.currentTime())
		}
		return marshalStopAllow("")
	}

	now := h.currentTime()
	paths := h.store.Paths()
	stopCtx := store.WithNoSync(ctx)
	state, err := h.store.Load(stopCtx)
	if err != nil || len(state.Accounts) == 0 {
		return marshalStopAllow("")
	}

	launchedKey := domain.AccountKey(strings.TrimSpace(os.Getenv("MULTI_ANTI_ACCOUNT")))
	nativeID, nativeCreds, hasNative := readNativeToken(paths)
	tokenKey := nativeID.Key
	rootConvID := resolveRootConversationID(input.ConversationID, input.TranscriptPath)

	if msg, alreadyAcc, skip := h.detectAlreadySwitched(paths, state, input, rootConvID, launchedKey, tokenKey, now); skip {
		h.syncSkippedStopSwitch(stopCtx, paths, state, input, rootConvID, launchedKey, alreadyAcc, trigger, retryDur, errSnippet, now)
		return marshalStopAllow(msg)
	}

	currentKey := pickFailingAccountKey(state, launchedKey, tokenKey)
	if currentKey == "" {
		return marshalStopAllow("")
	}

	if state.NativeBackup == nil {
		if _, err := h.store.EnsureNativeBackup(stopCtx); err != nil {
			return marshalStopAllow("")
		}
	}

	evalState := state
	evalState.Accounts = maps.Clone(state.Accounts)
	evalCur, ok := evalState.Accounts[currentKey]
	if !ok {
		return marshalStopAllow("")
	}
	markFailingAccountOnStop(&evalCur, evalState.Policy, input.ModelName, trigger, retryDur, errSnippet, now)
	usedAt := now
	evalCur.LastUsedAt = &usedAt
	evalState.Accounts[currentKey] = evalCur

	decision := h.selector.Evaluate(evalState, selector.EvalRequest{
		CurrentKey:  currentKey,
		TargetModel: input.ModelName,
		ForceSwitch: true,
		Now:         now,
	})

	var (
		targetAcc     domain.Account
		encoded       []byte
		finalDecision = decision
		switchOK      bool
	)
	if decision.Outcome == domain.OutcomeSwitched && decision.ToKey != "" {
		targetAcc, encoded, finalDecision, switchOK = h.prepareStopSwitchTarget(stopCtx, evalState, currentKey, input.ModelName, decision, now)
	}

	var curAcc domain.Account
	updatedState, err := h.store.Update(stopCtx, func(s *domain.StoreState) error {
		cur, exists := s.Accounts[currentKey]
		if !exists {
			return fmt.Errorf("account %q not found", currentKey)
		}
		mergeFresherNativeTokenForAccount(&cur, nativeID, nativeCreds, hasNative)
		markFailingAccountOnStop(&cur, s.Policy, input.ModelName, trigger, retryDur, errSnippet, now)
		cur.LastUsedAt = &usedAt
		s.Accounts[currentKey] = cur
		curAcc = cur

		if !switchOK {
			s.LastSwitch = &domain.SwitchAuditEntry{
				At:      now,
				Outcome: finalDecision.Outcome,
				FromKey: currentKey,
				Reason:  finalDecision.Reason,
				Pool:    finalDecision.Pool,
				Trigger: "hook_stop",
			}
			return nil
		}

		target, exists := s.Accounts[targetAcc.Key]
		if !exists {
			return fmt.Errorf("target account %q missing", targetAcc.Key)
		}
		if os.Getenv("MULTI_ANTI_ISOLATED") != "1" {
			if err := platform.WriteFileAtomicNoSyncContext(stopCtx, paths.NativeAgyTokenPath(), encoded, true); err != nil {
				return err
			}
		}
		target.LastUsedAt = &usedAt
		s.Accounts[targetAcc.Key] = target
		s.ActiveKey = targetAcc.Key
		s.LastSwitch = &domain.SwitchAuditEntry{
			At:      now,
			Outcome: domain.OutcomeSwitched,
			FromKey: currentKey,
			ToKey:   targetAcc.Key,
			Reason:  finalDecision.Reason,
			Pool:    finalDecision.Pool,
			Trigger: "hook_stop",
		}
		return nil
	})
	if err != nil {
		return marshalStopAllow("")
	}

	if !switchOK {
		_ = RefreshStatusLineCache(stopCtx, h.store, h.selector, now)
		return marshalStopAllow(formatNoneReadyReason(finalDecision, now))
	}

	signalReason := finalDecision.Reason
	switch trigger {
	case domain.SwitchTriggerAuth:
		signalReason = "auth expired: " + signalReason
	case domain.SwitchTriggerVerification:
		signalReason = "verification required: " + signalReason
	}
	_ = WriteSwitchSignal(paths, domain.HookSwitchSignal{
		ConversationID: rootConvID,
		FromKey:        currentKey,
		ToKey:          targetAcc.Key,
		Pool:           finalDecision.Pool,
		Trigger:        trigger,
		Reason:         signalReason,
		At:             now,
	})

	h.writeStatusLineCacheBestEffort(stopCtx, updatedState, targetAcc.Key, StatusLineInput{
		Model: &StatusLineModel{ID: input.ModelName},
	}, now)

	return marshalStopAllow(fmt.Sprintf("multi-anti switched from %s to %s (%s)",
		displayAccount(curAcc), displayAccount(targetAcc), signalReason))
}

func (h *Handler) detectAlreadySwitched(
	paths platform.Paths,
	state domain.StoreState,
	input HookInput,
	rootConvID string,
	launchedKey domain.AccountKey,
	tokenKey domain.AccountKey,
	now time.Time,
) (string, domain.Account, bool) {
	isolated := os.Getenv("MULTI_ANTI_ISOLATED") == "1"
	if !isolated && launchedKey != "" && tokenKey != "" && tokenKey != launchedKey {
		if tokAcc, ok := h.canReuseSwitchedTarget(state, tokenKey, input.ModelName, now); ok {
			return fmt.Sprintf("multi-anti: already switched to %s", displayAccount(tokAcc)), tokAcc, true
		}
	}

	if !isolated && tokenKey != "" && state.ActiveKey != "" && tokenKey != state.ActiveKey {
		if tokAcc, ok := h.canReuseSwitchedTarget(state, tokenKey, input.ModelName, now); ok {
			return fmt.Sprintf("multi-anti: already switched to %s", displayAccount(tokAcc)), tokAcc, true
		}
	}

	cids := make([]string, 0, 2)
	if r := strings.TrimSpace(rootConvID); r != "" {
		cids = append(cids, r)
	}
	if in := strings.TrimSpace(input.ConversationID); in != "" && (len(cids) == 0 || cids[0] != in) {
		cids = append(cids, in)
	}
	for _, cid := range cids {
		if sig, ok, _ := ReadSwitchSignal(paths, cid); ok && sig.ToKey != "" {
			if tokAcc, exists := h.canReuseSwitchedTarget(state, sig.ToKey, input.ModelName, now); exists {
				if (isolated && launchedKey != "" && sig.ToKey != launchedKey) ||
					(!isolated && tokenKey == sig.ToKey && !sig.At.IsZero() && now.Sub(sig.At) >= 0 && now.Sub(sig.At) <= stopHookDedupWindow) {
					return fmt.Sprintf("multi-anti: already switched to %s", displayAccount(tokAcc)), tokAcc, true
				}
			}
		}
	}

	return "", domain.Account{}, false
}

func (h *Handler) canReuseSwitchedTarget(state domain.StoreState, key domain.AccountKey, modelName string, now time.Time) (domain.Account, bool) {
	if key == "" {
		return domain.Account{}, false
	}
	acc, ok := state.Accounts[key]
	if !ok || !acc.Health.CanSelect(now) {
		return domain.Account{}, false
	}
	ranked := h.selector.Rank(state, selector.EvalRequest{
		CurrentKey:  state.ActiveKey,
		TargetModel: modelName,
		Now:         now,
	})
	for _, sc := range ranked {
		if sc.Key == key {
			return acc, sc.Eligible
		}
	}
	return domain.Account{}, false
}

func markFailingAccountOnStop(acc *domain.Account, policy domain.SelectionPolicy, modelName string, trigger domain.SwitchTrigger, retryDur *time.Duration, errSnippet string, now time.Time) {
	switch trigger {
	case domain.SwitchTriggerAuth:
		selector.MarkAccountNeedsReauth(acc, formatAuthReason(errSnippet), now)
	case domain.SwitchTriggerVerification:
		selector.MarkAccountNeedsVerification(acc, formatVerificationReason(errSnippet), now)
	default:
		markAccountQuotaCooldown(acc, policy, modelName, retryDur, formatCooldownReason(errSnippet), now)
	}
}

func markAccountQuotaCooldown(acc *domain.Account, policy domain.SelectionPolicy, modelName string, retryDur *time.Duration, cooldownReason string, now time.Time) {
	pool := acc.ResolveTargetPool(policy.TargetPool, modelName)
	resetAt := resolveCooldownDeadline(*acc, pool, retryDur, now)
	selector.MarkAccountCooldown(acc, resetAt, cooldownReason, policy.CooldownDefault, now)
	selector.MarkPoolExhausted(acc, pool, acc.Health.CooldownUntil)
}

func (h *Handler) syncSkippedStopSwitch(
	ctx context.Context,
	paths platform.Paths,
	state domain.StoreState,
	input HookInput,
	rootConvID string,
	launchedKey domain.AccountKey,
	targetAcc domain.Account,
	trigger domain.SwitchTrigger,
	retryDur *time.Duration,
	errSnippet string,
	now time.Time,
) {
	if launchedKey != "" && targetAcc.Key != "" && targetAcc.Key != launchedKey {
		if acc, ok := state.Accounts[launchedKey]; ok && acc.Health.EffectiveStatus(now) == domain.HealthReady {
			_, _ = h.store.Update(ctx, func(s *domain.StoreState) error {
				cur, exists := s.Accounts[launchedKey]
				if !exists || cur.Health.EffectiveStatus(now) != domain.HealthReady {
					return nil
				}
				markFailingAccountOnStop(&cur, s.Policy, input.ModelName, trigger, retryDur, errSnippet, now)
				s.Accounts[launchedKey] = cur
				return nil
			})
		}
	}
	if strings.TrimSpace(os.Getenv("MULTI_ANTI_RUN_ID")) != "" && targetAcc.Key != "" && targetAcc.Key != launchedKey {
		_ = WriteSwitchSignal(paths, domain.HookSwitchSignal{
			ConversationID: rootConvID,
			FromKey:        launchedKey,
			ToKey:          targetAcc.Key,
			Pool:           targetAcc.ResolveTargetPool(state.Policy.TargetPool, input.ModelName),
			Trigger:        trigger,
			Reason:         "already switched to " + displayAccount(targetAcc),
			At:             now,
		})
	}
}

func (h *Handler) prepareStopSwitchTarget(
	ctx context.Context,
	state domain.StoreState,
	currentKey domain.AccountKey,
	modelName string,
	initialDecision domain.SwitchDecision,
	now time.Time,
) (domain.Account, []byte, domain.SwitchDecision, bool) {
	decision := initialDecision
	excluded := map[domain.AccountKey]bool{currentKey: true}

	maxAttempts := max(1, len(state.Accounts))
	for range maxAttempts {
		if decision.Outcome != domain.OutcomeSwitched || decision.ToKey == "" {
			return domain.Account{}, nil, decision, false
		}

		acc, ok := state.Accounts[decision.ToKey]
		if !ok {
			excluded[decision.ToKey] = true
			decision = h.evaluateNext(state, currentKey, modelName, excluded, now)
			continue
		}

		creds := acc.Creds
		if h.oauth != nil && oauth.NeedsRefresh(creds, state.Policy.RefreshSkew, now) {
			refreshCtx, refreshCancel := context.WithTimeout(oauth.WithNoAgyRefresh(ctx), stopSwitchRefreshBudget)
			refreshed, _, revoked, refreshErr := quota.RefreshAccountToken(refreshCtx, h.store, h.oauth, acc.Key, state.Policy.RefreshSkew, now, quota.RefreshIfExpiring)
			refreshCancel()
			if revoked {
				excluded[acc.Key] = true
				if latestState, loadErr := h.store.Load(ctx); loadErr == nil {
					if cur, hasCur := state.Accounts[currentKey]; hasCur {
						latestState.Accounts[currentKey] = cur
					}
					state = latestState
				}
				decision = h.evaluateNext(state, currentKey, modelName, excluded, now)
				continue
			}
			if !quota.CanStageWithoutRefresh(creds, refreshErr) {
				excluded[acc.Key] = true
				decision = h.evaluateNext(state, currentKey, modelName, excluded, now)
				continue
			}
			if refreshErr == nil {
				creds = refreshed
				acc.Creds = refreshed
			}
		}

		encoded, err := oauth.EncodeVerifiedAgyToken(acc, creds)
		if err != nil {
			excluded[acc.Key] = true
			decision = h.evaluateNext(state, currentKey, modelName, excluded, now)
			continue
		}
		return acc, encoded, decision, true
	}

	return domain.Account{}, nil, decision, false
}

func (h *Handler) evaluateNext(
	state domain.StoreState,
	currentKey domain.AccountKey,
	modelName string,
	excluded map[domain.AccountKey]bool,
	now time.Time,
) domain.SwitchDecision {
	return h.selector.Evaluate(state, selector.EvalRequest{
		CurrentKey:  currentKey,
		TargetModel: modelName,
		ForceSwitch: true,
		ExcludeKeys: excluded,
		Now:         now,
	})
}

func isStopErrorReason(reason string) bool {
	upper := strings.ToUpper(strings.TrimSpace(reason))
	if upper == "" {
		return false
	}
	for _, tok := range []string{"ERROR", "FAIL", "EXHAUST", "QUOTA", "LIMIT", "RATE", "AUTH", "TOKEN", "UNAUTH", "PERMISSION", "DENIED", "VERIFY", "VERIFICATION", "VALIDATION"} {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

func detectStopSwitchError(input HookInput) (domain.SwitchTrigger, *time.Duration, string) {
	if errText := strings.TrimSpace(input.Error); errText != "" {
		if trigger, dur := selector.ClassifySwitchError(errText); trigger != "" {
			if trigger == domain.SwitchTriggerQuota && dur == nil && strings.TrimSpace(input.TranscriptPath) != "" {
				if tail := readFileTail(input.TranscriptPath, transcriptTailBytes); tail != "" {
					if tailTrigger, tailDur, _ := detectTranscriptTailSwitchError(tail); tailTrigger == domain.SwitchTriggerQuota && tailDur != nil {
						dur = tailDur
					}
				}
			}
			return trigger, dur, errText
		}
	}

	termReason := strings.TrimSpace(input.TerminationReason)
	if termReason != "" {
		if trigger, dur := selector.ClassifySwitchError(termReason); trigger != "" {
			if trigger == domain.SwitchTriggerQuota && dur == nil && strings.TrimSpace(input.TranscriptPath) != "" {
				if tail := readFileTail(input.TranscriptPath, transcriptTailBytes); tail != "" {
					if tailTrigger, tailDur, _ := detectTranscriptTailSwitchError(tail); tailTrigger == domain.SwitchTriggerQuota && tailDur != nil {
						dur = tailDur
					}
				}
			}
			return trigger, dur, termReason
		}
	}

	if (isStopErrorReason(termReason) || strings.TrimSpace(input.Error) != "") && strings.TrimSpace(input.TranscriptPath) != "" {
		if tail := readFileTail(input.TranscriptPath, transcriptTailBytes); tail != "" {
			if trigger, dur, lineSnippet := detectTranscriptTailSwitchError(tail); trigger != "" {
				return trigger, dur, lineSnippet
			}
		}
	}
	return "", nil, ""
}

func detectTranscriptTailSwitchError(tail string) (domain.SwitchTrigger, *time.Duration, string) {
	rawLines := strings.Split(tail, "\n")
	checked := 0
	for i := len(rawLines) - 1; i >= 0 && checked < 5; i-- {
		line := strings.TrimSpace(rawLines[i])
		if line == "" {
			continue
		}
		checked++

		if strings.HasPrefix(line, "{") {
			var step struct {
				Type    string `json:"type"`
				Status  string `json:"status"`
				Error   string `json:"error"`
				Message string `json:"message"`
				Content string `json:"content"`
			}
			if err := json.Unmarshal([]byte(line), &step); err == nil {
				isErrorStep := strings.TrimSpace(step.Error) != "" ||
					strings.EqualFold(strings.TrimSpace(step.Status), "ERROR") ||
					strings.Contains(strings.ToUpper(strings.TrimSpace(step.Type)), "ERROR")
				if !isErrorStep {
					if checked > 1 {
						break
					}
					continue
				}
				for _, candidate := range []string{step.Error, step.Message, step.Content} {
					c := strings.TrimSpace(candidate)
					if c == "" {
						continue
					}
					if trigger, dur := selector.ClassifySwitchError(c); trigger != "" {
						return trigger, dur, c
					}
				}
				continue
			}
		}

		if trigger, dur := selector.ClassifySwitchError(line); trigger != "" {
			return trigger, dur, line
		}
	}
	return "", nil, ""
}

func readFileTail(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return ""
	}
	size := info.Size()
	if size <= 0 {
		return ""
	}
	offset := int64(0)
	if size > maxBytes {
		offset = size - maxBytes
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return ""
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return ""
	}
	return string(buf)
}

func pickFailingAccountKey(state domain.StoreState, launchedKey, tokenKey domain.AccountKey) domain.AccountKey {
	if launchedKey != "" {
		if _, ok := state.Accounts[launchedKey]; ok {
			return launchedKey
		}
	}
	if tokenKey != "" {
		if _, ok := state.Accounts[tokenKey]; ok {
			return tokenKey
		}
	}
	if state.ActiveKey != "" {
		if _, ok := state.Accounts[state.ActiveKey]; ok {
			return state.ActiveKey
		}
	}
	return ""
}

func mergeFresherNativeTokenForAccount(acc *domain.Account, nativeID domain.AccountIdentity, nativeCreds domain.AccountCredentials, hasNative bool) {
	if acc == nil || !hasNative {
		return
	}
	matches := acc.Key == nativeID.Key ||
		(strings.TrimSpace(nativeID.Email) != "" && strings.EqualFold(strings.TrimSpace(acc.Email), strings.TrimSpace(nativeID.Email)))
	if !matches || !domain.IsCredentialsFresher(acc.Creds, nativeCreds) {
		return
	}
	acc.Creds = acc.Creds.MergePreserving(nativeCreds)
}

func resolveCooldownDeadline(acc domain.Account, pool domain.QuotaPool, retryDur *time.Duration, now time.Time) *time.Time {
	if retryDur != nil && *retryDur > 0 {
		t := now.Add(*retryDur).UTC()
		return &t
	}
	if acc.Quota != nil {
		if _, resetAt, ok := acc.Quota.PoolRemainingAt(pool, now); ok && resetAt != nil && resetAt.After(now) {
			t := resetAt.UTC()
			return &t
		}
	}
	return nil
}

func formatStopReason(prefix, fallback, errText string) string {
	cleaned := sanitizeSingleLine(errText)
	if cleaned == "" {
		return fallback
	}
	if len(cleaned) > maxReasonLen {
		cleaned = cleaned[:maxReasonLen] + "..."
	}
	return prefix + cleaned
}

func formatCooldownReason(errText string) string {
	return formatStopReason("quota exhausted: ", "quota exhausted (hook_stop)", errText)
}

func formatAuthReason(errText string) string {
	return formatStopReason("auth/token expired: ", "auth/token expired (hook_stop)", errText)
}

func formatVerificationReason(errText string) string {
	if sanitizeSingleLine(errText) == "" {
		return "verification required (hook_stop)"
	}
	return "verification required: " + quota.SanitizeVerificationMessage(errText)
}

func formatNoneReadyReason(decision domain.SwitchDecision, now time.Time) string {
	if decision.EarliestReset != nil {
		if rt, ok := domain.DescribeReset(decision.EarliestReset, now, time.UTC); ok && !rt.Due {
			return fmt.Sprintf("multi-anti: no ready accounts available (earliest reset in %s at %s)", rt.Compact, decision.EarliestReset.UTC().Format(time.RFC3339))
		}
		return fmt.Sprintf("multi-anti: no ready accounts available (earliest reset: %s)", decision.EarliestReset.UTC().Format(time.RFC3339))
	}
	return "multi-anti: no ready accounts available"
}

func marshalStopAllow(reason string) ([]byte, error) {
	return marshalJSONLine(StopOutput{
		Decision: "allow",
		Reason:   strings.TrimSpace(reason),
	})
}

var subagentSenderPattern = regexp.MustCompile(`\bsender=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b`)

func resolveRootConversationID(conversationID, transcriptPath string) string {
	curID := strings.TrimSpace(conversationID)
	curPath := strings.TrimSpace(transcriptPath)
	if curID == "" || curPath == "" {
		return curID
	}

	visited := map[string]bool{curID: true}
	for range 8 {
		firstLine := readFirstTranscriptLine(curPath, transcriptTailBytes)
		if firstLine == "" {
			return curID
		}
		var step0 struct {
			Source  string `json:"source"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal([]byte(firstLine), &step0); err != nil {
			return curID
		}
		if !strings.EqualFold(strings.TrimSpace(step0.Source), "SYSTEM") {
			return curID
		}
		m := subagentSenderPattern.FindStringSubmatch(step0.Content)
		if len(m) != 2 {
			return curID
		}
		parentID := m[1]
		if visited[parentID] {
			return curID
		}
		visited[parentID] = true
		nextPath := replaceConversationPathSegment(curPath, curID, parentID)
		curID = parentID
		if nextPath == "" {
			return curID
		}
		if _, err := os.Stat(nextPath); err != nil {
			return curID
		}
		curPath = nextPath
	}
	return curID
}

func readFirstTranscriptLine(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	buf, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil || len(buf) == 0 {
		return ""
	}
	line, _, _ := bytes.Cut(buf, []byte{'\n'})
	return strings.TrimSpace(string(line))
}

func replaceConversationPathSegment(path, fromID, toID string) string {
	cleaned := filepath.Clean(path)
	sep := string(filepath.Separator)
	parts := strings.Split(cleaned, sep)
	replaced := false
	for i, part := range parts {
		if part == fromID {
			parts[i] = toID
			replaced = true
		}
	}
	if !replaced {
		return ""
	}
	return strings.Join(parts, sep)
}
