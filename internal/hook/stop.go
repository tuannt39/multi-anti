package hook

import (
	"bufio"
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
	transcriptHeadMaxBytes  = 256 * 1024
	maxTranscriptHeadLines  = 16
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

	now := h.currentTime()
	trigger, retryDur, errSnippet := detectStopSwitchError(input, now)
	if trigger == "" || h.store == nil {
		if h.store != nil {
			_ = RefreshStatusLineCache(ctx, h.store, h.selector, now)
		}
		return marshalStopAllow("")
	}

	paths := h.store.Paths()
	stopCtx := store.WithNoSync(ctx)
	state, err := h.store.Load(stopCtx)
	if err != nil || len(state.Accounts) == 0 {
		return marshalStopAllow("")
	}

	launchedKey := domain.AccountKey(strings.TrimSpace(os.Getenv("MULTI_ANTI_ACCOUNT")))
	launchedModel := strings.TrimSpace(os.Getenv("MULTI_ANTI_MODEL"))
	currentModel := resolveStopCurrentModel(input.ModelName)
	failingModel := resolveFailingModel(input.ModelName, currentModel)
	modelChain, fallbackOrder := resolveStopModelChain(state.Policy)
	if !canStopHookRelaunchModel() {
		modelChain = nil
		fallbackOrder = ""
	}
	nativeID, nativeCreds, hasNative := readNativeToken(paths)
	tokenKey := nativeID.Key
	rootConvID, confirmedRoot := resolveRootConversation(input.ConversationID, input.TranscriptPath)

	if msg, alreadyAcc, alreadyModel, skip := h.detectAlreadySwitched(paths, state, input, rootConvID, launchedKey, launchedModel, failingModel, tokenKey, now); skip {
		h.syncSkippedStopSwitch(stopCtx, paths, state, input, rootConvID, confirmedRoot, launchedKey, launchedModel, failingModel, alreadyAcc, alreadyModel, trigger, retryDur, errSnippet, now)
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
	markFailingAccountOnStop(&evalCur, evalState.Policy, failingModel, trigger, retryDur, errSnippet, now)
	usedAt := now
	evalCur.LastUsedAt = &usedAt
	evalState.Accounts[currentKey] = evalCur

	decision := h.selector.Evaluate(evalState, selector.EvalRequest{
		CurrentKey:    currentKey,
		CurrentModel:  failingModel,
		TargetModel:   input.ModelName,
		ModelChain:    modelChain,
		FallbackOrder: fallbackOrder,
		ForceSwitch:   true,
		Now:           now,
	})

	stayOnCurrent := decision.Outcome == domain.OutcomeSwitched &&
		decision.ToKey == currentKey &&
		launchedModel != "" &&
		!IsEffectiveSwitchSignal(domain.HookSwitchSignal{
			FromKey:   currentKey,
			ToKey:     decision.ToKey,
			FromModel: launchedModel,
			ToModel:   decision.ToModel,
		}, currentKey, launchedModel)

	var (
		targetAcc     domain.Account
		encoded       []byte
		finalDecision = decision
		switchOK      bool
	)
	if !stayOnCurrent && decision.Outcome == domain.OutcomeSwitched && decision.ToKey != "" {
		if decision.ToKey == currentKey {
			targetAcc = evalCur
			finalDecision = decision
			switchOK = true
		} else {
			targetAcc, encoded, finalDecision, switchOK = h.prepareStopSwitchTarget(stopCtx, evalState, currentKey, failingModel, input.ModelName, modelChain, fallbackOrder, decision, now)
		}
	}

	var curAcc domain.Account
	updatedState, err := h.store.Update(stopCtx, func(s *domain.StoreState) error {
		cur, exists := s.Accounts[currentKey]
		if !exists {
			return fmt.Errorf("account %q not found", currentKey)
		}
		mergeFresherNativeTokenForAccount(&cur, nativeID, nativeCreds, hasNative)
		markFailingAccountOnStop(&cur, s.Policy, failingModel, trigger, retryDur, errSnippet, now)
		cur.LastUsedAt = &usedAt
		s.Accounts[currentKey] = cur
		curAcc = cur

		if stayOnCurrent {
			return nil
		}

		if !switchOK {
			s.LastSwitch = &domain.SwitchAuditEntry{
				At:        now,
				Outcome:   finalDecision.Outcome,
				FromKey:   currentKey,
				FromModel: currentModel,
				Reason:    finalDecision.Reason,
				Pool:      finalDecision.Pool,
				Trigger:   "hook_stop",
			}
			return nil
		}

		target, exists := s.Accounts[targetAcc.Key]
		if !exists {
			return fmt.Errorf("target account %q missing", targetAcc.Key)
		}
		if targetAcc.Key != currentKey && os.Getenv("MULTI_ANTI_ISOLATED") != "1" {
			if err := platform.WriteFileAtomicNoSyncContext(stopCtx, paths.NativeAgyTokenPath(), encoded, true); err != nil {
				return err
			}
		}
		target.LastUsedAt = &usedAt
		s.Accounts[targetAcc.Key] = target
		if targetAcc.Key != currentKey || os.Getenv("MULTI_ANTI_ISOLATED") == "1" || !hasNative || tokenKey == targetAcc.Key {
			s.ActiveKey = targetAcc.Key
		}
		s.LastSwitch = &domain.SwitchAuditEntry{
			At:        now,
			Outcome:   domain.OutcomeSwitched,
			FromKey:   currentKey,
			ToKey:     targetAcc.Key,
			FromModel: currentModel,
			ToModel:   finalDecision.ToModel,
			Reason:    finalDecision.Reason,
			Pool:      finalDecision.Pool,
			Trigger:   "hook_stop",
		}
		return nil
	})
	if err != nil {
		return marshalStopAllow("")
	}

	if stayOnCurrent {
		h.writeStatusLineCacheBestEffort(stopCtx, updatedState, currentKey, StatusLineInput{
			Model: &StatusLineModel{ID: launchedModel},
		}, now)
		poolLabel := string(curAcc.ResolveTargetPool(updatedState.Policy.TargetPool, failingModel))
		if poolLabel == "" {
			poolLabel = "quota"
		}
		return marshalStopAllow(fmt.Sprintf("multi-anti: staying on %s (%s); %s pool in cooldown",
			displayAccount(curAcc), launchedModel, poolLabel))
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
	writeStopSwitchSignal(paths, domain.HookSwitchSignal{
		ConversationID: rootConvID,
		FromKey:        currentKey,
		ToKey:          targetAcc.Key,
		FromModel:      currentModel,
		ToModel:        finalDecision.ToModel,
		Pool:           finalDecision.Pool,
		Trigger:        trigger,
		Reason:         signalReason,
		At:             now,
	}, confirmedRoot)

	cacheModel := finalDecision.ToModel
	if cacheModel == "" {
		cacheModel = input.ModelName
	}
	h.writeStatusLineCacheBestEffort(stopCtx, updatedState, targetAcc.Key, StatusLineInput{
		Model: &StatusLineModel{ID: cacheModel},
	}, now)

	if targetAcc.Key == currentKey && finalDecision.ToModel != "" {
		return marshalStopAllow(fmt.Sprintf("multi-anti switched model on %s to %s (%s)",
			displayAccount(curAcc), finalDecision.ToModel, signalReason))
	}
	if finalDecision.ToModel != "" {
		return marshalStopAllow(fmt.Sprintf("multi-anti switched from %s to %s [%s] (%s)",
			displayAccount(curAcc), displayAccount(targetAcc), finalDecision.ToModel, signalReason))
	}
	return marshalStopAllow(fmt.Sprintf("multi-anti switched from %s to %s (%s)",
		displayAccount(curAcc), displayAccount(targetAcc), signalReason))
}

func canStopHookRelaunchModel() bool {
	if raw := strings.TrimSpace(os.Getenv("MULTI_ANTI_AUTO_RELAUNCH")); raw != "" {
		return raw == "1" || strings.EqualFold(raw, "true")
	}
	return strings.TrimSpace(os.Getenv("MULTI_ANTI_RUN_ID")) != ""
}

func resolveStopModelChain(policy domain.SelectionPolicy) ([]string, domain.FallbackOrder) {
	rawChain := strings.TrimSpace(os.Getenv("MULTI_ANTI_MODEL_CHAIN"))
	if strings.EqualFold(rawChain, "none") {
		return nil, ""
	}
	if rawChain != "" {
		chain := domain.NormalizeModelChain(strings.Split(rawChain, ","))
		order := domain.FallbackOrder(strings.ToLower(strings.TrimSpace(os.Getenv("MULTI_ANTI_FALLBACK_ORDER"))))
		if order == "" || !order.IsValid() {
			order = policy.FallbackOrder
		}
		return chain, order
	}
	return domain.NormalizeModelChain(policy.ModelChain), policy.FallbackOrder
}

func resolveStopCurrentModel(inputModel string) string {
	if envModel := strings.TrimSpace(os.Getenv("MULTI_ANTI_MODEL")); envModel != "" {
		return envModel
	}
	return strings.TrimSpace(inputModel)
}

func resolveFailingModel(inputModel, currentModel string) string {
	if m := strings.TrimSpace(inputModel); m != "" {
		return m
	}
	return strings.TrimSpace(currentModel)
}

func (h *Handler) matchReusableSignal(
	state domain.StoreState,
	sig domain.HookSwitchSignal,
	launchedKey domain.AccountKey,
	launchedModel string,
	failingModel string,
	now time.Time,
) (string, domain.Account, string, bool) {
	if !IsEffectiveSwitchSignal(sig, launchedKey, launchedModel) {
		return "", domain.Account{}, "", false
	}
	targetModel := strings.TrimSpace(sig.ToModel)
	if targetModel == "" {
		targetModel = failingModel
	}
	if sig.ToKey == launchedKey && targetModel != "" && failingModel != "" {
		if strings.EqualFold(failingModel, targetModel) {
			return "", domain.Account{}, "", false
		}
		targetPool := state.ResolveTargetPool("", targetModel)
		if (targetPool == domain.PoolGemini || targetPool == domain.Pool3P) &&
			state.ResolveTargetPool("", failingModel) == targetPool {
			return "", domain.Account{}, "", false
		}
	}
	tokAcc, exists := h.canReuseSwitchedTarget(state, sig.ToKey, targetModel, now)
	if !exists {
		return "", domain.Account{}, "", false
	}
	if sig.ToKey == launchedKey && sig.ToModel != "" {
		return fmt.Sprintf("multi-anti: already switched model on %s to %s", displayAccount(tokAcc), sig.ToModel), tokAcc, sig.ToModel, true
	}
	return fmt.Sprintf("multi-anti: already switched to %s", displayAccount(tokAcc)), tokAcc, sig.ToModel, true
}

func (h *Handler) detectAlreadySwitched(
	paths platform.Paths,
	state domain.StoreState,
	input HookInput,
	rootConvID string,
	launchedKey domain.AccountKey,
	launchedModel string,
	failingModel string,
	tokenKey domain.AccountKey,
	now time.Time,
) (string, domain.Account, string, bool) {
	isolated := os.Getenv("MULTI_ANTI_ISOLATED") == "1"
	if runID := strings.TrimSpace(os.Getenv("MULTI_ANTI_RUN_ID")); runID != "" {
		if sig, ok, _ := ReadRunSwitchSignal(paths, runID); ok &&
			!sig.At.IsZero() && now.Sub(sig.At) >= 0 && now.Sub(sig.At) <= stopHookDedupWindow {
			if msg, tokAcc, toModel, matched := h.matchReusableSignal(state, sig, launchedKey, launchedModel, failingModel, now); matched {
				return msg, tokAcc, toModel, true
			}
		}
	}

	if !isolated && launchedKey != "" && tokenKey != "" && tokenKey != launchedKey {
		if tokAcc, ok := h.canReuseSwitchedTarget(state, tokenKey, failingModel, now); ok {
			return fmt.Sprintf("multi-anti: already switched to %s", displayAccount(tokAcc)), tokAcc, "", true
		}
	}

	if !isolated && tokenKey != "" && state.ActiveKey != "" && tokenKey != state.ActiveKey {
		if tokAcc, ok := h.canReuseSwitchedTarget(state, tokenKey, failingModel, now); ok {
			return fmt.Sprintf("multi-anti: already switched to %s", displayAccount(tokAcc)), tokAcc, "", true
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
		if sig, ok, _ := ReadSwitchSignal(paths, cid); ok {
			if !sig.At.IsZero() && now.Sub(sig.At) >= 0 && now.Sub(sig.At) <= stopHookDedupWindow && (isolated || tokenKey == sig.ToKey) {
				if msg, tokAcc, toModel, matched := h.matchReusableSignal(state, sig, launchedKey, launchedModel, failingModel, now); matched {
					return msg, tokAcc, toModel, true
				}
			}
		}
	}

	return "", domain.Account{}, "", false
}

func (h *Handler) canReuseSwitchedTarget(state domain.StoreState, key domain.AccountKey, modelName string, now time.Time) (domain.Account, bool) {
	if key == "" {
		return domain.Account{}, false
	}
	acc, ok := state.Accounts[key]
	if !ok {
		return domain.Account{}, false
	}
	pool := acc.ResolveTargetPool(state.Policy.TargetPool, modelName)
	if eff, _ := acc.EffectiveHealthForPool(pool, now); eff != domain.HealthReady {
		return domain.Account{}, false
	}
	ranked := h.selector.Rank(state, selector.EvalRequest{
		CurrentKey:  state.ActiveKey,
		TargetPool:  pool,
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
		markAccountQuotaCooldown(acc, policy, modelName, retryDur, errSnippet, formatCooldownReason(errSnippet), now)
	}
}

func markAccountQuotaCooldown(acc *domain.Account, policy domain.SelectionPolicy, modelName string, retryDur *time.Duration, errSnippet string, cooldownReason string, now time.Time) {
	pool := acc.ResolveTargetPool(policy.TargetPool, modelName)
	isCap := selector.IsCapacityError(errSnippet)
	resetAt := selector.ResolveQuotaCooldownDeadline(*acc, pool, policy.MinRemainingThreshold, retryDur, isCap, now)
	selector.MarkAccountPoolCooldown(acc, pool, resetAt, cooldownReason, policy.CooldownDefault, now)
	if !isCap {
		_, poolUntil := acc.EffectiveHealthForPool(pool, now)
		selector.MarkPoolExhausted(acc, pool, poolUntil)
	}
}

func (h *Handler) syncSkippedStopSwitch(
	ctx context.Context,
	paths platform.Paths,
	state domain.StoreState,
	input HookInput,
	rootConvID string,
	confirmedRoot bool,
	launchedKey domain.AccountKey,
	launchedModel string,
	failingModel string,
	targetAcc domain.Account,
	alreadyModel string,
	trigger domain.SwitchTrigger,
	retryDur *time.Duration,
	errSnippet string,
	now time.Time,
) {
	effectiveSwitch := targetAcc.Key != "" && (targetAcc.Key != launchedKey || (alreadyModel != "" && !strings.EqualFold(alreadyModel, launchedModel)))
	if launchedKey != "" && effectiveSwitch {
		if acc, ok := state.Accounts[launchedKey]; ok {
			failingPool := acc.ResolveTargetPool(state.Policy.TargetPool, failingModel)
			if eff, _ := acc.EffectiveHealthForPool(failingPool, now); eff == domain.HealthReady {
				_, _ = h.store.Update(ctx, func(s *domain.StoreState) error {
					cur, exists := s.Accounts[launchedKey]
					if !exists {
						return nil
					}
					p := cur.ResolveTargetPool(s.Policy.TargetPool, failingModel)
					if e, _ := cur.EffectiveHealthForPool(p, now); e != domain.HealthReady {
						return nil
					}
					markFailingAccountOnStop(&cur, s.Policy, failingModel, trigger, retryDur, errSnippet, now)
					s.Accounts[launchedKey] = cur
					return nil
				})
			}
		}
	}
	if strings.TrimSpace(os.Getenv("MULTI_ANTI_RUN_ID")) != "" && effectiveSwitch {
		reason := "already switched to " + displayAccount(targetAcc)
		if targetAcc.Key == launchedKey && alreadyModel != "" {
			reason = "already switched model to " + alreadyModel
		}
		targetPoolModel := alreadyModel
		if targetPoolModel == "" {
			targetPoolModel = input.ModelName
		}
		writeStopSwitchSignal(paths, domain.HookSwitchSignal{
			ConversationID: rootConvID,
			FromKey:        launchedKey,
			ToKey:          targetAcc.Key,
			FromModel:      launchedModel,
			ToModel:        alreadyModel,
			Pool:           targetAcc.ResolveTargetPool(state.Policy.TargetPool, targetPoolModel),
			Trigger:        trigger,
			Reason:         reason,
			At:             now,
		}, confirmedRoot)
	}
}

func (h *Handler) prepareStopSwitchTarget(
	ctx context.Context,
	state domain.StoreState,
	currentKey domain.AccountKey,
	currentModel string,
	modelName string,
	modelChain []string,
	fallbackOrder domain.FallbackOrder,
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
			decision = h.evaluateNext(state, currentKey, currentModel, modelName, modelChain, fallbackOrder, excluded, now)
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
				decision = h.evaluateNext(state, currentKey, currentModel, modelName, modelChain, fallbackOrder, excluded, now)
				continue
			}
			if !quota.CanStageWithoutRefresh(creds, refreshErr) {
				excluded[acc.Key] = true
				decision = h.evaluateNext(state, currentKey, currentModel, modelName, modelChain, fallbackOrder, excluded, now)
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
			decision = h.evaluateNext(state, currentKey, currentModel, modelName, modelChain, fallbackOrder, excluded, now)
			continue
		}
		return acc, encoded, decision, true
	}

	return domain.Account{}, nil, decision, false
}

func (h *Handler) evaluateNext(
	state domain.StoreState,
	currentKey domain.AccountKey,
	currentModel string,
	modelName string,
	modelChain []string,
	fallbackOrder domain.FallbackOrder,
	excluded map[domain.AccountKey]bool,
	now time.Time,
) domain.SwitchDecision {
	return h.selector.Evaluate(state, selector.EvalRequest{
		CurrentKey:    currentKey,
		CurrentModel:  currentModel,
		TargetModel:   modelName,
		ModelChain:    modelChain,
		FallbackOrder: fallbackOrder,
		ForceSwitch:   true,
		ExcludeKeys:   excluded,
		Now:           now,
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

func detectStopSwitchError(input HookInput, now time.Time) (domain.SwitchTrigger, *time.Duration, string) {
	if errText := strings.TrimSpace(input.Error); errText != "" {
		if trigger, dur := selector.ClassifySwitchErrorAt(errText, now); trigger != "" {
			if trigger == domain.SwitchTriggerQuota && dur == nil && strings.TrimSpace(input.TranscriptPath) != "" {
				if tail := readFileTail(input.TranscriptPath, transcriptTailBytes); tail != "" {
					if tailTrigger, tailDur, _ := detectTranscriptTailSwitchError(tail, now); tailTrigger == domain.SwitchTriggerQuota && tailDur != nil {
						dur = tailDur
					}
				}
			}
			return trigger, dur, errText
		}
	}

	termReason := strings.TrimSpace(input.TerminationReason)
	if termReason != "" {
		if trigger, dur := selector.ClassifySwitchErrorAt(termReason, now); trigger != "" {
			if trigger == domain.SwitchTriggerQuota && dur == nil && strings.TrimSpace(input.TranscriptPath) != "" {
				if tail := readFileTail(input.TranscriptPath, transcriptTailBytes); tail != "" {
					if tailTrigger, tailDur, _ := detectTranscriptTailSwitchError(tail, now); tailTrigger == domain.SwitchTriggerQuota && tailDur != nil {
						dur = tailDur
					}
				}
			}
			return trigger, dur, termReason
		}
	}

	if (isStopErrorReason(termReason) || strings.TrimSpace(input.Error) != "") && strings.TrimSpace(input.TranscriptPath) != "" {
		if tail := readFileTail(input.TranscriptPath, transcriptTailBytes); tail != "" {
			if trigger, dur, lineSnippet := detectTranscriptTailSwitchError(tail, now); trigger != "" {
				return trigger, dur, lineSnippet
			}
		}
	}
	return "", nil, ""
}

func detectTranscriptTailSwitchError(tail string, now time.Time) (domain.SwitchTrigger, *time.Duration, string) {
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
				Source  string `json:"source"`
				Type    string `json:"type"`
				Status  string `json:"status"`
				Error   string `json:"error"`
				Message string `json:"message"`
				Content string `json:"content"`
			}
			if err := json.Unmarshal([]byte(line), &step); err == nil {
				if strings.EqualFold(strings.TrimSpace(step.Source), "USER_EXPLICIT") ||
					strings.EqualFold(strings.TrimSpace(step.Type), "USER_INPUT") {
					break
				}
				isErrorStep := strings.TrimSpace(step.Error) != "" ||
					strings.EqualFold(strings.TrimSpace(step.Status), "ERROR") ||
					strings.Contains(strings.ToUpper(strings.TrimSpace(step.Type)), "ERROR")
				if !isErrorStep {
					src := strings.ToUpper(strings.TrimSpace(step.Source))
					if src == "SYSTEM_SDK" || src == "SYSTEM" {
						continue
					}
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
					if trigger, dur := selector.ClassifySwitchErrorAt(c, now); trigger != "" {
						return trigger, dur, c
					}
				}
				continue
			}
		}

		if trigger, dur := selector.ClassifySwitchErrorAt(line, now); trigger != "" {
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

func writeStopSwitchSignal(paths platform.Paths, sig domain.HookSwitchSignal, confirmedRoot bool) {
	sig.RootConfirmed = confirmedRoot
	var replacedConvID string
	if runID := strings.TrimSpace(os.Getenv("MULTI_ANTI_RUN_ID")); runID != "" {
		if existing, ok, _ := ReadRunSwitchSignal(paths, runID); ok &&
			existing.FromKey != "" && existing.FromKey == sig.FromKey &&
			strings.TrimSpace(existing.ConversationID) != "" &&
			IsEffectiveSwitchSignal(existing, existing.FromKey, existing.FromModel) {
			existingCID := strings.TrimSpace(existing.ConversationID)
			incomingCID := strings.TrimSpace(sig.ConversationID)
			sameTarget := existing.ToKey == sig.ToKey && strings.EqualFold(strings.TrimSpace(existing.ToModel), strings.TrimSpace(sig.ToModel))
			if sameTarget && (existingCID == incomingCID || !confirmedRoot) {
				return
			}
			if !confirmedRoot && existingCID != "" && existingCID != incomingCID {
				sig.ConversationID = existingCID
				sig.RootConfirmed = existing.RootConfirmed
			} else if existingCID != incomingCID && confirmedRoot {
				replacedConvID = existingCID
			}
		}
	}
	if err := WriteSwitchSignal(paths, sig); err == nil && replacedConvID != "" {
		_ = os.Remove(SignalPath(paths, replacedConvID))
	}
}

func resolveRootConversation(conversationID, transcriptPath string) (string, bool) {
	curID := strings.TrimSpace(conversationID)
	curPath := strings.TrimSpace(transcriptPath)
	if curID == "" || curPath == "" {
		return curID, false
	}

	visited := map[string]bool{curID: true}
	for range 8 {
		parentID, isUserRoot := inspectTranscriptHead(curPath)
		if isUserRoot {
			return curID, true
		}
		if parentID == "" || visited[parentID] {
			return curID, false
		}
		visited[parentID] = true
		nextPath := replaceConversationPathSegment(curPath, curID, parentID)
		curID = parentID
		if nextPath == "" {
			return curID, false
		}
		if _, err := os.Stat(nextPath); err != nil {
			return curID, false
		}
		curPath = nextPath
	}
	return curID, false
}

func inspectTranscriptHead(path string) (parentID string, isUserRoot bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()

	reader := bufio.NewReaderSize(io.LimitReader(f, transcriptHeadMaxBytes), 8*1024)
	seenLines := 0
	for seenLines < maxTranscriptHeadLines {
		rawLine, readErr := reader.ReadBytes('\n')
		line := strings.TrimSpace(string(rawLine))
		if line != "" {
			seenLines++
			var step struct {
				Source  string `json:"source"`
				Content string `json:"content"`
			}
			if err := json.Unmarshal([]byte(line), &step); err != nil {
				return "", false
			}
			switch strings.ToUpper(strings.TrimSpace(step.Source)) {
			case "SYSTEM_SDK":
			case "SYSTEM":
				if m := subagentSenderPattern.FindStringSubmatch(step.Content); len(m) == 2 {
					return m[1], false
				}
			case "USER_EXPLICIT":
				return "", true
			default:
				return "", false
			}
		}
		if readErr != nil {
			break
		}
	}
	return "", false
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
