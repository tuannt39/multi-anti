package selector

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
)

// EvalRequest describes the context and constraints for a single account selection evaluation.
type EvalRequest struct {
	CurrentKey    domain.AccountKey
	CurrentModel  string
	TargetPool    domain.QuotaPool
	TargetModel   string
	ModelChain    []string
	FallbackOrder domain.FallbackOrder
	ForceSwitch   bool
	ExcludeKeys   map[domain.AccountKey]bool
	Now           time.Time
}

// CandidateScore summarizes one account's eligibility and ranking inputs.
type CandidateScore struct {
	Key        domain.AccountKey `json:"key"`
	Remaining  float64           `json:"remaining"`
	ResetAt    *time.Time        `json:"reset_at,omitempty"`
	Priority   int               `json:"priority"`
	LastUsed   *time.Time        `json:"last_used,omitempty"`
	Eligible   bool              `json:"eligible"`
	SkipReason string            `json:"skip_reason,omitempty"`
}

// Selector ranks candidate accounts and produces a SwitchDecision.
type Selector interface {
	Evaluate(state domain.StoreState, req EvalRequest) domain.SwitchDecision
	Rank(state domain.StoreState, req EvalRequest) []CandidateScore
}

// DefaultSelector implements the four built-in SwitchModes with deterministic tie-breaking.
type DefaultSelector struct{}

// NewDefaultSelector returns a DefaultSelector instance.
func NewDefaultSelector() *DefaultSelector {
	return &DefaultSelector{}
}

type scoredCandidate struct {
	score      CandidateScore
	hasQuota   bool
	isCurrent  bool
	blockReset *time.Time
}

// Evaluate picks the best eligible account (and model when ModelChain is set) or reports OutcomeNoneReady.
func (s *DefaultSelector) Evaluate(state domain.StoreState, req EvalRequest) domain.SwitchDecision {
	curKey := resolveCurrentKey(state, req)
	mode := resolveMode(state.Policy.Mode)
	if chain := domain.NormalizeModelChain(req.ModelChain); len(chain) > 0 {
		return s.evaluateModelChain(state, req, curKey, mode, chain)
	}
	effectivePool := state.ResolveTargetPool(req.TargetPool, req.TargetModel)
	ranked := s.rankCandidates(state, req, curKey, effectivePool, mode)

	if len(ranked) > 0 && ranked[0].score.Eligible {
		best := ranked[0].score
		if curKey != "" && best.Key == curKey {
			return domain.SwitchDecision{
				Outcome:            domain.OutcomeKeepCurrent,
				FromKey:            curKey,
				ToKey:              curKey,
				Reason:             fmt.Sprintf("current account remains selected (%s)", mode),
				CandidateRemaining: best.Remaining,
				Pool:               effectivePool,
			}
		}

		curReason := findSkipReason(ranked, curKey)
		reason := fmt.Sprintf("selected by %s", mode)
		if curKey != "" && curReason != "" {
			reason = fmt.Sprintf("switched from %s (%s) by %s", curKey, curReason, mode)
		}
		return domain.SwitchDecision{
			Outcome:            domain.OutcomeSwitched,
			FromKey:            curKey,
			ToKey:              best.Key,
			Reason:             reason,
			CandidateRemaining: best.Remaining,
			Pool:               effectivePool,
		}
	}

	return domain.SwitchDecision{
		Outcome:       domain.OutcomeNoneReady,
		FromKey:       curKey,
		Reason:        "no eligible accounts available",
		Pool:          effectivePool,
		EarliestReset: findEarliestReset(ranked),
	}
}

func (s *DefaultSelector) evaluateModelChain(
	state domain.StoreState,
	req EvalRequest,
	curKey domain.AccountKey,
	mode domain.SwitchMode,
	chain []string,
) domain.SwitchDecision {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	order := req.FallbackOrder
	if order == "" {
		order = state.Policy.FallbackOrder
	}
	if order == "" {
		order = domain.FallbackModelThenAccount
	}

	var curPool domain.QuotaPool
	if cm := strings.TrimSpace(req.CurrentModel); cm != "" {
		if curAcc, ok := state.Accounts[curKey]; ok {
			curPool = curAcc.ResolveTargetPool("", cm)
		} else {
			curPool = state.ResolveTargetPool("", cm)
		}
	}

	var earliestReset *time.Time
	recordReset := func(t *time.Time) {
		if t == nil {
			return
		}
		if earliestReset == nil || t.Before(*earliestReset) {
			earliestReset = copyTimePtr(t)
		}
	}

	if order == domain.FallbackModelThenAccount && req.ForceSwitch && curKey != "" && !req.ExcludeKeys[curKey] {
		if curAcc, ok := state.Accounts[curKey]; ok {
			for _, m := range chain {
				p := curAcc.ResolveTargetPool("", m)
				if curPool != "" && p == curPool {
					continue
				}
				sc := scoreAccount(curAcc, state.Policy, EvalRequest{
					CurrentKey:  curKey,
					TargetPool:  p,
					ExcludeKeys: req.ExcludeKeys,
					Now:         now,
				}, curKey, p, now)
				if sc.score.Eligible {
					return domain.SwitchDecision{
						Outcome:            domain.OutcomeSwitched,
						FromKey:            curKey,
						ToKey:              curKey,
						ToModel:            m,
						Pool:               p,
						CandidateRemaining: sc.score.Remaining,
						Reason:             fmt.Sprintf("switched model to %s on %s (%s)", m, curKey, p),
					}
				}
				recordReset(sc.blockReset)
			}
			if curPool != "" {
				curSc := scoreAccount(curAcc, state.Policy, EvalRequest{
					CurrentKey:  curKey,
					TargetPool:  curPool,
					ExcludeKeys: req.ExcludeKeys,
					Now:         now,
				}, curKey, curPool, now)
				recordReset(curSc.blockReset)
			}
		}
	}

	for _, m := range chain {
		p := state.ResolveTargetPool("", m)
		forceExcludeCurrent := req.ForceSwitch && curKey != "" && (order == domain.FallbackModelThenAccount || curPool == "" || p == curPool)
		ranked := s.rankCandidates(state, EvalRequest{
			CurrentKey:  curKey,
			TargetPool:  p,
			ForceSwitch: forceExcludeCurrent,
			ExcludeKeys: req.ExcludeKeys,
			Now:         now,
		}, curKey, p, mode)
		recordReset(findEarliestReset(ranked))
		if len(ranked) == 0 || !ranked[0].score.Eligible {
			continue
		}
		best := ranked[0].score
		outcome := domain.OutcomeSwitched
		reason := fmt.Sprintf("selected %s on %s by %s", m, best.Key, mode)
		switch {
		case !req.ForceSwitch && curKey != "" && best.Key == curKey:
			outcome = domain.OutcomeKeepCurrent
			reason = fmt.Sprintf("current account remains selected with %s (%s)", m, mode)
		case forceExcludeCurrent:
			reason = fmt.Sprintf("switched from %s to %s (%s) by %s", curKey, best.Key, m, mode)
		case req.ForceSwitch && best.Key == curKey:
			reason = fmt.Sprintf("switched model to %s on %s (%s)", m, best.Key, p)
		}
		return domain.SwitchDecision{
			Outcome:            outcome,
			FromKey:            curKey,
			ToKey:              best.Key,
			ToModel:            m,
			Pool:               p,
			CandidateRemaining: best.Remaining,
			Reason:             reason,
		}
	}

	return domain.SwitchDecision{
		Outcome:       domain.OutcomeNoneReady,
		FromKey:       curKey,
		Reason:        "no eligible accounts available",
		Pool:          state.ResolveTargetPool("", chain[0]),
		EarliestReset: earliestReset,
	}
}

// Rank evaluates and sorts all accounts in state, placing eligible candidates first in mode order.
func (s *DefaultSelector) Rank(state domain.StoreState, req EvalRequest) []CandidateScore {
	curKey := resolveCurrentKey(state, req)
	if req.TargetPool == "" && strings.TrimSpace(req.TargetModel) == "" {
		if chain := domain.NormalizeModelChain(req.ModelChain); len(chain) > 0 {
			req.TargetPool = state.ResolveTargetPool("", chain[0])
		}
	}
	effectivePool := state.ResolveTargetPool(req.TargetPool, req.TargetModel)
	mode := resolveMode(state.Policy.Mode)
	ranked := s.rankCandidates(state, req, curKey, effectivePool, mode)

	out := make([]CandidateScore, len(ranked))
	for i, c := range ranked {
		out[i] = c.score
	}
	return out
}

func (s *DefaultSelector) rankCandidates(
	state domain.StoreState,
	req EvalRequest,
	curKey domain.AccountKey,
	effectivePool domain.QuotaPool,
	mode domain.SwitchMode,
) []scoredCandidate {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	candidates := make([]scoredCandidate, 0, len(state.Accounts))
	for _, acc := range state.Accounts {
		candidates = append(candidates, scoreAccount(acc, state.Policy, req, curKey, effectivePool, now))
	}

	slices.SortFunc(candidates, func(a, b scoredCandidate) int {
		if a.score.Eligible != b.score.Eligible {
			if a.score.Eligible {
				return -1
			}
			return 1
		}
		if !a.score.Eligible {
			return strings.Compare(string(a.score.Key), string(b.score.Key))
		}
		return compareEligible(a, b, mode)
	})
	return candidates
}

func scoreAccount(
	acc domain.Account,
	policy domain.SelectionPolicy,
	req EvalRequest,
	curKey domain.AccountKey,
	effectivePool domain.QuotaPool,
	now time.Time,
) scoredCandidate {
	score := CandidateScore{
		Key:      acc.Key,
		Priority: acc.Priority,
		LastUsed: copyTimePtr(acc.LastUsedAt),
	}

	var hasPoolData bool
	var poolRem float64
	var poolReset *time.Time
	hasAnyQuota := acc.Quota != nil && (len(acc.Quota.Buckets) > 0 || len(acc.Quota.Models) > 0)
	if hasAnyQuota {
		poolRem, poolReset, hasPoolData = acc.Quota.PoolRemainingAt(effectivePool, now)
		if hasPoolData {
			score.Remaining = poolRem
			score.ResetAt = copyTimePtr(poolReset)
		}
	}

	if req.ExcludeKeys[acc.Key] {
		score.SkipReason = "excluded"
		var blockReset *time.Time
		if effHealth, cooldownUntil := acc.EffectiveHealthForPool(effectivePool, now); effHealth == domain.HealthCooldown {
			blockReset = copyTimePtr(cooldownUntil)
		}
		return scoredCandidate{score: score, blockReset: blockReset}
	}

	if req.ForceSwitch && curKey != "" && acc.Key == curKey {
		score.SkipReason = "force_switch_current"
		return scoredCandidate{score: score}
	}

	effHealth, cooldownUntil := acc.EffectiveHealthForPool(effectivePool, now)
	if effHealth != domain.HealthReady {
		score.SkipReason = "health_" + string(effHealth)
		var blockReset *time.Time
		if effHealth == domain.HealthCooldown {
			blockReset = laterTime(copyTimePtr(cooldownUntil), blockedQuotaReset(hasPoolData, poolRem, policy.MinRemainingThreshold, poolReset))
			if blockReset != nil {
				score.ResetAt = copyTimePtr(blockReset)
			}
		}
		return scoredCandidate{score: score, blockReset: blockReset}
	}

	if hasAnyQuota {
		if !hasPoolData {
			score.SkipReason = "pool_unavailable"
			return scoredCandidate{score: score}
		}
		if poolRem <= 0 {
			score.SkipReason = "quota_exhausted"
			return scoredCandidate{score: score, hasQuota: true, blockReset: copyTimePtr(poolReset)}
		}
		if poolRem < policy.MinRemainingThreshold {
			score.SkipReason = "below_threshold"
			return scoredCandidate{score: score, hasQuota: true, blockReset: copyTimePtr(poolReset)}
		}
	}

	score.Eligible = true
	return scoredCandidate{
		score:     score,
		hasQuota:  hasPoolData,
		isCurrent: curKey != "" && acc.Key == curKey && !req.ForceSwitch,
	}
}

func compareEligible(a, b scoredCandidate, mode domain.SwitchMode) int {
	switch mode {
	case domain.SwitchHighestRemaining:
		if a.hasQuota != b.hasQuota {
			if a.hasQuota {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.score.Remaining, a.score.Remaining); c != 0 {
			return c
		}
		return compareTieBreak(a, b)

	case domain.SwitchFillFirst:
		if a.isCurrent != b.isCurrent {
			if a.isCurrent {
				return -1
			}
			return 1
		}
		if a.hasQuota != b.hasQuota {
			if a.hasQuota {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(a.score.Remaining, b.score.Remaining); c != 0 {
			return c
		}
		return compareTieBreak(a, b)

	case domain.SwitchRoundRobin:
		if c := compareTimeOldest(a.score.LastUsed, b.score.LastUsed); c != 0 {
			return c
		}
		if c := cmp.Compare(b.score.Priority, a.score.Priority); c != 0 {
			return c
		}
		return strings.Compare(string(a.score.Key), string(b.score.Key))

	case domain.SwitchPriority:
		return compareTieBreak(a, b)

	default:
		if c := cmp.Compare(b.score.Remaining, a.score.Remaining); c != 0 {
			return c
		}
		return compareTieBreak(a, b)
	}
}

func compareTieBreak(a, b scoredCandidate) int {
	if c := cmp.Compare(b.score.Priority, a.score.Priority); c != 0 {
		return c
	}
	if c := compareTimeOldest(a.score.LastUsed, b.score.LastUsed); c != 0 {
		return c
	}
	return strings.Compare(string(a.score.Key), string(b.score.Key))
}

func compareTimeOldest(a, b *time.Time) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	case a.Before(*b):
		return -1
	case b.Before(*a):
		return 1
	default:
		return 0
	}
}

func resolveCurrentKey(state domain.StoreState, req EvalRequest) domain.AccountKey {
	if req.CurrentKey != "" {
		return req.CurrentKey
	}
	return state.ActiveKey
}

func resolveMode(m domain.SwitchMode) domain.SwitchMode {
	if m.IsValid() {
		return m
	}
	return domain.SwitchHighestRemaining
}

func findSkipReason(ranked []scoredCandidate, key domain.AccountKey) string {
	if key == "" {
		return ""
	}
	for _, c := range ranked {
		if c.score.Key == key {
			return c.score.SkipReason
		}
	}
	return ""
}

func findEarliestReset(ranked []scoredCandidate) *time.Time {
	var earliest *time.Time
	for _, c := range ranked {
		if c.blockReset == nil {
			continue
		}
		if earliest == nil || c.blockReset.Before(*earliest) {
			earliest = copyTimePtr(c.blockReset)
		}
	}
	return earliest
}

func blockedQuotaReset(hasPoolData bool, rem, threshold float64, poolReset *time.Time) *time.Time {
	if !hasPoolData || (rem > 0 && rem >= threshold) {
		return nil
	}
	return copyTimePtr(poolReset)
}

func laterTime(a, b *time.Time) *time.Time {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case b.After(*a):
		return b
	default:
		return a
	}
}

func copyTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

var (
	quotaExhaustedSubstrings = []string{
		"resource_exhausted",
		"quota_exhausted",
		"quota exceeded",
		"rate limit exceeded",
		"rate_limit_exceeded",
		"too many requests",
		"model_capacity_exhausted",
		"exhausted your capacity",
		"usage limit reached",
		"individual quota reached",
		"weekly limit",
		"weekly quota",
		"daily limit",
		"free tier limit",
		"5-hour quota",
		"5-hour limit",
		"spend-cap",
		"prepaid-balance",
		"insufficient_g1_credits",
		"quota limit",
		"usage limit",
		"token limit",
		"out of credits",
		"credits exhausted",
		"insufficient credits",
		"five-hour quota",
		"five-hour limit",
		"five hour quota",
		"five hour limit",
		"5h limit",
		"model quota",
	}
	capacityErrorSubstrings = []string{
		"model_capacity_exhausted",
		"exhausted your capacity",
	}
	contextWindowSubstrings = []string{
		"context window",
		"context length",
		"context token limit",
		"prompt token limit",
		"input token limit",
		"maximum context",
		"exceeds the maximum number of tokens",
		"max_tokens",
	}
	http429Pattern      = regexp.MustCompile(`(?i)(?:(?:http/\d(?:\.\d)?|\b(?:http|status|status_code|http_code|code|error|err)"?)\s*[:=(]?\s*429\b|\b429\s+(?:too\s+many\s+requests|resource_exhausted|rate[_\s-]*limit|quota)\b|^\s*429\s*$)`)
	goDurationPattern   = regexp.MustCompile(`(?i)(?:resets?\s+(?:in|after)|retry[-_\s]*(?:after|in|delay)|try\s+again\s+in|available\s+in)"?\s*[:=]?\s*"?((?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h|d)\s*)+)(?:[^a-zA-Z]|$)`)
	compactUnitPairRe   = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h|d)`)
	resetTimestampRegex = regexp.MustCompile(`(?i)(?:resets?\s+at|available\s+at|quota[_\s-]*reset[_\s-]*time(?:stamp)?|reset[_\s-]*time(?:stamp)?)"?\s*[:=]?\s*"?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))`)
	retryAfterSecRegex  = regexp.MustCompile(`(?i)retry[-_\s]*after"?\s*[:=]\s*"?(\d+)"?(?:\s|$|[,;}])`)
	humanDurationRegex  = regexp.MustCompile(`(?i)(?:resets?\s+(?:in|after)|retry[-_\s]*(?:after|in)|try\s+again\s+in|available\s+in)\s+((?:\d+\s*(?:days?|hours?|hrs?|minutes?|mins?|seconds?|secs?)(?:[\s,]+(?:and\s+)?)?)+)`)
	humanUnitPairRegex  = regexp.MustCompile(`(?i)(\d+)\s*(days?|hours?|hrs?|minutes?|mins?|seconds?|secs?)`)
	authExpiredSubstrings = []string{
		"unauthenticated",
		"invalid_grant",
		"token has been expired or revoked",
		"token expired",
		"expired token",
		"invalid authentication credentials",
		"oauth2: cannot fetch token",
		"you are not logged into antigravity",
		"authentication failed",
		"invalid_token",
		"re-authenticate",
		"reauthenticate",
	}
	http401Pattern                 = regexp.MustCompile(`(?i)(?:\b(?:http|status|code|error)\s*[:=]?\s*401\b|\b401\s+unauthorized\b)`)
	verificationRequiredSubstrings = []string{
		"verification required",
		"verification_required",
		"validation_required",
		"verify your account",
	}
)

// IsCapacityError reports whether text indicates transient server-side capacity exhaustion
// rather than depletion of the account's personal quota buckets.
func IsCapacityError(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	for _, sub := range capacityErrorSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func isContextWindowError(lower string) bool {
	for _, sub := range contextWindowSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// IsQuotaExhaustedError classifies error text from agy/CloudCode as quota exhaustion
// and extracts an optional retry/reset duration hint if present.
func IsQuotaExhaustedError(text string) (bool, *time.Duration) {
	return IsQuotaExhaustedErrorAt(text, time.Now().UTC())
}

// IsQuotaExhaustedErrorAt classifies error text as quota exhaustion and parses relative
// durations or absolute RFC3339 reset timestamps relative to now.
func IsQuotaExhaustedErrorAt(text string, now time.Time) (bool, *time.Duration) {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false, nil
	}

	matched := http429Pattern.MatchString(lower)
	if !matched {
		ctxErr := isContextWindowError(lower)
		for _, sub := range quotaExhaustedSubstrings {
			if sub == "token limit" && ctxErr {
				continue
			}
			if strings.Contains(lower, sub) {
				matched = true
				break
			}
		}
	}
	if !matched {
		return false, nil
	}

	if d := extractRetryDurationAt(text, now); d > 0 {
		return true, &d
	}
	return true, nil
}

// IsAuthExpiredError classifies error text from agy/CloudCode as OAuth token expiration or revocation.
func IsAuthExpiredError(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	if http401Pattern.MatchString(lower) {
		return true
	}
	for _, sub := range authExpiredSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// IsVerificationRequiredError classifies error text from agy/CloudCode as requiring Google account verification.
func IsVerificationRequiredError(text string) bool {
	lower := strings.ToLower(strings.TrimSpace(text))
	if lower == "" {
		return false
	}
	for _, sub := range verificationRequiredSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// ClassifySwitchError classifies error text into a SwitchTrigger and optional quota retry duration.
func ClassifySwitchError(text string) (domain.SwitchTrigger, *time.Duration) {
	return ClassifySwitchErrorAt(text, time.Now().UTC())
}

// ClassifySwitchErrorAt classifies error text into a SwitchTrigger and optional quota retry
// duration, resolving absolute RFC3339 reset timestamps relative to now.
func ClassifySwitchErrorAt(text string, now time.Time) (domain.SwitchTrigger, *time.Duration) {
	if ok, dur := IsQuotaExhaustedErrorAt(text, now); ok {
		return domain.SwitchTriggerQuota, dur
	}
	if IsAuthExpiredError(text) {
		return domain.SwitchTriggerAuth, nil
	}
	if IsVerificationRequiredError(text) {
		return domain.SwitchTriggerVerification, nil
	}
	return "", nil
}

// ResolveQuotaCooldownDeadline returns the reset deadline for a quota cooldown or nil when
// callers should fall back to Policy.CooldownDefault.
func ResolveQuotaCooldownDeadline(acc domain.Account, pool domain.QuotaPool, threshold float64, retryDur *time.Duration, isCapacity bool, now time.Time) *time.Time {
	if retryDur != nil && *retryDur > 0 {
		t := now.Add(*retryDur).UTC()
		return &t
	}
	if isCapacity || acc.Quota == nil {
		return nil
	}
	rem, resetAt, ok := acc.Quota.PoolRemainingAt(pool, now)
	if !ok || resetAt == nil || !resetAt.After(now) {
		return nil
	}
	if rem <= 0 || rem < threshold {
		t := resetAt.UTC()
		return &t
	}
	return nil
}

func parseCompactDuration(raw string) (time.Duration, bool) {
	compact := strings.Join(strings.Fields(strings.ToLower(raw)), "")
	compact = strings.TrimRight(compact, `.,;:"')}]`)
	if d, err := time.ParseDuration(compact); err == nil && d > 0 {
		return d, true
	}
	matches := compactUnitPairRe.FindAllStringSubmatch(compact, -1)
	if len(matches) == 0 {
		return 0, false
	}
	var total time.Duration
	for _, m := range matches {
		if len(m) != 3 {
			continue
		}
		val, err := strconv.ParseFloat(m[1], 64)
		if err != nil || val < 0 {
			continue
		}
		switch m[2] {
		case "d":
			total += time.Duration(val * float64(24*time.Hour))
		case "h":
			total += time.Duration(val * float64(time.Hour))
		case "m":
			total += time.Duration(val * float64(time.Minute))
		case "s":
			total += time.Duration(val * float64(time.Second))
		case "ms":
			total += time.Duration(val * float64(time.Millisecond))
		case "us", "µs":
			total += time.Duration(val * float64(time.Microsecond))
		case "ns":
			total += time.Duration(val)
		}
	}
	return total, total > 0
}

func extractRetryDurationAt(text string, now time.Time) time.Duration {
	if m := humanDurationRegex.FindStringSubmatch(text); len(m) == 2 {
		var total time.Duration
		for _, pair := range humanUnitPairRegex.FindAllStringSubmatch(m[1], -1) {
			if len(pair) != 3 {
				continue
			}
			n, err := strconv.Atoi(pair[1])
			if err != nil || n <= 0 {
				continue
			}
			unit := strings.ToLower(pair[2])
			switch {
			case strings.HasPrefix(unit, "day"):
				total += time.Duration(n) * 24 * time.Hour
			case strings.HasPrefix(unit, "hour"), strings.HasPrefix(unit, "hr"):
				total += time.Duration(n) * time.Hour
			case strings.HasPrefix(unit, "min"):
				total += time.Duration(n) * time.Minute
			case strings.HasPrefix(unit, "sec"):
				total += time.Duration(n) * time.Second
			}
		}
		if total > 0 {
			return total
		}
	}
	if m := goDurationPattern.FindStringSubmatch(text); len(m) == 2 {
		if d, ok := parseCompactDuration(m[1]); ok {
			return d
		}
	}
	if m := retryAfterSecRegex.FindStringSubmatch(text); len(m) == 2 {
		if sec, err := strconv.Atoi(m[1]); err == nil && sec > 0 {
			return time.Duration(sec) * time.Second
		}
	}
	if !now.IsZero() {
		if m := resetTimestampRegex.FindStringSubmatch(text); len(m) == 2 {
			rawTS := m[1]
			if n := len(rawTS); n >= 5 && (rawTS[n-5] == '+' || rawTS[n-5] == '-') && rawTS[n-3] != ':' {
				rawTS = rawTS[:n-2] + ":" + rawTS[n-2:]
			}
			if ts, err := time.Parse(time.RFC3339Nano, rawTS); err == nil && ts.After(now) {
				return ts.Sub(now)
			}
		}
	}
	return 0
}

// MarkAccountPoolCooldown cools down a single quota pool on acc while keeping other pools eligible.
// It also mirrors the earliest active pool cooldown into acc.Health for legacy single-pool views.
func MarkAccountPoolCooldown(acc *domain.Account, pool domain.QuotaPool, resetAt *time.Time, reason string, fallback time.Duration, now time.Time) {
	if acc == nil {
		return
	}
	if pool != domain.PoolGemini && pool != domain.Pool3P {
		MarkAccountCooldown(acc, resetAt, reason, fallback, now)
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	until := resolveCooldownUntil(resetAt, fallback, now)
	cleanedReason := strings.TrimSpace(reason)

	acc.PruneExpiredPoolCooldowns(now)
	if acc.PoolCooldowns == nil {
		acc.PoolCooldowns = make(map[domain.QuotaPool]domain.PoolCooldown, 1)
	}
	acc.PoolCooldowns[pool] = domain.PoolCooldown{
		Reason:    cleanedReason,
		Until:     &until,
		UpdatedAt: now,
	}

	var earliest *time.Time
	for _, pc := range acc.PoolCooldowns {
		if pc.Until == nil {
			earliest = nil
			break
		}
		if earliest == nil || pc.Until.Before(*earliest) {
			earliest = copyTimePtr(pc.Until)
		}
	}
	acc.Health = domain.AccountHealth{
		Status:        domain.HealthCooldown,
		Reason:        cleanedReason,
		CooldownUntil: earliest,
		UpdatedAt:     now,
	}
}

func resolveCooldownUntil(resetAt *time.Time, fallback time.Duration, now time.Time) time.Time {
	if resetAt != nil && resetAt.After(now) {
		return resetAt.UTC()
	}
	if fallback > 0 {
		return now.Add(fallback)
	}
	return now.Add(domain.DefaultSelectionPolicy().CooldownDefault)
}

// MarkAccountCooldown transitions acc to HealthCooldown until resetAt (when in the future)
// or now + fallback otherwise.
func MarkAccountCooldown(acc *domain.Account, resetAt *time.Time, reason string, fallback time.Duration, now time.Time) {
	if acc == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	until := resolveCooldownUntil(resetAt, fallback, now)

	acc.PoolCooldowns = nil
	acc.Health = domain.AccountHealth{
		Status:        domain.HealthCooldown,
		Reason:        strings.TrimSpace(reason),
		CooldownUntil: &until,
		UpdatedAt:     now,
	}
}

// MarkAccountNeedsReauth transitions acc to HealthNeedsReauth and clears any active cooldown deadline.
func MarkAccountNeedsReauth(acc *domain.Account, reason string, now time.Time) {
	if acc == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	acc.PoolCooldowns = nil
	acc.Health = domain.AccountHealth{
		Status:    domain.HealthNeedsReauth,
		Reason:    strings.TrimSpace(reason),
		UpdatedAt: now,
	}
}

// MarkAccountNeedsVerification transitions acc to HealthNeedsVerification and clears any active cooldown deadline.
func MarkAccountNeedsVerification(acc *domain.Account, reason string, now time.Time) {
	if acc == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	acc.PoolCooldowns = nil
	acc.Health = domain.AccountHealth{
		Status:    domain.HealthNeedsVerification,
		Reason:    strings.TrimSpace(reason),
		UpdatedAt: now,
	}
}

// MarkPoolExhausted zeroes cached remaining fractions for pool in acc.Quota so offline views reflect exhaustion immediately.
func MarkPoolExhausted(acc *domain.Account, pool domain.QuotaPool, resetAt *time.Time) {
	if acc == nil || acc.Quota == nil || pool == "" || pool == domain.PoolOther {
		return
	}
	snap := *acc.Quota
	changed := false

	if len(snap.Buckets) > 0 {
		buckets := slices.Clone(snap.Buckets)
		var has5h, hasWeekly bool
		for _, b := range buckets {
			if b.Pool != pool {
				continue
			}
			switch b.Window {
			case domain.Window5h:
				has5h = true
			case domain.WindowWeekly:
				hasWeekly = true
			}
		}
		only5h := has5h && hasWeekly && resetAt != nil && !acc.Health.UpdatedAt.IsZero() &&
			resetAt.After(acc.Health.UpdatedAt) && resetAt.Sub(acc.Health.UpdatedAt) <= 6*time.Hour

		for i := range buckets {
			if buckets[i].Pool != pool {
				continue
			}
			if only5h && buckets[i].Window != domain.Window5h {
				continue
			}
			buckets[i].RemainingFraction = 0
			if resetAt != nil {
				buckets[i].ResetAt = copyTimePtr(resetAt)
			}
			changed = true
		}
		snap.Buckets = buckets
	}

	if len(snap.Models) > 0 {
		models := slices.Clone(snap.Models)
		for i := range models {
			inferred := snap.InferPoolForModel(models[i].ModelID)
			if inferred == domain.PoolOther && models[i].DisplayName != "" {
				inferred = domain.ClassifyPool(models[i].DisplayName)
			}
			if inferred != pool {
				continue
			}
			models[i].RemainingFraction = 0
			if resetAt != nil {
				models[i].ResetAt = copyTimePtr(resetAt)
			}
			changed = true
		}
		snap.Models = models
	}

	if changed {
		acc.Quota = &snap
	}
}
