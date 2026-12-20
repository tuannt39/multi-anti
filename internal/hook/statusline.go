package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/platform"
	"github.com/tuannt/multi-anti/internal/quota"
	"github.com/tuannt/multi-anti/internal/selector"
	"github.com/tuannt/multi-anti/internal/store"
)

// StatusLineQuotaBucket captures one quota bucket reading piped to statusLine stdin.
type StatusLineQuotaBucket struct {
	RemainingFraction *float64 `json:"remaining_fraction,omitempty"`
	ResetTime         string   `json:"reset_time,omitempty"`
	ResetInSeconds    *float64 `json:"reset_in_seconds,omitempty"`
}

// StatusLineModel captures the active model metadata piped to statusLine stdin.
type StatusLineModel struct {
	ID          string `json:"id,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
}

// StatusLineInput captures the JSON payload piped by agy to the statusLine command.
type StatusLineInput struct {
	Email          string                           `json:"email,omitempty"`
	PlanTier       string                           `json:"plan_tier,omitempty"`
	Quota          map[string]StatusLineQuotaBucket `json:"quota,omitempty"`
	AgentState     string                           `json:"agent_state,omitempty"`
	ConversationID string                           `json:"conversation_id,omitempty"`
	Model          *StatusLineModel                 `json:"model,omitempty"`
}

// HandleStatusLine renders a compact multi-line status table without writing to the store,
// overlaying live stdin quota and plan tier data in memory.
func (h *Handler) HandleStatusLine(ctx context.Context, stdin []byte) (string, error) {
	input, isJSONObj := parseStatusLineInput(stdin)
	now := h.currentTime()
	if isJSONObj && strings.TrimSpace(input.Email) == "" && !hasStatusLineQuotaReading(input.Quota) {
		return "", nil
	}

	if h.store == nil {
		return sanitizeMultiLine(renderStatusWithoutStore(input, now)), nil
	}

	storeCtx, cancel := statusLineStoreContext(ctx)
	defer cancel()

	paths := h.store.Paths()
	state, err := h.store.Load(storeCtx)
	if err != nil {
		return sanitizeMultiLine(renderStatusWithoutStore(input, now)), nil
	}

	activeKey := resolveStatusLineAccountKey(paths, state, input.Email)
	if cleanEmail := strings.TrimSpace(input.Email); cleanEmail != "" {
		if key, normErr := domain.NormalizeAccountKey(cleanEmail, ""); normErr == nil {
			if _, exists := state.Accounts[key]; !exists {
				accounts := maps.Clone(state.Accounts)
				if accounts == nil {
					accounts = make(map[domain.AccountKey]domain.Account, 1)
				}
				accounts[key] = domain.Account{
					Key:   key,
					Email: cleanEmail,
					Health: domain.AccountHealth{
						Status: domain.HealthReady,
					},
				}
				state.Accounts = accounts
				activeKey = key
			}
		}
	}

	if activeKey != "" && (len(input.Quota) > 0 || domain.ClassifyTier(input.PlanTier) != domain.TierUnknown) {
		if acc, ok := state.Accounts[activeKey]; ok {
			if nextSnap, changed := applyStatusLineBuckets(&acc, input, now); changed {
				acc.Quota = nextSnap
				state.Accounts[activeKey] = acc
			}
		}
	}

	return sanitizeMultiLine(h.renderStatusLine(state, activeKey, input, now)), nil
}

// RefreshStatusLineCache loads state from st and atomically updates the pre-rendered status line cache file.
func RefreshStatusLineCache(ctx context.Context, st store.Store, sel selector.Selector, now time.Time) error {
	_, err := RefreshAndRenderStatusLine(ctx, st, sel, now)
	return err
}

// RefreshAndRenderStatusLine loads state from st, atomically updates the pre-rendered status line cache file,
// and returns the rendered compact status line text.
func RefreshAndRenderStatusLine(ctx context.Context, st store.Store, sel selector.Selector, now time.Time) (string, error) {
	if st == nil {
		return "", nil
	}
	h := NewHandler(HandlerConfig{
		Store:    st,
		Selector: sel,
		Now:      func() time.Time { return now },
	})
	storeCtx, cancel := statusLineStoreContext(ctx)
	defer cancel()
	state, err := st.Load(storeCtx)
	if err != nil {
		return "", err
	}
	paths := st.Paths()
	activeKey := resolveActiveAccountKey(paths, state)
	if isFileAuthSyncActive() && activeKey == "" {
		if _, statErr := os.Stat(paths.NativeAgyTokenPath()); os.IsNotExist(statErr) {
			return "", writeStatusLineCacheFile(storeCtx, paths.StatusLineCacheFile(), "")
		}
	}
	rendered := sanitizeMultiLine(h.renderStatusLine(state, activeKey, StatusLineInput{}, h.currentTime()))
	if err := writeStatusLineCacheFile(storeCtx, paths.StatusLineCacheFile(), rendered); err != nil {
		return rendered, err
	}
	return rendered, nil
}

func (h *Handler) writeStatusLineCacheBestEffort(ctx context.Context, state domain.StoreState, activeKey domain.AccountKey, input StatusLineInput, now time.Time) {
	if h.store == nil {
		return
	}
	rendered := sanitizeMultiLine(h.renderStatusLine(state, activeKey, input, now))
	cacheCtx, cacheCancel := statusLineStoreContext(ctx)
	defer cacheCancel()
	_ = writeStatusLineCacheFile(cacheCtx, h.store.Paths().StatusLineCacheFile(), rendered)
}

func writeStatusLineCacheFile(ctx context.Context, cachePath, content string) error {
	if strings.TrimSpace(cachePath) == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(content) == "" {
		if err := os.Remove(cachePath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	desired := []byte(content + "\n")
	if existing, err := platform.ReadFileAtomicContext(ctx, cachePath); err == nil && bytes.Equal(existing, desired) {
		return nil
	}
	return platform.WriteFileAtomicNoSyncContext(ctx, cachePath, desired, false)
}

func (h *Handler) renderStatusLine(state domain.StoreState, activeKey domain.AccountKey, input StatusLineInput, now time.Time) string {
	if len(state.Accounts) == 0 && strings.TrimSpace(input.Email) == "" {
		return "[multi-anti: unconfigured]"
	}
	if len(state.Accounts) == 0 {
		return renderStatusWithoutStore(input, now)
	}

	var modelID string
	if input.Model != nil {
		modelID = strings.TrimSpace(input.Model.ID)
	}

	if len(state.Accounts) == 1 {
		if acc, hasAcc := state.Accounts[activeKey]; hasAcc &&
			acc.Health.EffectiveStatus(now) == domain.HealthReady &&
			(acc.Quota == nil || (len(acc.Quota.Buckets) == 0 && len(acc.Quota.Models) == 0)) &&
			snapshotFromStatusInput(input.Quota, now) == nil {
			return fmt.Sprintf("[multi-anti: %s]", sanitizeSingleLine(displayAccount(acc)))
		}
	}

	evalReq := selector.EvalRequest{
		CurrentKey:  activeKey,
		TargetModel: modelID,
		Now:         now,
	}
	nextReq := evalReq
	nextReq.ForceSwitch = true
	if modelChain, fallbackOrder := resolveStopModelChain(state.Policy); len(modelChain) > 0 {
		evalReq.TargetModel = ""
		evalReq.ModelChain = modelChain
		evalReq.FallbackOrder = fallbackOrder
		nextReq.ModelChain = modelChain
		nextReq.FallbackOrder = fallbackOrder
		if activeKey != "" {
			nextReq.ExcludeKeys = map[domain.AccountKey]bool{activeKey: true}
		}
	}
	decision := h.selector.Evaluate(state, nextReq)
	var nextKey domain.AccountKey
	if decision.Outcome == domain.OutcomeSwitched && decision.ToKey != "" && decision.ToKey != activeKey {
		nextKey = decision.ToKey
	}

	ranked := h.selector.Rank(state, evalReq)

	seen := make(map[domain.AccountKey]bool, len(state.Accounts))
	rows := make([]statusTableRow, 0, len(state.Accounts))

	if acc, hasAcc := state.Accounts[activeKey]; hasAcc {
		seen[activeKey] = true
		activeSnap := acc.Quota
		if activeSnap == nil || (len(activeSnap.Buckets) == 0 && len(activeSnap.Models) == 0) {
			activeSnap = snapshotFromStatusInput(input.Quota, now)
		}
		rows = append(rows, statusTableRow{
			marker: "*",
			label:  displayAccount(acc),
			snap:   activeSnap,
			status: formatAccountRowStatus(acc, state.Policy.MinRemainingThreshold, true, false, now),
		})
	}

	if nextKey != "" && !seen[nextKey] {
		if nextAcc, exists := state.Accounts[nextKey]; exists {
			seen[nextKey] = true
			rows = append(rows, statusTableRow{
				marker: ">",
				label:  displayAccount(nextAcc),
				snap:   nextAcc.Quota,
				status: formatAccountRowStatus(nextAcc, state.Policy.MinRemainingThreshold, false, true, now),
			})
		}
	}

	for _, sc := range ranked {
		if seen[sc.Key] {
			continue
		}
		acc, exists := state.Accounts[sc.Key]
		if !exists {
			continue
		}
		seen[sc.Key] = true
		rows = append(rows, statusTableRow{
			marker: " ",
			label:  displayAccount(acc),
			snap:   acc.Quota,
			status: formatAccountRowStatus(acc, state.Policy.MinRemainingThreshold, false, false, now),
		})
	}

	if len(seen) < len(state.Accounts) {
		var extraKeys []domain.AccountKey
		for k := range state.Accounts {
			if !seen[k] {
				extraKeys = append(extraKeys, k)
			}
		}
		slices.Sort(extraKeys)
		for _, k := range extraKeys {
			acc := state.Accounts[k]
			rows = append(rows, statusTableRow{
				marker: " ",
				label:  displayAccount(acc),
				snap:   acc.Quota,
				status: formatAccountRowStatus(acc, state.Policy.MinRemainingThreshold, false, false, now),
			})
		}
	}

	return renderStatusTable(rows, now)
}

func renderStatusWithoutStore(input StatusLineInput, now time.Time) string {
	email := strings.TrimSpace(input.Email)
	if email == "" {
		return "[multi-anti: unconfigured]"
	}
	snap := snapshotFromStatusInput(input.Quota, now)
	if snap == nil {
		return fmt.Sprintf("[multi-anti: %s]", sanitizeSingleLine(email))
	}
	return renderStatusTable([]statusTableRow{
		{
			marker: "*",
			label:  sanitizeSingleLine(email),
			snap:   snap,
			status: "active",
		},
	}, now)
}

type statusTableRow struct {
	marker string
	label  string
	snap   *domain.QuotaSnapshot
	status string
}

func formatCooldownLabel(acc domain.Account, threshold float64, now time.Time) string {
	label := "cooldown"
	until := acc.Health.CooldownUntil
	if activePCs := acc.ActivePoolCooldowns(now); len(activePCs) == 1 && acc.Quota != nil {
		if pc, ok := activePCs[domain.PoolGemini]; ok {
			if rem, _, has := acc.Quota.PoolRemainingAt(domain.Pool3P, now); has && rem > 0 && rem >= threshold {
				label = "gemini cd"
				until = pc.Until
			}
		} else if pc, ok := activePCs[domain.Pool3P]; ok {
			if rem, _, has := acc.Quota.PoolRemainingAt(domain.PoolGemini, now); has && rem > 0 && rem >= threshold {
				label = "3p cd"
				until = pc.Until
			}
		}
	}
	if until != nil && until.After(now) {
		label += " " + domain.FormatDurationCompact(until.Sub(now))
	}
	return label
}

func formatAccountRowStatus(acc domain.Account, threshold float64, isActive, isNext bool, now time.Time) string {
	eff := acc.Health.EffectiveStatus(now)
	var healthStr string
	switch eff {
	case domain.HealthCooldown:
		healthStr = formatCooldownLabel(acc, threshold, now)
	case domain.HealthNeedsReauth:
		healthStr = "reauth"
	case domain.HealthNeedsVerification:
		healthStr = "verify"
	case domain.HealthDisabled:
		healthStr = "disabled"
	default:
		healthStr = "ready"
	}
	if isActive {
		if eff == domain.HealthReady {
			return "active"
		}
		return fmt.Sprintf("active (%s)", healthStr)
	}
	if isNext {
		return "next"
	}
	return healthStr
}

func extractPoolSlots(snap *domain.QuotaSnapshot, pool domain.QuotaPool, now time.Time) (slot5h, slotWeekly, slotUnknown statusWindowSlot, ok bool) {
	if snap == nil {
		return slot5h, slotWeekly, slotUnknown, false
	}
	if len(snap.Buckets) > 0 {
		for _, b := range snap.Buckets {
			if b.Pool != pool {
				continue
			}
			rem, resetAt := b.EffectiveAt(now)
			switch b.Window {
			case domain.Window5h:
				slot5h.add(rem, resetAt)
			case domain.WindowWeekly:
				slotWeekly.add(rem, resetAt)
			default:
				slotUnknown.add(rem, resetAt)
			}
		}
		return slot5h, slotWeekly, slotUnknown, slot5h.has || slotWeekly.has || slotUnknown.has
	}
	if len(snap.Models) > 0 {
		rem, resetAt, has := snap.PoolRemainingAt(pool, now)
		if has {
			slotUnknown.add(rem, resetAt)
			return slot5h, slotWeekly, slotUnknown, true
		}
	}
	return slot5h, slotWeekly, slotUnknown, false
}

// FormatDualWindowCell renders a compact "5h/wk" cell for pool inside snap, using "-" for missing data.
func FormatDualWindowCell(snap *domain.QuotaSnapshot, pool domain.QuotaPool, now time.Time) string {
	slot5h, slotWeekly, slotUnknown, ok := extractPoolSlots(snap, pool, now)
	if !ok {
		return "-"
	}
	if slot5h.has || slotWeekly.has {
		left := "-"
		if slot5h.has {
			left = formatStatusWindowReading("", slot5h.rem, slot5h.resetAt, now)
		}
		right := "-"
		if slotWeekly.has {
			right = formatStatusWindowReading("", slotWeekly.rem, slotWeekly.resetAt, now)
		}
		return left + "/" + right
	}
	return formatStatusWindowReading("", slotUnknown.rem, slotUnknown.resetAt, now)
}

func formatSingleOrDualWindowCell(snap *domain.QuotaSnapshot, pool domain.QuotaPool, now time.Time) string {
	slot5h, slotWeekly, slotUnknown, ok := extractPoolSlots(snap, pool, now)
	if !ok {
		return "-"
	}
	if slot5h.has && slotWeekly.has {
		return formatStatusWindowReading("", slot5h.rem, slot5h.resetAt, now) + "/" +
			formatStatusWindowReading("", slotWeekly.rem, slotWeekly.resetAt, now)
	}
	if slotWeekly.has {
		return formatStatusWindowReading("", slotWeekly.rem, slotWeekly.resetAt, now)
	}
	if slot5h.has {
		return formatStatusWindowReading("5h", slot5h.rem, slot5h.resetAt, now)
	}
	return formatStatusWindowReading("", slotUnknown.rem, slotUnknown.resetAt, now)
}

func truncateStatusLabel(s string, maxLen int) string {
	if len(s) <= maxLen || maxLen <= 3 {
		return s
	}
	return s[:maxLen-3] + "..."
}

func renderStatusTable(rows []statusTableRow, now time.Time) string {
	hasOther := false
	hasLongStatus := false
	for _, r := range rows {
		if _, _, _, ok := extractPoolSlots(r.snap, domain.PoolOther, now); ok {
			hasOther = true
		}
		if len(r.status) > 14 {
			hasLongStatus = true
		}
	}

	maxLabelLen := 30
	if hasOther {
		maxLabelLen = 22
	} else if hasLongStatus {
		maxLabelLen = 26
	}

	var buf bytes.Buffer
	tw := tabwriter.NewWriter(&buf, 0, 2, 2, ' ', 0)
	if hasOther {
		fmt.Fprintln(tw, "multi-anti\tGEMINI 5h/wk\tCLAUDE/GPT 5h/wk\tOTHER\tSTATUS")
	} else {
		fmt.Fprintln(tw, "multi-anti\tGEMINI 5h/wk\tCLAUDE/GPT 5h/wk\tSTATUS")
	}

	for _, r := range rows {
		acctCell := r.marker + " " + truncateStatusLabel(sanitizeSingleLine(r.label), maxLabelLen)
		gemCell := FormatDualWindowCell(r.snap, domain.PoolGemini, now)
		cpCell := FormatDualWindowCell(r.snap, domain.Pool3P, now)
		if hasOther {
			otherCell := formatSingleOrDualWindowCell(r.snap, domain.PoolOther, now)
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", acctCell, gemCell, cpCell, otherCell, sanitizeSingleLine(r.status))
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", acctCell, gemCell, cpCell, sanitizeSingleLine(r.status))
		}
	}
	_ = tw.Flush()
	return sanitizeMultiLine(buf.String())
}

type statusWindowSlot struct {
	has     bool
	rem     float64
	resetAt *time.Time
}

func (s *statusWindowSlot) add(rem float64, resetAt *time.Time) {
	c := clampFraction(rem)
	if !s.has || c < s.rem || (c == s.rem && domain.IsMoreConstrainingReset(c, resetAt, s.resetAt)) {
		s.has = true
		s.rem = c
		s.resetAt = resetAt
	}
}

func snapshotFromStatusInput(quotaMap map[string]StatusLineQuotaBucket, now time.Time) *domain.QuotaSnapshot {
	if len(quotaMap) == 0 {
		return nil
	}
	keys := make([]string, 0, len(quotaMap))
	for k := range quotaMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	buckets := make([]domain.QuotaBucket, 0, len(keys))
	for _, k := range keys {
		b := quotaMap[k]
		if b.RemainingFraction == nil {
			continue
		}
		buckets = append(buckets, domain.QuotaBucket{
			GroupID:           k,
			DisplayName:       k,
			Pool:              domain.ClassifyPool(k),
			Window:            domain.ClassifyWindow(k),
			RemainingFraction: clampFraction(*b.RemainingFraction),
			ResetAt:           parseStatusLineReset(b, now),
		})
	}
	if len(buckets) == 0 {
		return nil
	}
	return &domain.QuotaSnapshot{Buckets: buckets}
}

func formatStatusWindowReading(prefix string, rem float64, resetAt *time.Time, now time.Time) string {
	pct := roundPercent(rem)
	val := fmt.Sprintf("%d%%", pct)
	if pct < 100 {
		if rt, ok := domain.DescribeReset(resetAt, now, time.UTC); ok && !rt.Due {
			val += "(" + rt.Compact + ")"
		}
	}
	if prefix != "" {
		return prefix + ":" + val
	}
	return val
}

func applyStatusLineBuckets(acc *domain.Account, input StatusLineInput, now time.Time) (*domain.QuotaSnapshot, bool) {
	if acc == nil {
		return nil, false
	}
	incomingTier := domain.ClassifyTier(input.PlanTier)
	if len(input.Quota) == 0 && (acc.Quota == nil || incomingTier == domain.TierUnknown || acc.Quota.Tier == incomingTier) {
		return acc.Quota, false
	}

	var snap domain.QuotaSnapshot
	created := false
	changed := false
	if acc.Quota != nil {
		snap = *acc.Quota
		snap.Buckets = slices.Clone(acc.Quota.Buckets)
		snap.Models = slices.Clone(acc.Quota.Models)
		if incomingTier != domain.TierUnknown && snap.Tier != incomingTier {
			snap.Tier = incomingTier
			changed = true
		}
	} else {
		created = true
		snap = domain.QuotaSnapshot{
			FetchedAt: now,
			Source:    domain.QuotaSourceSummary,
			Tier:      incomingTier,
		}
	}

	keys := make([]string, 0, len(input.Quota))
	for k := range input.Quota {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, bucketKey := range keys {
		reading := input.Quota[bucketKey]
		if reading.RemainingFraction == nil {
			continue
		}
		rem := clampFraction(*reading.RemainingFraction)
		resetAt, resetRelative := parseStatusLineResetWithOrigin(reading, now)
		if mergeSingleStatusBucket(&snap, created, bucketKey, rem, resetAt, resetRelative, now) {
			changed = true
		}
	}

	if !changed {
		return acc.Quota, false
	}
	snap.FetchedAt = now
	return &snap, true
}

func mergeSingleStatusBucket(snap *domain.QuotaSnapshot, created bool, bucketKey string, rem float64, resetAt *time.Time, resetRelative bool, now time.Time) bool {
	matched := false
	changed := false
	for i := range snap.Buckets {
		if strings.EqualFold(snap.Buckets[i].GroupID, bucketKey) ||
			strings.EqualFold(snap.Buckets[i].DisplayName, bucketKey) {
			if updateBucketReading(&snap.Buckets[i], rem, resetAt, resetRelative, now) {
				changed = true
			}
			matched = true
		}
	}
	if matched {
		return changed
	}

	inferredPool := domain.ClassifyPool(bucketKey)
	inferredWindow := domain.ClassifyWindow(bucketKey)
	if inferredPool != domain.PoolOther {
		if poolMatched, poolChanged := updatePoolMatchingBuckets(snap.Buckets, inferredPool, inferredWindow, rem, resetAt, resetRelative, now); poolMatched {
			return poolChanged
		}
	}

	modelMatched := false
	for i := range snap.Models {
		if strings.EqualFold(snap.Models[i].ModelID, bucketKey) ||
			strings.EqualFold(snap.Models[i].DisplayName, bucketKey) ||
			(inferredPool != domain.PoolOther && snap.InferPoolForModel(snap.Models[i].ModelID) == inferredPool) {
			if updateModelReading(&snap.Models[i], rem, resetAt, resetRelative, now) {
				changed = true
			}
			modelMatched = true
		}
	}
	if modelMatched {
		return changed
	}

	if created || (len(snap.Buckets) == 0 && len(snap.Models) == 0) {
		snap.Buckets = append(snap.Buckets, domain.QuotaBucket{
			GroupID:           bucketKey,
			DisplayName:       bucketKey,
			Pool:              inferredPool,
			Window:            inferredWindow,
			RemainingFraction: rem,
			ResetAt:           resetAt,
		})
		return true
	}
	return false
}

func updatePoolMatchingBuckets(
	buckets []domain.QuotaBucket,
	pool domain.QuotaPool,
	window domain.QuotaWindow,
	rem float64,
	resetAt *time.Time,
	resetRelative bool,
	now time.Time,
) (matched bool, changed bool) {
	if window != domain.WindowUnknown {
		for i := range buckets {
			if buckets[i].Pool != pool {
				continue
			}
			if buckets[i].Window != domain.WindowUnknown && buckets[i].Window != window {
				continue
			}
			if updateBucketReading(&buckets[i], rem, resetAt, resetRelative, now) {
				changed = true
			}
			matched = true
		}
		return matched, changed
	}

	var poolIdx, unknownIdx []int
	for i := range buckets {
		if buckets[i].Pool != pool {
			continue
		}
		poolIdx = append(poolIdx, i)
		if buckets[i].Window == domain.WindowUnknown {
			unknownIdx = append(unknownIdx, i)
		}
	}
	switch {
	case len(unknownIdx) > 0:
		for _, idx := range unknownIdx {
			if updateBucketReading(&buckets[idx], rem, resetAt, resetRelative, now) {
				changed = true
			}
		}
		return true, changed
	case len(poolIdx) == 1:
		return true, updateBucketReading(&buckets[poolIdx[0]], rem, resetAt, resetRelative, now)
	case len(poolIdx) > 1:
		return true, updateUniqueResetMatchingBucket(buckets, poolIdx, rem, resetAt, resetRelative, now)
	default:
		return false, false
	}
}

func updateUniqueResetMatchingBucket(buckets []domain.QuotaBucket, poolIdx []int, rem float64, resetAt *time.Time, resetRelative bool, now time.Time) bool {
	if resetAt == nil {
		return false
	}
	var matchedResetIdx int
	matchCount := 0
	for _, idx := range poolIdx {
		if buckets[idx].ResetAt != nil && resetTimesMatch(*buckets[idx].ResetAt, *resetAt) {
			matchedResetIdx = idx
			matchCount++
		}
	}
	if matchCount != 1 {
		return false
	}
	return updateBucketReading(&buckets[matchedResetIdx], rem, resetAt, resetRelative, now)
}

func updateBucketReading(b *domain.QuotaBucket, rem float64, resetAt *time.Time, resetRelative bool, now time.Time) bool {
	return applyQuotaReadingUpdate(&b.RemainingFraction, &b.ResetAt, rem, resetAt, resetRelative, now)
}

func updateModelReading(m *domain.ModelQuota, rem float64, resetAt *time.Time, resetRelative bool, now time.Time) bool {
	return applyQuotaReadingUpdate(&m.RemainingFraction, &m.ResetAt, rem, resetAt, resetRelative, now)
}

func applyQuotaReadingUpdate(curRem *float64, curReset **time.Time, rem float64, resetAt *time.Time, resetRelative bool, now time.Time) bool {
	if isStaleStatusReading(*curRem, *curReset, resetAt, rem, now) {
		return false
	}
	changed := false
	if math.Abs(*curRem-rem) > 1e-9 {
		*curRem = rem
		changed = true
	}
	if resetAt != nil && !timePtrEqual(*curReset, resetAt) {
		if !(resetRelative && *curReset != nil && resetTimesClose(**curReset, *resetAt, 2*time.Second)) {
			t := *resetAt
			*curReset = &t
			changed = true
		}
	}
	return changed
}

func isStaleStatusReading(curRem float64, curReset, incomingReset *time.Time, incomingRem float64, now time.Time) bool {
	if curReset != nil && incomingReset != nil {
		if !resetTimesMatch(*curReset, *incomingReset) {
			return incomingReset.Before(*curReset)
		}
		return curReset.After(now) && incomingRem > curRem+1e-9
	}
	return curReset != nil && curReset.After(now) && incomingReset == nil && incomingRem > curRem+1e-9
}

func timePtrEqual(a, b *time.Time) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.Equal(*b)
}

func parseStatusLineReset(b StatusLineQuotaBucket, now time.Time) *time.Time {
	t, _ := parseStatusLineResetWithOrigin(b, now)
	return t
}

func parseStatusLineResetWithOrigin(b StatusLineQuotaBucket, now time.Time) (resetAt *time.Time, relative bool) {
	if t, err := quota.ParseOptionalTime(b.ResetTime); err == nil && t != nil {
		return t, false
	}
	if b.ResetInSeconds != nil && *b.ResetInSeconds > 0 {
		utc := now.Add(time.Duration(*b.ResetInSeconds * float64(time.Second))).UTC()
		return &utc, true
	}
	return nil, false
}

func resetTimesMatch(a, b time.Time) bool {
	return resetTimesClose(a, b, 15*time.Minute)
}

func resetTimesClose(a, b time.Time, tol time.Duration) bool {
	diff := a.Sub(b)
	if diff < 0 {
		diff = -diff
	}
	return diff <= tol
}

func resolveStatusLineAccountKey(paths platform.Paths, state domain.StoreState, email string) domain.AccountKey {
	if clean := strings.TrimSpace(email); clean != "" {
		if key, err := domain.NormalizeAccountKey(clean, ""); err == nil {
			if _, ok := state.Accounts[key]; ok {
				return key
			}
		}
	}
	return resolveActiveAccountKey(paths, state)
}

func parseStatusLineInput(stdin []byte) (StatusLineInput, bool) {
	trimmed := bytes.TrimSpace(stdin)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return StatusLineInput{}, false
	}
	var input StatusLineInput
	if err := json.Unmarshal(trimmed, &input); err != nil {
		return StatusLineInput{}, false
	}
	return input, true
}

func hasStatusLineQuotaReading(quotaMap map[string]StatusLineQuotaBucket) bool {
	for _, b := range quotaMap {
		if b.RemainingFraction != nil {
			return true
		}
	}
	return false
}
