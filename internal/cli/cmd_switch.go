package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/launcher"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/platform"
	"github.com/tuannt/multi-anti/internal/quota"
	"github.com/tuannt/multi-anti/internal/selector"
	"github.com/tuannt/multi-anti/internal/store"
)

func (a *App) cmdSwitch(ctx context.Context, args []string, isNext bool) int {
	cmdName := "switch"
	if isNext {
		cmdName = "next"
	}
	if hasHelpFlag(args) {
		a.printSubcommandHelp(cmdName, a.stdout)
		return 0
	}

	fs := a.newFlagSet(cmdName)
	modelFlag := fs.String("model", "", "")
	poolFlag := fs.String("pool", "", "")
	noRefresh := fs.Bool("no-refresh", false, "")
	force := fs.Bool("force", false, "")
	jsonOut := fs.Bool("json", false, "")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return a.usageFail(err.Error())
	}
	if isNext && len(pos) > 0 {
		return a.usageFail(fmt.Sprintf("next does not accept positional target %q", pos[0]))
	}
	if len(pos) > 1 {
		return a.usageFail(fmt.Sprintf("unexpected argument %q", pos[1]))
	}

	targetPool, err := parseTargetPoolFlag(*poolFlag, true)
	if err != nil {
		return a.usageFail(err.Error())
	}

	st, paths, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}
	if _, err := st.EnsureNativeBackup(ctx); err != nil {
		return a.fail(fmt.Errorf("ensure native backup: %w", err))
	}

	now, displayLoc := a.observeTime()
	if len(pos) == 1 {
		return a.switchToExplicitAccount(ctx, st, paths, pos[0], targetPool, *force, *jsonOut, now, displayLoc)
	}
	return a.switchToNextAccount(ctx, st, paths, *modelFlag, targetPool, *noRefresh, *jsonOut, now, displayLoc)
}

func accountHasReadyPoolForSwitch(acc domain.Account, targetPool domain.QuotaPool, policy domain.SelectionPolicy, now time.Time) bool {
	if targetPool != "" {
		eff, _ := acc.EffectiveHealthForPool(targetPool, now)
		return eff == domain.HealthReady
	}
	if len(acc.PoolCooldowns) > 0 && len(policy.ModelChain) > 0 {
		for _, m := range policy.ModelChain {
			p := acc.ResolveTargetPool("", m)
			if eff, _ := acc.EffectiveHealthForPool(p, now); eff != domain.HealthReady {
				continue
			}
			if acc.Quota != nil {
				if rem, _, has := acc.Quota.PoolRemainingAt(p, now); has && (rem <= 0 || rem < policy.MinRemainingThreshold) {
					continue
				}
			}
			return true
		}
		return false
	}
	if policy.TargetPool != "" {
		eff, _ := acc.EffectiveHealthForPool(policy.TargetPool, now)
		return eff == domain.HealthReady
	}
	return false
}

func (a *App) switchToExplicitAccount(
	ctx context.Context,
	st store.Store,
	paths platform.Paths,
	targetArg string,
	targetPool domain.QuotaPool,
	force bool,
	jsonOut bool,
	now time.Time,
	displayLoc *time.Location,
) int {
	switchCtx := store.WithNoSync(ctx)
	_, _ = quota.SyncNativeTokenIfFresher(switchCtx, st, now)
	state, err := st.Load(switchCtx)
	if err != nil {
		return a.fail(err)
	}
	key, err := resolveAccountKey(state, targetArg)
	if err != nil {
		return a.fail(err)
	}
	acc := state.Accounts[key]
	eff := acc.Health.EffectiveStatus(now)
	switch eff {
	case domain.HealthDisabled, domain.HealthNeedsReauth:
		return a.fail(fmt.Errorf("cannot switch to %s: account is %s (%s)", key, eff, acc.Health.Reason))
	case domain.HealthNeedsVerification:
		if !force {
			return a.fail(fmt.Errorf("cannot switch to %s: account requires verification (%s; complete verification and run 'multi-anti quota', or pass --force to override)", key, acc.Health.Reason))
		}
	case domain.HealthCooldown:
		if !force && !accountHasReadyPoolForSwitch(acc, targetPool, state.Policy, now) {
			until := acc.Health.CooldownUntil
			if targetPool != "" {
				_, until = acc.EffectiveHealthForPool(targetPool, now)
			}
			rem := " (pass --force to override)"
			if rt, ok := domain.DescribeReset(until, now, displayLoc); ok && !rt.Due {
				rem = fmt.Sprintf(" (resets in %s at %s; pass --force to override)", rt.Compact, rt.AtLocal)
			}
			return a.fail(fmt.Errorf("cannot switch to %s: account is in cooldown%s", key, rem))
		}
	}

	creds := acc.Creds
	if a.oauth != nil && oauth.NeedsRefresh(creds, state.Policy.RefreshSkew, now) {
		refreshed, _, _, refreshErr := quota.RefreshAccountToken(oauth.WithNoAgyRefresh(switchCtx), st, a.oauth, key, state.Policy.RefreshSkew, now, quota.RefreshIfExpiring)
		if refreshErr != nil {
			if errors.Is(refreshErr, oauth.ErrRefreshRevoked) || !quota.CanStageWithoutRefresh(creds, refreshErr) {
				return a.fail(refreshErr)
			}
		} else {
			creds = refreshed
		}
	}

	encoded, err := oauth.EncodeVerifiedAgyToken(acc, creds)
	if err != nil {
		return a.fail(err)
	}
	var prevActive domain.AccountKey
	updated, err := st.Update(switchCtx, func(s *domain.StoreState) error {
		cur, ok := s.Accounts[key]
		if !ok {
			return fmt.Errorf("account %q not found", key)
		}
		if err := platform.WriteFileAtomicNoSyncContext(switchCtx, paths.NativeAgyTokenPath(), encoded, true); err != nil {
			return fmt.Errorf("stage native token: %w", err)
		}
		prevActive = s.ActiveKey
		usedAt := now
		cur.LastUsedAt = &usedAt
		s.Accounts[key] = cur
		s.ActiveKey = key
		s.LastSwitch = &domain.SwitchAuditEntry{
			At:      now,
			Outcome: domain.OutcomeSwitched,
			FromKey: prevActive,
			ToKey:   key,
			Reason:  "manual cli switch",
			Trigger: "cli_switch",
		}
		return nil
	})
	if err != nil {
		return a.fail(err)
	}

	finalAcc := updated.Accounts[key]
	if jsonOut {
		view := SwitchResultView{
			Outcome: domain.OutcomeSwitched,
			FromKey: prevActive,
			ToKey:   key,
			Reason:  "manual cli switch",
			Account: ptrAccountView(buildAccountView(finalAcc, updated.ActiveKey, updated.Policy.TargetPool, true, updated.Policy.MinRemainingThreshold, now, displayLoc)),
		}
		if err := writeJSON(a.stdout, view); err != nil {
			return a.fail(err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Switched active account to %s\n", formatAccountLabel(finalAcc))
	a.printPostSwitchHints(updated, key, now)
	return 0
}

func (a *App) switchToNextAccount(
	ctx context.Context,
	st store.Store,
	paths platform.Paths,
	targetModel string,
	targetPool domain.QuotaPool,
	noRefresh bool,
	jsonOut bool,
	now time.Time,
	displayLoc *time.Location,
) int {
	switchCtx := store.WithNoSync(ctx)
	_, _ = quota.SyncNativeTokenIfFresher(switchCtx, st, now)
	if !noRefresh && a.fetcher != nil {
		if _, err := quota.RefreshAndFetchAll(switchCtx, st, a.oauth, a.fetcher, nil, quota.FetchOptions{Now: now}); err != nil {
			return a.fail(fmt.Errorf("refresh quotas: %w", err))
		}
	}

	state, err := st.Load(switchCtx)
	if err != nil {
		return a.fail(err)
	}
	if len(state.Accounts) == 0 {
		return a.fail(launcher.ErrNoReadyAccounts)
	}

	excluded := make(map[domain.AccountKey]bool)
	useChain := targetPool == "" && strings.TrimSpace(targetModel) == "" && len(state.Policy.ModelChain) > 0
	if useChain && state.ActiveKey != "" {
		excluded[state.ActiveKey] = true
	}
	var decision domain.SwitchDecision
	var chosen domain.Account
	var encodedToken []byte

	maxAttempts := max(1, len(state.Accounts))
	selected := false
	for range maxAttempts {
		evalReq := selector.EvalRequest{
			CurrentKey:  state.ActiveKey,
			TargetPool:  targetPool,
			TargetModel: targetModel,
			ForceSwitch: state.ActiveKey != "",
			ExcludeKeys: excluded,
			Now:         now,
		}
		if useChain {
			evalReq.ModelChain = state.Policy.ModelChain
			evalReq.FallbackOrder = state.Policy.FallbackOrder
		}
		decision = a.selector.Evaluate(state, evalReq)
		if decision.Outcome == domain.OutcomeNoneReady || decision.ToKey == "" {
			return a.fail(formatNoneReadySwitchErr(decision, now))
		}

		acc, ok := state.Accounts[decision.ToKey]
		if !ok {
			excluded[decision.ToKey] = true
			continue
		}

		creds := acc.Creds
		if a.oauth != nil && oauth.NeedsRefresh(creds, state.Policy.RefreshSkew, now) {
			refreshed, _, revoked, refreshErr := quota.RefreshAccountToken(oauth.WithNoAgyRefresh(switchCtx), st, a.oauth, acc.Key, state.Policy.RefreshSkew, now, quota.RefreshIfExpiring)
			if revoked {
				excluded[acc.Key] = true
				state, _ = st.Load(switchCtx)
				continue
			}
			if !quota.CanStageWithoutRefresh(creds, refreshErr) {
				excluded[acc.Key] = true
				continue
			}
			if refreshErr == nil {
				creds = refreshed
			}
		}

		encoded, encErr := oauth.EncodeVerifiedAgyToken(acc, creds)
		if encErr != nil {
			excluded[acc.Key] = true
			continue
		}
		chosen = acc
		encodedToken = encoded
		selected = true
		break
	}

	if !selected {
		return a.fail(formatNoneReadySwitchErr(decision, now))
	}

	var prevActive domain.AccountKey
	updated, err := st.Update(switchCtx, func(s *domain.StoreState) error {
		cur, ok := s.Accounts[chosen.Key]
		if !ok {
			return fmt.Errorf("account %q disappeared", chosen.Key)
		}
		if err := platform.WriteFileAtomicNoSyncContext(switchCtx, paths.NativeAgyTokenPath(), encodedToken, true); err != nil {
			return fmt.Errorf("stage native token: %w", err)
		}
		prevActive = s.ActiveKey
		usedAt := now
		cur.LastUsedAt = &usedAt
		s.Accounts[chosen.Key] = cur
		s.ActiveKey = chosen.Key
		s.LastSwitch = &domain.SwitchAuditEntry{
			At:      now,
			Outcome: decision.Outcome,
			FromKey: prevActive,
			ToKey:   chosen.Key,
			ToModel: decision.ToModel,
			Reason:  decision.Reason,
			Pool:    decision.Pool,
			Trigger: "cli_switch",
		}
		return nil
	})
	if err != nil {
		return a.fail(err)
	}

	finalAcc := updated.Accounts[chosen.Key]
	if jsonOut {
		rem := clampFraction(decision.CandidateRemaining)
		view := SwitchResultView{
			Outcome:   decision.Outcome,
			FromKey:   prevActive,
			ToKey:     chosen.Key,
			ToModel:   decision.ToModel,
			Pool:      decision.Pool,
			Reason:    decision.Reason,
			Remaining: &rem,
			Account:   ptrAccountView(buildAccountView(finalAcc, updated.ActiveKey, decision.Pool, true, updated.Policy.MinRemainingThreshold, now, displayLoc)),
		}
		if err := writeJSON(a.stdout, view); err != nil {
			return a.fail(err)
		}
		return 0
	}
	fmt.Fprintf(a.stdout, "Switched active account to %s (%s)\n", formatAccountLabel(finalAcc), decision.Reason)
	a.printPostSwitchHints(updated, chosen.Key, now)
	return 0
}

func (a *App) printPostSwitchHints(state domain.StoreState, switchedKey domain.AccountKey, now time.Time) {
	if len(state.Policy.ModelChain) > 0 {
		dec := a.selector.Evaluate(state, selector.EvalRequest{
			CurrentKey:    switchedKey,
			ModelChain:    state.Policy.ModelChain,
			FallbackOrder: state.Policy.FallbackOrder,
			Now:           now,
		})
		if dec.Outcome == domain.OutcomeSwitched && dec.ToKey != "" && dec.ToKey != switchedKey {
			seenPools := make(map[domain.QuotaPool]bool, len(state.Policy.ModelChain))
			eligibleOnChain := false
			for _, m := range state.Policy.ModelChain {
				p := state.ResolveTargetPool("", m)
				if seenPools[p] {
					continue
				}
				seenPools[p] = true
				rankedPool := a.selector.Rank(state, selector.EvalRequest{
					CurrentKey: switchedKey,
					TargetPool: p,
					Now:        now,
				})
				if sc, ok := findCandidateScore(rankedPool, switchedKey); ok && sc.Eligible {
					eligibleOnChain = true
					break
				}
			}
			if eligibleOnChain {
				fmt.Fprintf(a.stdout, "Note: plain 'multi-anti run' will select %s (%s); run 'multi-anti run --account %s' to launch this account.\n", dec.ToKey, dec.ToModel, switchedKey)
			} else {
				fmt.Fprintf(a.stdout, "Note: %s is ineligible for automatic selection across model_chain; plain 'multi-anti run' will switch to %s. Run 'multi-anti run --account %s' to launch this account.\n", switchedKey, dec.ToKey, switchedKey)
			}
		}
	} else {
		ranked := a.selector.Rank(state, selector.EvalRequest{
			CurrentKey: switchedKey,
			Now:        now,
		})
		if len(ranked) > 0 && ranked[0].Eligible && ranked[0].Key != "" && ranked[0].Key != switchedKey {
			if switchedScore, ok := findCandidateScore(ranked, switchedKey); ok && !switchedScore.Eligible {
				fmt.Fprintln(a.stdout, formatIneligibleSwitchHint(state, switchedKey, ranked[0].Key, switchedScore.SkipReason, now))
			} else if state.Policy.Mode != domain.SwitchFillFirst {
				mode := state.Policy.Mode
				if !mode.IsValid() {
					mode = domain.SwitchHighestRemaining
				}
				fmt.Fprintf(a.stdout, "Note: policy mode is %s; run 'multi-anti run --account %s' to launch this account, or 'multi-anti policy --mode fill_first' to keep switched accounts active.\n", mode, switchedKey)
			}
		}
	}
	if strings.TrimSpace(os.Getenv("SSH_TTY")) == "" {
		fmt.Fprintf(a.stdout, "Note: SSH_TTY is unset; launch via 'multi-anti run --account %s' or %s for direct agy.\n", switchedKey, sshTTYSetHint(a.goos))
	}
}

func sshTTYSetHint(goos string) string {
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos == "windows" {
		return `set $env:SSH_TTY="multi-anti" in PowerShell`
	}
	return "export SSH_TTY=multi-anti"
}

func findCandidateScore(scores []selector.CandidateScore, key domain.AccountKey) (selector.CandidateScore, bool) {
	for _, s := range scores {
		if s.Key == key {
			return s, true
		}
	}
	return selector.CandidateScore{}, false
}

func formatIneligibleSwitchHint(state domain.StoreState, switchedKey, fallbackKey domain.AccountKey, skipReason string, now time.Time) string {
	if state.Policy.TargetPool == "" && (skipReason == "quota_exhausted" || skipReason == "below_threshold") {
		if acc, ok := state.Accounts[switchedKey]; ok && acc.Quota != nil {
			var depletedPools []string
			var readyPools []domain.QuotaPool
			allZero := true
			for _, p := range []domain.QuotaPool{domain.PoolGemini, domain.Pool3P} {
				rem, _, hasPool := acc.Quota.PoolRemainingAt(p, now)
				if !hasPool {
					continue
				}
				if rem <= 0 {
					depletedPools = append(depletedPools, string(p))
				} else if rem < state.Policy.MinRemainingThreshold {
					depletedPools = append(depletedPools, string(p))
					allZero = false
				} else {
					readyPools = append(readyPools, p)
				}
			}
			if len(depletedPools) > 0 && len(readyPools) > 0 {
				stateLabel := "exhausted quota"
				if !allZero {
					stateLabel = "low quota"
				}
				poolNoun := "pool"
				if len(depletedPools) > 1 {
					poolNoun = "pools"
				}
				suggestPool := readyPools[0]
				return fmt.Sprintf("Note: %s has %s in %s %s (target_pool=all); plain 'multi-anti run' will switch to %s. Run 'multi-anti run --account %s', pass '--pool %s', or set 'multi-anti policy --pool %s'.",
					switchedKey, stateLabel, poolNoun, strings.Join(depletedPools, ", "), fallbackKey, switchedKey, suggestPool, suggestPool)
			}
		}
	}
	if skipReason == "" {
		skipReason = "ineligible"
	}
	return fmt.Sprintf("Note: %s is ineligible for automatic selection (%s); plain 'multi-anti run' will switch to %s. Run 'multi-anti run --account %s' to launch this account.",
		switchedKey, skipReason, fallbackKey, switchedKey)
}

func readNativeTokenSummary(paths platform.Paths) nativeTokenSummary {
	raw, err := os.ReadFile(paths.NativeAgyTokenPath())
	if err != nil {
		return nativeTokenSummary{}
	}
	id, _, err := oauth.DecodeAgyTokenFile(raw)
	if err != nil {
		return nativeTokenSummary{}
	}
	label := strings.TrimSpace(id.Email)
	if label == "" {
		label = string(id.Key)
	}
	return nativeTokenSummary{
		Key:     id.Key,
		Label:   label,
		Present: true,
	}
}

func formatNoneReadySwitchErr(decision domain.SwitchDecision, now time.Time) error {
	if decision.EarliestReset != nil {
		return fmt.Errorf("%w (earliest reset in %s at %s)", launcher.ErrNoReadyAccounts, domain.FormatDurationCompact(decision.EarliestReset.Sub(now)), decision.EarliestReset.UTC().Format(time.RFC3339))
	}
	return launcher.ErrNoReadyAccounts
}
