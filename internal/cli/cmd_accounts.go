package cli

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/hook"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/quota"
	"github.com/tuannt/multi-anti/internal/selector"
	"github.com/tuannt/multi-anti/internal/store"
)

func (a *App) cmdAccounts(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("accounts", a.stdout)
		return 0
	}

	fs := a.newFlagSet("accounts")
	jsonOut := fs.Bool("json", false, "")
	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return a.usageFail(err.Error())
	}
	if len(pos) > 0 {
		return a.usageFail(fmt.Sprintf("unexpected argument %q", pos[0]))
	}

	st, paths, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}
	now, displayLoc := a.observeTime()
	_, _ = quota.SyncNativeTokenIfFresher(ctx, st, now)

	state, err := st.Load(ctx)
	if err != nil {
		return a.fail(err)
	}

	if *jsonOut {
		keys := sortedAccountKeys(state.Accounts)
		views := make([]AccountView, 0, len(keys))
		for _, k := range keys {
			views = append(views, buildAccountView(state.Accounts[k], state.ActiveKey, state.Policy.TargetPool, true, state.Policy.MinRemainingThreshold, now, displayLoc))
		}
		out := AccountsListView{
			ActiveKey: state.ActiveKey,
			Policy:    buildPolicyView(state.Policy),
			Accounts:  views,
		}
		if err := writeJSON(a.stdout, out); err != nil {
			return a.fail(err)
		}
		return 0
	}

	renderAccountsTable(a.stdout, state, readNativeTokenSummary(paths), now)
	return 0
}

func (a *App) cmdQuota(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("quota", a.stdout)
		return 0
	}

	args = preprocessWatchFlag(args, defaultWatchInterval)

	fs := a.newFlagSet("quota")
	noRefresh := fs.Bool("no-refresh", false, "")
	cached := fs.Bool("cached", false, "")
	refresh := fs.Bool("refresh", false, "")
	watch := fs.Duration("watch", 0, "")
	models := fs.Bool("models", false, "")
	poolFlag := fs.String("pool", "", "")
	jsonOut := fs.Bool("json", false, "")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return a.usageFail(err.Error())
	}
	if len(pos) > 0 {
		return a.usageFail(fmt.Sprintf("unexpected argument %q", pos[0]))
	}
	if (*noRefresh || *cached) && *refresh {
		return a.usageFail("cannot combine --refresh with --no-refresh/--cached")
	}
	watchSet := flagVisited(fs, "watch")
	if watchSet && *watch <= 0 {
		return a.usageFail("--watch interval must be positive")
	}
	targetPool, err := parseTargetPoolFlag(*poolFlag, true)
	if err != nil {
		return a.usageFail(err.Error())
	}

	st, _, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}

	liveRefresh := !*noRefresh && !*cached
	runOnce := func() error {
		now, displayLoc := a.observeTime()
		var results []quota.AccountRefreshResult
		if liveRefresh && a.fetcher != nil {
			res, refErr := quota.RefreshAndFetchAll(ctx, st, a.oauth, a.fetcher, nil, quota.FetchOptions{
				IncludeModels: *models,
				Now:           now,
			})
			if refErr != nil {
				return refErr
			}
			results = res
		}
		state, loadErr := st.Load(ctx)
		if loadErr != nil {
			return loadErr
		}
		evalPool := targetPool
		useChain := !flagVisited(fs, "pool") && len(state.Policy.ModelChain) > 0
		if useChain {
			evalPool = ""
		} else if evalPool == "" && !flagVisited(fs, "pool") {
			evalPool = state.Policy.TargetPool
		}
		rankReq := selector.EvalRequest{
			TargetPool: evalPool,
			Now:        now,
		}
		if useChain {
			rankReq.ModelChain = state.Policy.ModelChain
			rankReq.FallbackOrder = state.Policy.FallbackOrder
		}
		ranked := a.selector.Rank(state, rankReq)
		report := buildQuotaReportView(state, ranked, results, evalPool, *models, liveRefresh, now, displayLoc)
		if *jsonOut {
			return writeJSON(a.stdout, report)
		}
		renderQuotaReport(a.stdout, report, *models, now, displayLoc)
		return nil
	}

	if err := runOnce(); err != nil {
		if watchSet && ctx.Err() != nil {
			return 0
		}
		return a.fail(err)
	}
	if !watchSet {
		return 0
	}

	ticker := time.NewTicker(*watch)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			if !*jsonOut {
				fmt.Fprintln(a.stdout)
			}
			if err := runOnce(); err != nil {
				if ctx.Err() != nil {
					return 0
				}
				return a.fail(err)
			}
		}
	}
}

func (a *App) cmdPolicy(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("policy", a.stdout)
		return 0
	}

	fs := a.newFlagSet("policy")
	mode := fs.String("mode", "", "")
	threshold := fs.Float64("threshold", 0, "")
	cooldown := fs.Duration("cooldown", 0, "")
	refreshSkew := fs.Duration("refresh-skew", 0, "")
	pool := fs.String("pool", "", "")
	modelChainFlag := fs.String("model-chain", "", "")
	fallbackOrderFlag := fs.String("fallback-order", "", "")
	jsonOut := fs.Bool("json", false, "")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return a.usageFail(err.Error())
	}
	if len(pos) > 0 {
		return a.usageFail(fmt.Sprintf("unexpected argument %q", pos[0]))
	}

	setMode := flagVisited(fs, "mode")
	setThreshold := flagVisited(fs, "threshold")
	setCooldown := flagVisited(fs, "cooldown")
	setRefreshSkew := flagVisited(fs, "refresh-skew")
	setPool := flagVisited(fs, "pool")
	setModelChain := flagVisited(fs, "model-chain")
	setFallbackOrder := flagVisited(fs, "fallback-order")

	if setMode && !domain.SwitchMode(strings.TrimSpace(*mode)).IsValid() {
		return a.usageFail(fmt.Sprintf("invalid --mode %q (expected highest_remaining, fill_first, round_robin, or priority)", *mode))
	}
	if setThreshold && (math.IsNaN(*threshold) || math.IsInf(*threshold, 0) || *threshold < 0 || *threshold > 1) {
		return a.usageFail("--threshold must be between 0 and 1")
	}
	if setCooldown && *cooldown <= 0 {
		return a.usageFail("--cooldown must be positive")
	}
	if setRefreshSkew && *refreshSkew <= 0 {
		return a.usageFail("--refresh-skew must be positive")
	}
	var parsedPool domain.QuotaPool
	if setPool {
		parsedPool, err = parseTargetPoolFlag(*pool, true)
		if err != nil {
			return a.usageFail(err.Error())
		}
	}
	var parsedModelChain []string
	if setModelChain {
		parsedModelChain, _ = parseModelChainFlag(*modelChainFlag)
	}
	var parsedFallbackOrder domain.FallbackOrder
	if setFallbackOrder {
		parsedFallbackOrder, err = parseFallbackOrderFlag(*fallbackOrderFlag)
		if err != nil {
			return a.usageFail(err.Error())
		}
	}
	if setPool && parsedPool != "" && setModelChain && len(parsedModelChain) > 0 {
		return a.usageFail("cannot combine --model-chain with non-all --pool")
	}

	st, _, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}

	var state domain.StoreState
	mutated := setMode || setThreshold || setCooldown || setRefreshSkew || setPool || setModelChain || setFallbackOrder
	if mutated {
		state, err = st.Update(ctx, func(s *domain.StoreState) error {
			if setMode {
				s.Policy.Mode = domain.SwitchMode(strings.TrimSpace(*mode))
			}
			if setThreshold {
				s.Policy.MinRemainingThreshold = *threshold
			}
			if setCooldown {
				s.Policy.CooldownDefault = *cooldown
			}
			if setRefreshSkew {
				s.Policy.RefreshSkew = *refreshSkew
			}
			if setPool {
				s.Policy.TargetPool = parsedPool
				if parsedPool != "" && !setModelChain {
					s.Policy.ModelChain = nil
				}
			}
			if setModelChain {
				s.Policy.ModelChain = parsedModelChain
				if len(parsedModelChain) > 0 && !setPool {
					s.Policy.TargetPool = ""
				}
			}
			if setFallbackOrder {
				s.Policy.FallbackOrder = parsedFallbackOrder
			}
			return nil
		})
	} else {
		state, err = st.Load(ctx)
	}
	if err != nil {
		return a.fail(err)
	}

	if *jsonOut {
		if err := writeJSON(a.stdout, buildPolicyView(state.Policy)); err != nil {
			return a.fail(err)
		}
		return 0
	}
	renderPolicy(a.stdout, state.Policy)
	return 0
}

func (a *App) cmdSetHealth(ctx context.Context, action string, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp(action, a.stdout)
		return 0
	}
	if len(args) != 1 {
		return a.usageFail(fmt.Sprintf("%s requires <email-or-key>", action))
	}

	st, _, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}
	now := a.currentTime()

	var targetKey domain.AccountKey
	_, err = st.Update(ctx, func(s *domain.StoreState) error {
		k, resErr := resolveAccountKey(*s, args[0])
		if resErr != nil {
			return resErr
		}
		targetKey = k
		acc := s.Accounts[k]
		if action == "enable" {
			acc.PoolCooldowns = nil
			acc.Health = domain.AccountHealth{
				Status:    domain.HealthReady,
				UpdatedAt: now,
			}
		} else {
			acc.Health = domain.AccountHealth{
				Status:    domain.HealthDisabled,
				Reason:    "disabled via cli",
				UpdatedAt: now,
			}
		}
		s.Accounts[k] = acc
		return nil
	})
	if err != nil {
		return a.fail(err)
	}

	if action == "enable" {
		fmt.Fprintf(a.stdout, "Enabled %s (ready)\n", targetKey)
	} else {
		fmt.Fprintf(a.stdout, "Disabled %s\n", targetKey)
	}
	return 0
}

func (a *App) cmdPriority(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("priority", a.stdout)
		return 0
	}
	if len(args) != 2 {
		return a.usageFail("priority requires <email-or-key> <int>")
	}
	prio, err := strconv.Atoi(args[1])
	if err != nil {
		return a.usageFail(fmt.Sprintf("invalid priority %q: must be an integer", args[1]))
	}

	st, _, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}

	var targetKey domain.AccountKey
	_, err = st.Update(ctx, func(s *domain.StoreState) error {
		k, resErr := resolveAccountKey(*s, args[0])
		if resErr != nil {
			return resErr
		}
		targetKey = k
		acc := s.Accounts[k]
		acc.Priority = prio
		s.Accounts[k] = acc
		return nil
	})
	if err != nil {
		return a.fail(err)
	}
	fmt.Fprintf(a.stdout, "Set priority for %s to %d\n", targetKey, prio)
	return 0
}

func (a *App) cmdRemove(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("remove", a.stdout)
		return 0
	}
	if len(args) != 1 {
		return a.usageFail("remove requires <email-or-key>")
	}

	st, paths, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}

	var targetKey domain.AccountKey
	_, err = st.Update(ctx, func(s *domain.StoreState) error {
		k, resErr := resolveAccountKey(*s, args[0])
		if resErr != nil {
			return resErr
		}
		acc := s.Accounts[k]
		if rmTokErr := removeNativeTokenIfMatches(paths.NativeAgyTokenPath(), k, acc.Email); rmTokErr != nil {
			return rmTokErr
		}
		targetKey = k
		delete(s.Accounts, k)
		if s.ActiveKey == k {
			s.ActiveKey = ""
		}
		return nil
	})
	if err != nil {
		return a.fail(err)
	}

	if rmErr := os.RemoveAll(paths.ProfileDir(targetKey)); rmErr != nil {
		return a.fail(fmt.Errorf("remove profile dir for %s: %w", targetKey, rmErr))
	}
	fmt.Fprintf(a.stdout, "Removed %s\n", targetKey)
	return 0
}

func removeNativeTokenIfMatches(tokenPath string, targetKey domain.AccountKey, targetEmail string) error {
	raw, err := os.ReadFile(tokenPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read native token %q: %w", tokenPath, err)
	}
	id, _, err := oauth.DecodeAgyTokenFile(raw)
	if err != nil {
		return nil
	}
	wantEmail := strings.TrimSpace(targetEmail)
	matches := id.Key == targetKey || (wantEmail != "" && strings.EqualFold(strings.TrimSpace(id.Email), wantEmail))
	if !matches {
		return nil
	}
	if err := os.Remove(tokenPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove staged native token %q: %w", tokenPath, err)
	}
	return nil
}

func (a *App) cmdRestore(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("restore", a.stdout)
		return 0
	}
	if len(args) > 0 {
		return a.usageFail(fmt.Sprintf("unexpected argument %q", args[0]))
	}

	st, paths, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}

	rec, restoreErr := st.RestoreNativeBackup(ctx)
	if restoreErr != nil && !errors.Is(restoreErr, store.ErrNoNativeBackup) {
		return a.fail(restoreErr)
	}

	if slErr := hook.UninstallStatusLine(paths); slErr != nil {
		return a.fail(fmt.Errorf("restore statusLine: %w", slErr))
	}

	if errors.Is(restoreErr, store.ErrNoNativeBackup) {
		fmt.Fprintln(a.stdout, "No native token backup recorded; restored statusLine configuration.")
		return 0
	}
	if rec.HadFile {
		fmt.Fprintf(a.stdout, "Restored original native token to %s and restored statusLine configuration.\n", paths.NativeAgyTokenPath())
	} else {
		fmt.Fprintf(a.stdout, "Removed staged native token %s (none existed originally) and restored statusLine configuration.\n", paths.NativeAgyTokenPath())
	}
	return 0
}
