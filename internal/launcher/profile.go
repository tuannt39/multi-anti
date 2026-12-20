package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/platform"
	"github.com/tuannt/multi-anti/internal/quota"
	"github.com/tuannt/multi-anti/internal/selector"
	"github.com/tuannt/multi-anti/internal/store"
)

// ErrNoReadyAccounts indicates no configured account is currently eligible for selection.
var ErrNoReadyAccounts = errors.New("no ready accounts available")

// PrepareOptions configures pre-launch account selection, quota refresh, and staging.
type PrepareOptions struct {
	Account              domain.AccountKey
	Model                string
	TargetPool           domain.QuotaPool
	ModelChain           []string
	FallbackOrder        domain.FallbackOrder
	CurrentKey           domain.AccountKey
	CurrentModel         string
	ForceSwitch          bool
	Isolate              bool
	NoRefresh            bool
	FallbackOnIneligible bool
	RefreshBudget        time.Duration
	Exclude              map[domain.AccountKey]bool
	Now                  time.Time
}

// PreparedLaunch describes the selected account, model, staged token location, and child environment.
type PreparedLaunch struct {
	Account         domain.Account
	Model           string
	Decision        domain.SwitchDecision
	Env             []string
	HomeOverride    string
	StagedTokenPath string
	Isolated        bool
}

// PrepareLaunch refreshes quotas (unless NoRefresh), picks or validates the target account,
// refreshes expiring OAuth credentials, stages the native or isolated profile, and updates state.
func PrepareLaunch(
	ctx context.Context,
	st store.Store,
	oauthClient oauth.OAuthClient,
	fetcher quota.QuotaFetcher,
	sel selector.Selector,
	opts PrepareOptions,
) (PreparedLaunch, error) {
	if st == nil {
		return PreparedLaunch{}, errors.New("prepare launch: nil store")
	}
	if sel == nil {
		sel = selector.NewDefaultSelector()
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	launchCtx := store.WithNoSync(ctx)
	if _, err := st.EnsureNativeBackup(launchCtx); err != nil {
		return PreparedLaunch{}, fmt.Errorf("ensure native backup: %w", err)
	}
	if !opts.Isolate {
		_, _ = quota.SyncNativeTokenIfFresher(launchCtx, st, now)
	}

	initialState, err := st.Load(launchCtx)
	if err != nil {
		return PreparedLaunch{}, err
	}
	if len(initialState.Accounts) == 0 {
		return PreparedLaunch{}, fmt.Errorf("%w: no accounts configured", ErrNoReadyAccounts)
	}

	explicitKey, err := resolveExplicitAccount(initialState, opts.Account)
	if err != nil {
		if !opts.FallbackOnIneligible {
			return PreparedLaunch{}, err
		}
		explicitKey = ""
	}

	refreshedQuotas, err := refreshLaunchQuotas(ctx, launchCtx, st, oauthClient, fetcher, opts, now)
	if err != nil {
		return PreparedLaunch{}, err
	}

	state, err := st.Load(launchCtx)
	if err != nil {
		return PreparedLaunch{}, err
	}
	excluded := make(map[domain.AccountKey]bool, len(opts.Exclude))
	for k, v := range opts.Exclude {
		if v {
			excluded[k] = true
		}
	}

	chosen, decision, encodedToken, err := selectLaunchCandidate(launchCtx, st, oauthClient, sel, state, explicitKey, excluded, opts, now)
	if err != nil {
		if decision.Outcome != "" {
			return PreparedLaunch{Decision: decision}, err
		}
		return PreparedLaunch{}, err
	}

	stagedPath, homeOverride, childEnv, err := stageLaunchProfile(launchCtx, st.Paths(), chosen, decision.ToModel, encodedToken, opts, refreshedQuotas, now)
	if err != nil {
		return PreparedLaunch{}, err
	}

	updatedState, err := st.Update(launchCtx, func(s *domain.StoreState) error {
		acc, ok := s.Accounts[chosen.Key]
		if !ok {
			return fmt.Errorf("account %q disappeared before launch", chosen.Key)
		}
		if !opts.Isolate {
			if err := platform.WriteFileAtomicNoSyncContext(launchCtx, stagedPath, encodedToken, true); err != nil {
				return fmt.Errorf("stage native token %q: %w", stagedPath, err)
			}
		}
		usedAt := now
		acc.LastUsedAt = &usedAt
		s.Accounts[chosen.Key] = acc
		s.ActiveKey = chosen.Key
		if decision.Outcome == domain.OutcomeSwitched {
			s.LastSwitch = &domain.SwitchAuditEntry{
				At:        now,
				Outcome:   decision.Outcome,
				FromKey:   decision.FromKey,
				ToKey:     chosen.Key,
				FromModel: opts.CurrentModel,
				ToModel:   decision.ToModel,
				Reason:    decision.Reason,
				Pool:      decision.Pool,
				Trigger:   "launcher",
			}
		}
		return nil
	})
	if err != nil {
		return PreparedLaunch{}, err
	}
	chosen = updatedState.Accounts[chosen.Key]

	return PreparedLaunch{
		Account:         chosen,
		Model:           decision.ToModel,
		Decision:        decision,
		Env:             childEnv,
		HomeOverride:    homeOverride,
		StagedTokenPath: stagedPath,
		Isolated:        opts.Isolate,
	}, nil
}

func refreshLaunchQuotas(
	parentCtx, launchCtx context.Context,
	st store.Store,
	oauthClient oauth.OAuthClient,
	fetcher quota.QuotaFetcher,
	opts PrepareOptions,
	now time.Time,
) (bool, error) {
	if opts.NoRefresh || fetcher == nil {
		return false, nil
	}
	refreshCtx := launchCtx
	var refreshCancel context.CancelFunc
	if opts.RefreshBudget > 0 {
		refreshCtx, refreshCancel = context.WithTimeout(launchCtx, opts.RefreshBudget)
	}
	_, refErr := quota.RefreshAndFetchAll(refreshCtx, st, oauthClient, fetcher, nil, quota.FetchOptions{Now: now})
	if refreshCancel != nil {
		refreshCancel()
	}
	if refErr == nil {
		return true, nil
	}
	if opts.RefreshBudget <= 0 || parentCtx.Err() != nil {
		return false, fmt.Errorf("refresh quotas: %w", refErr)
	}
	return errors.Is(refErr, context.DeadlineExceeded), nil
}

func selectLaunchCandidate(
	launchCtx context.Context,
	st store.Store,
	oauthClient oauth.OAuthClient,
	sel selector.Selector,
	state domain.StoreState,
	explicitKey domain.AccountKey,
	excluded map[domain.AccountKey]bool,
	opts PrepareOptions,
	now time.Time,
) (domain.Account, domain.SwitchDecision, []byte, error) {
	maxAttempts := len(state.Accounts) + 1
	if explicitKey != "" {
		maxAttempts++
	}
	targetModel := strings.TrimSpace(opts.Model)
	curKey := opts.CurrentKey
	if curKey == "" {
		curKey = state.ActiveKey
	}
	var decision domain.SwitchDecision
	for range maxAttempts {
		var chosen domain.Account
		if explicitKey != "" {
			var retryFallback bool
			var pickErr error
			chosen, decision, retryFallback, pickErr = pickExplicitLaunchCandidate(sel, state, explicitKey, targetModel, excluded, opts, now)
			if pickErr != nil {
				return domain.Account{}, domain.SwitchDecision{}, nil, pickErr
			}
			if retryFallback {
				explicitKey = ""
				targetModel = ""
				continue
			}
		} else {
			decision = sel.Evaluate(state, selector.EvalRequest{
				CurrentKey:    curKey,
				CurrentModel:  opts.CurrentModel,
				TargetPool:    opts.TargetPool,
				TargetModel:   targetModel,
				ModelChain:    opts.ModelChain,
				FallbackOrder: opts.FallbackOrder,
				ForceSwitch:   opts.ForceSwitch,
				ExcludeKeys:   excluded,
				Now:           now,
			})
			if decision.Outcome == domain.OutcomeNoneReady || decision.ToKey == "" {
				return domain.Account{}, decision, nil, formatNoReadyError(decision, now)
			}
			acc, ok := state.Accounts[decision.ToKey]
			if !ok {
				excluded[decision.ToKey] = true
				continue
			}
			chosen = acc
		}

		if oauthClient != nil && oauth.NeedsRefresh(chosen.Creds, state.Policy.RefreshSkew, now) {
			refreshed, _, revoked, refreshErr := quota.RefreshAccountToken(oauth.WithNoAgyRefresh(launchCtx), st, oauthClient, chosen.Key, state.Policy.RefreshSkew, now, quota.RefreshIfExpiring)
			if revoked {
				if explicitKey != "" && !opts.FallbackOnIneligible {
					return domain.Account{}, domain.SwitchDecision{}, nil, refreshErr
				}
				excluded[chosen.Key] = true
				explicitKey = ""
				targetModel = ""
				var loadErr error
				state, loadErr = st.Load(launchCtx)
				if loadErr != nil {
					return domain.Account{}, domain.SwitchDecision{}, nil, loadErr
				}
				continue
			}
			if !quota.CanStageWithoutRefresh(chosen.Creds, refreshErr) {
				if explicitKey != "" && !opts.FallbackOnIneligible {
					return domain.Account{}, domain.SwitchDecision{}, nil, refreshErr
				}
				excluded[chosen.Key] = true
				explicitKey = ""
				targetModel = ""
				continue
			}
			if refreshErr == nil {
				chosen.Creds = refreshed
			}
		}

		encoded, encErr := oauth.EncodeVerifiedAgyToken(chosen, chosen.Creds)
		if encErr != nil {
			return domain.Account{}, domain.SwitchDecision{}, nil, encErr
		}
		return chosen, decision, encoded, nil
	}

	return domain.Account{}, decision, nil, formatNoReadyError(decision, now)
}

func pickExplicitLaunchCandidate(
	sel selector.Selector,
	state domain.StoreState,
	explicitKey domain.AccountKey,
	targetModel string,
	excluded map[domain.AccountKey]bool,
	opts PrepareOptions,
	now time.Time,
) (domain.Account, domain.SwitchDecision, bool, error) {
	if excluded[explicitKey] {
		if !opts.FallbackOnIneligible {
			return domain.Account{}, domain.SwitchDecision{}, false, fmt.Errorf("account %q is excluded", explicitKey)
		}
		return domain.Account{}, domain.SwitchDecision{}, true, nil
	}
	acc, ok := state.Accounts[explicitKey]
	if !ok {
		if !opts.FallbackOnIneligible {
			return domain.Account{}, domain.SwitchDecision{}, false, fmt.Errorf("account %q not found", explicitKey)
		}
		excluded[explicitKey] = true
		return domain.Account{}, domain.SwitchDecision{}, true, nil
	}
	outcome := domain.OutcomeKeepCurrent
	if state.ActiveKey != "" && state.ActiveKey != acc.Key {
		outcome = domain.OutcomeSwitched
	}
	chain := domain.NormalizeModelChain(opts.ModelChain)
	if opts.FallbackOnIneligible {
		if targetModel == "" && len(chain) > 0 {
			for _, m := range chain {
				p := acc.ResolveTargetPool("", m)
				if sc, found := findRankedAccount(sel, state, explicitKey, p, m, excluded, now); found && sc.Eligible {
					return acc, domain.SwitchDecision{
						Outcome:            outcome,
						FromKey:            state.ActiveKey,
						ToKey:              acc.Key,
						ToModel:            m,
						Reason:             "explicit account selected",
						CandidateRemaining: sc.Remaining,
						Pool:               p,
					}, false, nil
				}
			}
			excluded[explicitKey] = true
			return domain.Account{}, domain.SwitchDecision{}, true, nil
		}
		score, found := findRankedAccount(sel, state, explicitKey, opts.TargetPool, targetModel, excluded, now)
		if !found || !score.Eligible {
			excluded[explicitKey] = true
			return domain.Account{}, domain.SwitchDecision{}, true, nil
		}
		return acc, domain.SwitchDecision{
			Outcome:            outcome,
			FromKey:            state.ActiveKey,
			ToKey:              acc.Key,
			ToModel:            targetModel,
			Reason:             "explicit account selected",
			CandidateRemaining: score.Remaining,
			Pool:               state.ResolveTargetPool(opts.TargetPool, targetModel),
		}, false, nil
	}

	eff := acc.Health.EffectiveStatus(now)
	if eff == domain.HealthDisabled || eff == domain.HealthNeedsReauth || eff == domain.HealthNeedsVerification {
		return domain.Account{}, domain.SwitchDecision{}, false, fmt.Errorf("account %q is %s: %s", acc.Key, eff, acc.Health.Reason)
	}
	pickedModel := targetModel
	var pickedPool domain.QuotaPool
	if pickedModel == "" && len(chain) > 0 {
		pickedModel = chain[0]
		for _, m := range chain {
			p := acc.ResolveTargetPool("", m)
			if sc, found := findRankedAccount(sel, state, explicitKey, p, m, excluded, now); found && sc.Eligible {
				pickedModel = m
				pickedPool = p
				break
			}
		}
		if pickedPool == "" {
			pickedPool = acc.ResolveTargetPool("", pickedModel)
		}
	}
	return acc, domain.SwitchDecision{
		Outcome: outcome,
		FromKey: state.ActiveKey,
		ToKey:   acc.Key,
		ToModel: pickedModel,
		Pool:    pickedPool,
		Reason:  "explicit account selected",
	}, false, nil
}

func findRankedAccount(
	sel selector.Selector,
	state domain.StoreState,
	targetKey domain.AccountKey,
	pool domain.QuotaPool,
	model string,
	excluded map[domain.AccountKey]bool,
	now time.Time,
) (selector.CandidateScore, bool) {
	ranked := sel.Rank(state, selector.EvalRequest{
		CurrentKey:  state.ActiveKey,
		TargetPool:  pool,
		TargetModel: model,
		ExcludeKeys: excluded,
		Now:         now,
	})
	for _, c := range ranked {
		if c.Key == targetKey {
			return c, true
		}
	}
	return selector.CandidateScore{}, false
}

func stageLaunchProfile(
	launchCtx context.Context,
	paths platform.Paths,
	chosen domain.Account,
	chosenModel string,
	encodedToken []byte,
	opts PrepareOptions,
	refreshedQuotas bool,
	now time.Time,
) (stagedPath, homeOverride string, childEnv []string, err error) {
	if opts.Isolate {
		profDir := paths.ProfileDir(chosen.Key)
		if err := platform.EnsurePrivateDir(profDir); err != nil {
			return "", "", nil, fmt.Errorf("ensure profile dir %q: %w", profDir, err)
		}
		stagedPath = filepath.Join(profDir, ".gemini", "antigravity-cli", "antigravity-oauth-token")
		if err := platform.WriteFileAtomicNoSyncContext(launchCtx, stagedPath, encodedToken, true); err != nil {
			return "", "", nil, fmt.Errorf("stage isolated token %q: %w", stagedPath, err)
		}
		if err := projectSharedAgyFiles(paths, profDir); err != nil {
			return "", "", nil, err
		}
		homeOverride = profDir
		childEnv = buildIsolatedEnv(paths, profDir, chosen.Key)
	} else {
		stagedPath = paths.NativeAgyTokenPath()
		childEnv = buildDefaultEnv(paths, chosen.Key)
	}
	childEnv = withLauncherRefreshEnv(childEnv, opts.NoRefresh, refreshedQuotas, now)
	childEnv = withLauncherModelEnv(childEnv, chosenModel, opts.ModelChain, opts.FallbackOrder)
	return stagedPath, homeOverride, childEnv, nil
}

func withLauncherModelEnv(env []string, chosenModel string, modelChain []string, fallbackOrder domain.FallbackOrder) []string {
	filtered := make([]string, 0, len(env)+3)
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		norm := envKeyNorm(k)
		if norm == envKeyNorm("MULTI_ANTI_MODEL") ||
			norm == envKeyNorm("MULTI_ANTI_MODEL_CHAIN") ||
			norm == envKeyNorm("MULTI_ANTI_FALLBACK_ORDER") {
			continue
		}
		filtered = append(filtered, kv)
	}
	chain := domain.NormalizeModelChain(modelChain)
	if len(chain) == 0 {
		return append(filtered, "MULTI_ANTI_MODEL_CHAIN=none")
	}
	filtered = append(filtered, "MULTI_ANTI_MODEL_CHAIN="+strings.Join(chain, ","))
	if m := strings.TrimSpace(chosenModel); m != "" {
		filtered = append(filtered, "MULTI_ANTI_MODEL="+m)
	}
	if fallbackOrder != "" {
		filtered = append(filtered, "MULTI_ANTI_FALLBACK_ORDER="+string(fallbackOrder))
	}
	return filtered
}

// SyncBackStagedToken persists OAuth token updates written by agy back to the store
// only when the staged token still belongs to expectedEmail and credentials changed.
func SyncBackStagedToken(ctx context.Context, st store.Store, stagedPath string, expectedEmail string) error {
	if st == nil || strings.TrimSpace(stagedPath) == "" {
		return nil
	}
	raw, err := os.ReadFile(stagedPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read staged token %q: %w", stagedPath, err)
	}

	decodedID, decodedCreds, err := oauth.DecodeAgyTokenFile(raw)
	if err != nil {
		return fmt.Errorf("decode staged token %q: %w", stagedPath, err)
	}

	wantEmail := strings.TrimSpace(expectedEmail)
	if wantEmail != "" && !strings.EqualFold(strings.TrimSpace(decodedID.Email), wantEmail) {
		return nil
	}

	state, err := st.Load(ctx)
	if err != nil {
		return err
	}
	targetKey, acc, ok := state.FindAccount(decodedID.Key, wantEmail)
	if !ok || !credentialsChanged(acc.Creds, decodedCreds) {
		return nil
	}

	_, err = st.Update(ctx, func(s *domain.StoreState) error {
		cur, exists := s.Accounts[targetKey]
		if !exists {
			return nil
		}
		if wantEmail != "" && cur.Email != "" && !strings.EqualFold(strings.TrimSpace(cur.Email), wantEmail) {
			return nil
		}
		if !credentialsChanged(cur.Creds, decodedCreds) {
			return nil
		}
		quota.MergeNativeCredentials(&cur, decodedCreds, time.Now().UTC())
		s.Accounts[targetKey] = cur
		return nil
	})
	return err
}

func syncSessionAuthAfterRun(ctx context.Context, st store.Store, prepared PreparedLaunch, now time.Time) {
	if st == nil || strings.TrimSpace(prepared.StagedTokenPath) == "" {
		return
	}
	raw, err := os.ReadFile(prepared.StagedTokenPath)
	if err != nil {
		if os.IsNotExist(err) && !prepared.Isolated {
			_, _ = quota.ClearActiveKeyIfLoggedOut(ctx, st, prepared.StagedTokenPath, "")
		}
		return
	}
	decodedID, _, err := oauth.DecodeAgyTokenFile(raw)
	if err != nil {
		return
	}
	wantEmail := strings.TrimSpace(prepared.Account.Email)
	sameAccount := decodedID.Key == prepared.Account.Key ||
		(wantEmail != "" && strings.EqualFold(strings.TrimSpace(decodedID.Email), wantEmail))
	if sameAccount {
		_ = SyncBackStagedToken(ctx, st, prepared.StagedTokenPath, prepared.Account.Email)
		return
	}
	_, _, _ = quota.UpsertTokenFromFile(ctx, st, prepared.StagedTokenPath, quota.TokenSyncOptions{
		SetActive:  !prepared.Isolated,
		RecordUsed: true,
		Now:        now,
	})
}

func resolveExplicitAccount(state domain.StoreState, rawKey domain.AccountKey) (domain.AccountKey, error) {
	trimmed := strings.TrimSpace(string(rawKey))
	if trimmed == "" {
		return "", nil
	}
	if _, ok := state.Accounts[domain.AccountKey(trimmed)]; ok {
		return domain.AccountKey(trimmed), nil
	}
	if norm, err := domain.NormalizeAccountKey(trimmed, ""); err == nil {
		if _, ok := state.Accounts[norm]; ok {
			return norm, nil
		}
	}
	return "", fmt.Errorf("account %q not found", rawKey)
}

func projectSharedAgyFiles(paths platform.Paths, profDir string) error {
	settingsSrc := paths.NativeAgySettingsPath()
	if info, err := os.Stat(settingsSrc); err == nil && !info.IsDir() {
		settingsDst := filepath.Join(profDir, ".gemini", "antigravity-cli", "settings.json")
		if err := platform.ProjectFile(settingsSrc, settingsDst); err != nil {
			return fmt.Errorf("project settings.json: %w", err)
		}
	}

	cfgSrc := paths.NativeGeminiConfigDir()
	if info, err := os.Stat(cfgSrc); err == nil && info.IsDir() {
		cfgDst := filepath.Join(profDir, ".gemini", "config")
		if err := platform.ProjectDir(cfgSrc, cfgDst); err != nil {
			return fmt.Errorf("project gemini config dir: %w", err)
		}
	}
	return nil
}

func buildDefaultEnv(paths platform.Paths, accountKey domain.AccountKey) []string {
	return mergeEnv(os.Environ(), []string{
		"SSH_TTY=multi-anti",
		"MULTI_ANTI_MANAGED=1",
		"MULTI_ANTI_ACCOUNT=" + string(accountKey),
		"MULTI_ANTI_HOME=" + paths.DataDir(),
	})
}

func buildIsolatedEnv(paths platform.Paths, profDir string, accountKey domain.AccountKey) []string {
	base := os.Environ()
	realHome := resolveRealUserHome()

	overrides := []string{
		"HOME=" + profDir,
		"USERPROFILE=" + profDir,
		"SSH_TTY=multi-anti",
		"MULTI_ANTI_MANAGED=1",
		"MULTI_ANTI_ISOLATED=1",
		"MULTI_ANTI_ACCOUNT=" + string(accountKey),
		"MULTI_ANTI_HOME=" + paths.DataDir(),
		"MULTI_ANTI_AGY_HOME=" + paths.HomeDir(),
	}

	if runtime.GOOS != "windows" && realHome != "" {
		xdgDefaults := []struct {
			key string
			rel string
		}{
			{"XDG_CONFIG_HOME", ".config"},
			{"XDG_DATA_HOME", filepath.Join(".local", "share")},
			{"XDG_CACHE_HOME", ".cache"},
			{"GIT_CONFIG_GLOBAL", ".gitconfig"},
		}
		for _, item := range xdgDefaults {
			if strings.TrimSpace(os.Getenv(item.key)) == "" {
				overrides = append(overrides, item.key+"="+filepath.Join(realHome, item.rel))
			}
		}
	}

	return mergeEnv(base, overrides)
}

func resolveRealUserHome() string {
	if runtime.GOOS == "windows" {
		if h := strings.TrimSpace(os.Getenv("USERPROFILE")); h != "" {
			return h
		}
	}
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return h
	}
	if h, err := os.UserHomeDir(); err == nil {
		return strings.TrimSpace(h)
	}
	return ""
}

func credentialsChanged(a, b domain.AccountCredentials) bool {
	if a.AccessToken != b.AccessToken || a.RefreshToken != b.RefreshToken || a.IDToken != b.IDToken {
		return true
	}
	if !a.Expiry.Equal(b.Expiry) {
		return true
	}
	return false
}

func formatNoReadyError(decision domain.SwitchDecision, now time.Time) error {
	if decision.EarliestReset != nil {
		if rt, ok := domain.DescribeReset(decision.EarliestReset, now, time.UTC); ok && !rt.Due {
			return fmt.Errorf("%w (earliest reset in %s at %s)", ErrNoReadyAccounts, rt.Compact, decision.EarliestReset.UTC().Format(time.RFC3339))
		}
		return fmt.Errorf("%w (earliest reset: %s)", ErrNoReadyAccounts, decision.EarliestReset.UTC().Format(time.RFC3339))
	}
	return ErrNoReadyAccounts
}

func mergeEnv(base, extra []string) []string {
	merged := slices.Clone(base)
	indexByKey := make(map[string]int, len(merged))
	for i, kv := range merged {
		if k, _, ok := strings.Cut(kv, "="); ok {
			indexByKey[envKeyNorm(k)] = i
		}
	}
	for _, kv := range extra {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		norm := envKeyNorm(k)
		if idx, exists := indexByKey[norm]; exists {
			merged[idx] = kv
		} else {
			indexByKey[norm] = len(merged)
			merged = append(merged, kv)
		}
	}
	return merged
}

func withLauncherRefreshEnv(env []string, noRefresh, refreshed bool, now time.Time) []string {
	filtered := make([]string, 0, len(env)+1)
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		norm := envKeyNorm(k)
		if norm == envKeyNorm("MULTI_ANTI_REFRESHED_AT") || norm == envKeyNorm("MULTI_ANTI_NO_REFRESH") {
			continue
		}
		filtered = append(filtered, kv)
	}
	if refreshed {
		return append(filtered, fmt.Sprintf("MULTI_ANTI_REFRESHED_AT=%d", now.UTC().Unix()))
	}
	if noRefresh {
		return append(filtered, "MULTI_ANTI_NO_REFRESH=1")
	}
	return filtered
}

func envKeyNorm(k string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(k)
	}
	return k
}
