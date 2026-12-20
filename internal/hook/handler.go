package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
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
	statusLineStoreBudget     = 150 * time.Millisecond
	sessionStartStoreBudget   = 300 * time.Millisecond
	sessionStartRefreshBudget = 8 * time.Second
	sessionStartFreshWindow   = 15 * time.Second
)

// HookInput captures the camelCase JSON payload delivered by agy on hook stdin.
type HookInput struct {
	ConversationID        string   `json:"conversationId,omitempty"`
	WorkspacePaths        []string `json:"workspacePaths,omitempty"`
	TranscriptPath        string   `json:"transcriptPath,omitempty"`
	ArtifactDirectoryPath string   `json:"artifactDirectoryPath,omitempty"`
	ModelName             string   `json:"modelName,omitempty"`
	LastUserInput         string   `json:"lastUserInput,omitempty"`
	HookEventName         string   `json:"hookEventName,omitempty"`
	CWD                   string   `json:"cwd,omitempty"`
	ExecutionNum          int      `json:"executionNum,omitempty"`
	TerminationReason     string   `json:"terminationReason,omitempty"`
	Error                 string   `json:"error,omitempty"`
	FullyIdle             bool     `json:"fullyIdle,omitempty"`
	ContinuationActive    bool     `json:"continuationActive,omitempty"`
}

// SessionStartSystemMessage renders a system or user-facing markdown step on SessionStart.
type SessionStartSystemMessage struct {
	SystemMessage string         `json:"systemMessage"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

// SessionStartStep represents a single step injected on SessionStart.
type SessionStartStep struct {
	SystemMessage *SessionStartSystemMessage `json:"systemMessage,omitempty"`
}

// SessionStartOutput is the JSON response emitted by the SessionStart hook.
type SessionStartOutput struct {
	InjectSteps []SessionStartStep `json:"injectSteps,omitempty"`
}

// StopOutput is the JSON response emitted by the Stop hook.
type StopOutput struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// HandlerConfig configures a hook Handler.
type HandlerConfig struct {
	Store    store.Store
	Selector selector.Selector
	OAuth    oauth.OAuthClient
	Fetcher  quota.QuotaFetcher
	Now      func() time.Time
}

// Handler processes agy SessionStart, Stop, and statusLine invocations.
type Handler struct {
	store    store.Store
	selector selector.Selector
	oauth    oauth.OAuthClient
	fetcher  quota.QuotaFetcher
	now      func() time.Time
}

// NewHandler constructs a Handler with defaults for omitted Selector or Now.
func NewHandler(cfg HandlerConfig) *Handler {
	sel := cfg.Selector
	if sel == nil {
		sel = selector.NewDefaultSelector()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Handler{
		store:    cfg.Store,
		selector: sel,
		oauth:    cfg.OAuth,
		fetcher:  cfg.Fetcher,
		now:      nowFn,
	}
}

func (h *Handler) currentTime() time.Time {
	return h.now().UTC()
}

func statusLineStoreContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(store.WithTryLock(store.WithNoSync(ctx)), statusLineStoreBudget)
}

func sessionStartStoreContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(store.WithNoSync(ctx), sessionStartStoreBudget)
}

// HandleSessionStart returns a concise user-facing systemMessage for the active account without metadata.
func (h *Handler) HandleSessionStart(ctx context.Context, stdin []byte) ([]byte, error) {
	var input HookInput
	_ = parseJSONTolerant(stdin, &input)

	if h.store == nil {
		return marshalJSONLine(SessionStartOutput{})
	}
	now := h.currentTime()
	syncCtx, syncCancel := sessionStartStoreContext(ctx)
	if isFileAuthSyncActive() {
		_, _, _ = quota.UpsertTokenFromFile(syncCtx, h.store, h.store.Paths().NativeAgyTokenPath(), quota.TokenSyncOptions{
			SetActive:  true,
			RecordUsed: true,
			Now:        now,
		})
	} else {
		_, _ = quota.SyncNativeTokenIfFresher(syncCtx, h.store, now)
	}
	syncCancel()

	loadCtx, loadCancel := sessionStartStoreContext(ctx)
	state, err := h.store.Load(loadCtx)
	loadCancel()
	if err != nil || len(state.Accounts) == 0 {
		if err == nil && len(state.Accounts) == 0 {
			cacheCtx, cacheCancel := statusLineStoreContext(ctx)
			_ = writeStatusLineCacheFile(cacheCtx, h.store.Paths().StatusLineCacheFile(), "")
			cacheCancel()
		}
		return marshalJSONLine(SessionStartOutput{})
	}

	if h.fetcher != nil && shouldRefreshOnSessionStart(now) {
		refreshCtx, refreshCancel := context.WithTimeout(store.WithNoSync(ctx), sessionStartRefreshBudget)
		_, _ = quota.RefreshAndFetchAll(refreshCtx, h.store, h.oauth, h.fetcher, nil, quota.FetchOptions{Now: now})
		refreshCancel()
		reloadCtx, reloadCancel := sessionStartStoreContext(ctx)
		if refreshedState, reloadErr := h.store.Load(reloadCtx); reloadErr == nil && len(refreshedState.Accounts) > 0 {
			state = refreshedState
		}
		reloadCancel()
	}

	paths := h.store.Paths()
	activeKey := resolveActiveAccountKey(paths, state)
	if acc, ok := state.Accounts[activeKey]; ok {
		needLastUsed := acc.LastUsedAt == nil || !acc.LastUsedAt.Equal(now)
		nativeMatch := os.Getenv("MULTI_ANTI_ISOLATED") != "1" && readNativeTokenKey(paths) == activeKey && state.ActiveKey != activeKey
		if needLastUsed || nativeMatch {
			updCtx, updCancel := sessionStartStoreContext(ctx)
			if updated, updErr := h.store.Update(updCtx, func(s *domain.StoreState) error {
				cur, exists := s.Accounts[activeKey]
				if !exists {
					return errors.New("active account missing")
				}
				usedAt := now
				cur.LastUsedAt = &usedAt
				s.Accounts[activeKey] = cur
				if os.Getenv("MULTI_ANTI_ISOLATED") != "1" && readNativeTokenKey(paths) == activeKey && s.ActiveKey != activeKey {
					s.ActiveKey = activeKey
				}
				return nil
			}); updErr == nil {
				state = updated
			}
			updCancel()
		}
	}

	modelChain, _ := resolveStopModelChain(state.Policy)
	readyCount := countReadyAccounts(state, modelChain, now)
	envModel := strings.TrimSpace(os.Getenv("MULTI_ANTI_MODEL"))
	activeModel := envModel
	if activeModel == "" {
		activeModel = strings.TrimSpace(input.ModelName)
	}

	var md string
	if acc, ok := state.Accounts[activeKey]; ok {
		var pool domain.QuotaPool
		switch {
		case activeModel != "":
			pool = acc.ResolveTargetPool(state.Policy.TargetPool, activeModel)
		case len(modelChain) > 0:
			pool = acc.ResolveTargetPool("", modelChain[0])
		default:
			pool = acc.ResolveTargetPool(state.Policy.TargetPool, "")
		}
		remStr := "quota n/a"
		if acc.Quota != nil {
			if rem, resetAt, hasPool := acc.Quota.PoolRemainingAt(pool, now); hasPool {
				pct := roundPercent(rem)
				remStr = fmt.Sprintf("%d%% remaining", pct)
				if pct < 100 {
					if rt, ok := domain.DescribeReset(resetAt, now, time.UTC); ok && !rt.Due {
						remStr += ", resets in " + rt.Compact
					}
				}
			}
		}
		eff := acc.Health.EffectiveStatus(now)
		status := string(eff)
		if eff == domain.HealthCooldown {
			status = formatCooldownLabel(acc, state.Policy.MinRemainingThreshold, now)
		}
		if envModel != "" {
			md = fmt.Sprintf("**multi-anti** active: `%s` [%s] (%s, %s) | ready: %d/%d",
				displayAccount(acc), envModel, status, remStr, readyCount, len(state.Accounts))
		} else {
			md = fmt.Sprintf("**multi-anti** active: `%s` (%s, %s) | ready: %d/%d",
				displayAccount(acc), status, remStr, readyCount, len(state.Accounts))
		}
	} else {
		md = fmt.Sprintf("**multi-anti** active: none selected | ready: %d/%d", readyCount, len(state.Accounts))
	}

	renderedTable := sanitizeMultiLine(h.renderStatusLine(state, activeKey, StatusLineInput{
		Model: &StatusLineModel{ID: activeModel},
	}, now))
	cacheCtx, cacheCancel := statusLineStoreContext(ctx)
	_ = writeStatusLineCacheFile(cacheCtx, paths.StatusLineCacheFile(), renderedTable)
	cacheCancel()
	if renderedTable != "" {
		md = md + "\n\n```text\n" + renderedTable + "\n```"
	}

	out := SessionStartOutput{
		InjectSteps: []SessionStartStep{
			{
				SystemMessage: &SessionStartSystemMessage{
					SystemMessage: md,
				},
			},
		},
	}
	return marshalJSONLine(out)
}

func shouldRefreshOnSessionStart(now time.Time) bool {
	if strings.TrimSpace(os.Getenv("MULTI_ANTI_NO_REFRESH")) == "1" {
		return false
	}
	if raw := strings.TrimSpace(os.Getenv("MULTI_ANTI_REFRESHED_AT")); raw != "" {
		if sec, err := strconv.ParseInt(raw, 10, 64); err == nil && sec > 0 {
			refreshedAt := time.Unix(sec, 0).UTC()
			delta := now.Sub(refreshedAt)
			if delta >= 0 && delta < sessionStartFreshWindow {
				return false
			}
		}
	}
	return true
}

func isFileAuthSyncActive() bool {
	if os.Getenv("MULTI_ANTI_ISOLATED") == "1" {
		return false
	}
	return strings.TrimSpace(os.Getenv("SSH_TTY")) != "" || os.Getenv("MULTI_ANTI_MANAGED") == "1"
}

func resolveActiveAccountKey(paths platform.Paths, state domain.StoreState) domain.AccountKey {
	if os.Getenv("MULTI_ANTI_ISOLATED") == "1" {
		if k := domain.AccountKey(strings.TrimSpace(os.Getenv("MULTI_ANTI_ACCOUNT"))); k != "" {
			if _, ok := state.Accounts[k]; ok {
				return k
			}
		}
	}
	if k := readNativeTokenKey(paths); k != "" {
		if _, ok := state.Accounts[k]; ok {
			return k
		}
	}
	if _, ok := state.Accounts[state.ActiveKey]; ok {
		return state.ActiveKey
	}
	return ""
}

func readNativeToken(paths platform.Paths) (domain.AccountIdentity, domain.AccountCredentials, bool) {
	data, err := os.ReadFile(paths.NativeAgyTokenPath())
	if err != nil {
		return domain.AccountIdentity{}, domain.AccountCredentials{}, false
	}
	id, creds, err := oauth.DecodeAgyTokenFile(data)
	if err != nil {
		return domain.AccountIdentity{}, domain.AccountCredentials{}, false
	}
	return id, creds, true
}

func readNativeTokenKey(paths platform.Paths) domain.AccountKey {
	id, _, ok := readNativeToken(paths)
	if !ok {
		return ""
	}
	return id.Key
}

func countReadyAccounts(state domain.StoreState, modelChain []string, now time.Time) int {
	ready := 0
	for _, acc := range state.Accounts {
		if acc.Health.CanSelect(now) {
			ready++
			continue
		}
		if acc.Health.EffectiveStatus(now) != domain.HealthCooldown || len(acc.PoolCooldowns) == 0 {
			continue
		}
		if len(modelChain) > 0 {
			for _, m := range modelChain {
				p := acc.ResolveTargetPool("", m)
				if eff, _ := acc.EffectiveHealthForPool(p, now); eff != domain.HealthReady {
					continue
				}
				if acc.Quota != nil {
					if rem, _, has := acc.Quota.PoolRemainingAt(p, now); has && (rem <= 0 || rem < state.Policy.MinRemainingThreshold) {
						continue
					}
				}
				ready++
				break
			}
			continue
		}
		if state.Policy.TargetPool != "" && state.Policy.TargetPool != domain.PoolOther {
			if eff, _ := acc.EffectiveHealthForPool(state.Policy.TargetPool, now); eff == domain.HealthReady {
				ready++
			}
		}
	}
	return ready
}

func displayAccount(acc domain.Account) string {
	if s := strings.TrimSpace(acc.Email); s != "" {
		return s
	}
	return string(acc.Key)
}

func roundPercent(rem float64) int {
	return int(math.Round(clampFraction(rem) * 100))
}

func clampFraction(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func sanitizeMultiLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Trim(s, "\n")
}

func parseJSONTolerant(data []byte, dst any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	return json.Unmarshal(trimmed, dst)
}

func marshalJSONLine(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
