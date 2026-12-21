package quota

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/platform"
	"github.com/tuannt/multi-anti/internal/store"
)

const maxConcurrentFetches = 4

// AccountRefreshResult captures the outcome for one account processed by RefreshAndFetchAll.
type AccountRefreshResult struct {
	Key           domain.AccountKey
	RefreshedAuth bool
	Snapshot      *domain.QuotaSnapshot
	Health        domain.AccountHealth
	Err           error
}

// RefreshAndFetchAll refreshes expiring credentials under per-account refresh locks, fetches quotas with
// up to 4 concurrent workers, and persists updated credentials, QuotaSnapshots, and health transitions.
func RefreshAndFetchAll(
	ctx context.Context,
	st store.Store,
	oauthClient oauth.OAuthClient,
	fetcher QuotaFetcher,
	keys []domain.AccountKey,
	opts FetchOptions,
) ([]AccountRefreshResult, error) {
	if st == nil {
		return nil, errors.New("refresh and fetch: nil store")
	}
	if fetcher == nil {
		return nil, errors.New("refresh and fetch: nil fetcher")
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	syncCtx := store.WithNoSync(ctx)
	_, _ = SyncNativeTokenIfFresher(syncCtx, st, now)

	initialState, err := st.Load(syncCtx)
	if err != nil {
		return nil, err
	}

	targetKeys := selectTargetKeys(initialState, keys)
	if len(targetKeys) == 0 {
		return nil, nil
	}

	skew := initialState.Policy.RefreshSkew
	results := make([]AccountRefreshResult, len(targetKeys))
	type job struct {
		idx int
		key domain.AccountKey
	}

	jobs := make(chan job, len(targetKeys))
	for i, k := range targetKeys {
		jobs <- job{idx: i, key: k}
	}
	close(jobs)

	workers := min(maxConcurrentFetches, len(targetKeys))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				results[j.idx] = processSingleAccount(syncCtx, st, oauthClient, fetcher, initialState, j.key, skew, now, opts)
			}
		}()
	}
	wg.Wait()

	if ctxErr := ctx.Err(); ctxErr != nil {
		if hasAnyPersistablePartialResult(results) {
			persistCtx, cancel := context.WithTimeout(context.WithoutCancel(syncCtx), 2*time.Second)
			defer cancel()
			if finalState, updErr := persistRefreshResults(persistCtx, st, results, now, true); updErr == nil {
				syncResultHealth(results, finalState)
			}
		}
		return results, ctxErr
	}

	finalState, err := persistRefreshResults(syncCtx, st, results, now, false)
	if err != nil {
		return results, err
	}
	syncResultHealth(results, finalState)
	return results, nil
}

func shouldAutoRecoverCooldown(until *time.Time, updatedAt time.Time, minAge time.Duration, now time.Time) bool {
	if updatedAt.IsZero() || now.Sub(updatedAt) < minAge {
		return false
	}
	return until == nil || until.Sub(updatedAt) > 6*time.Hour
}

func hasAnyPersistablePartialResult(results []AccountRefreshResult) bool {
	for i := range results {
		if results[i].Snapshot != nil || errors.Is(results[i].Err, ErrVerificationRequired) {
			return true
		}
	}
	return false
}

func persistRefreshResults(
	ctx context.Context,
	st store.Store,
	results []AccountRefreshResult,
	now time.Time,
	partialOnly bool,
) (domain.StoreState, error) {
	return st.Update(ctx, func(s *domain.StoreState) error {
		for i := range results {
			res := &results[i]
			if partialOnly && res.Snapshot == nil && !errors.Is(res.Err, ErrVerificationRequired) {
				continue
			}
			acc, ok := s.Accounts[res.Key]
			if !ok {
				continue
			}

			acc.PruneExpiredPoolCooldowns(now)
			if acc.Health.Status == domain.HealthCooldown && acc.Health.EffectiveStatus(now) == domain.HealthReady {
				acc.Health = domain.AccountHealth{
					Status:    domain.HealthReady,
					UpdatedAt: now,
				}
			}

			if errors.Is(res.Err, ErrVerificationRequired) {
				acc.PoolCooldowns = nil
				acc.Health = domain.AccountHealth{
					Status:    domain.HealthNeedsVerification,
					Reason:    res.Err.Error(),
					UpdatedAt: now,
				}
			} else if !partialOnly && (errors.Is(res.Err, oauth.ErrRefreshRevoked) || errors.Is(res.Err, ErrUnauthorized)) {
				acc.PoolCooldowns = nil
				acc.Health = domain.AccountHealth{
					Status:    domain.HealthNeedsReauth,
					Reason:    res.Err.Error(),
					UpdatedAt: now,
				}
			} else if res.Snapshot != nil {
				snapCopy := *res.Snapshot
				snapCopy.FetchError = ""
				acc.Quota = &snapCopy
				if acc.Health.Status == domain.HealthNeedsReauth || acc.Health.Status == domain.HealthNeedsVerification {
					acc.Health = domain.AccountHealth{
						Status:    domain.HealthReady,
						UpdatedAt: now,
					}
				} else {
					minAge := s.Policy.CooldownDefault
					if minAge <= 0 {
						minAge = domain.DefaultSelectionPolicy().CooldownDefault
					}
					if len(acc.PoolCooldowns) > 0 {
						for p, pc := range acc.PoolCooldowns {
							if shouldAutoRecoverCooldown(pc.Until, pc.UpdatedAt, minAge, now) {
								if rem, _, has := snapCopy.PoolRemainingAt(p, now); has && rem > 0 && rem >= s.Policy.MinRemainingThreshold {
									delete(acc.PoolCooldowns, p)
								}
							}
						}
						if len(acc.PoolCooldowns) == 0 {
							acc.PoolCooldowns = nil
							if acc.Health.Status == domain.HealthCooldown {
								acc.Health = domain.AccountHealth{
									Status:    domain.HealthReady,
									UpdatedAt: now,
								}
							}
						} else if acc.Health.Status == domain.HealthCooldown {
							acc.PruneExpiredPoolCooldowns(now)
						}
					} else if acc.Health.Status == domain.HealthCooldown && shouldAutoRecoverCooldown(acc.Health.CooldownUntil, acc.Health.UpdatedAt, minAge, now) {
						if rem, _, has := snapCopy.PoolRemainingAt("", now); has && rem > 0 && rem >= s.Policy.MinRemainingThreshold {
							acc.Health = domain.AccountHealth{
								Status:    domain.HealthReady,
								UpdatedAt: now,
							}
						}
					}
				}
			} else if !partialOnly && res.Err != nil {
				if acc.Quota != nil {
					qCopy := *acc.Quota
					qCopy.FetchError = res.Err.Error()
					acc.Quota = &qCopy
				} else {
					acc.Quota = &domain.QuotaSnapshot{
						FetchedAt:  now,
						Tier:       domain.TierUnknown,
						FetchError: res.Err.Error(),
					}
				}
			}

			res.Health = acc.Health
			s.Accounts[res.Key] = acc
		}
		return nil
	})
}

func syncResultHealth(results []AccountRefreshResult, finalState domain.StoreState) {
	for i := range results {
		if acc, ok := finalState.Accounts[results[i].Key]; ok {
			results[i].Health = acc.Health
		}
	}
}

func processSingleAccount(
	ctx context.Context,
	st store.Store,
	oauthClient oauth.OAuthClient,
	fetcher QuotaFetcher,
	initialState domain.StoreState,
	key domain.AccountKey,
	skew time.Duration,
	now time.Time,
	opts FetchOptions,
) AccountRefreshResult {
	res := AccountRefreshResult{Key: key}
	acc, ok := initialState.Accounts[key]
	if !ok {
		res.Err = fmt.Errorf("account %q not found", key)
		return res
	}
	res.Health = acc.Health

	creds := acc.Creds
	if oauth.NeedsRefresh(creds, skew, now) {
		if oauthClient == nil {
			res.Err = errors.New("oauth client required to refresh expired token")
			return res
		}
		refreshedCreds, didRefresh, _, err := RefreshAccountToken(ctx, st, oauthClient, key, skew, now, RefreshIfExpiring)
		if err != nil {
			if errors.Is(err, oauth.ErrMissingClientID) && strings.TrimSpace(creds.AccessToken) != "" && creds.Expiry.After(now) {
				// Access token is still valid within refresh_skew; proceed to fetch live quota with it.
			} else {
				res.Err = err
				return res
			}
		} else {
			creds = refreshedCreds
			res.RefreshedAuth = didRefresh
		}
	}

	snap, err := fetcher.Fetch(ctx, creds.AccessToken, opts)
	if err != nil && errors.Is(err, ErrUnauthorized) && oauthClient != nil && strings.TrimSpace(creds.RefreshToken) != "" {
		refreshedCreds, didRefresh, _, refreshErr := RefreshAccountToken(ctx, st, oauthClient, key, skew, now, RefreshForced)
		if refreshErr != nil {
			res.Err = refreshErr
			return res
		}
		if didRefresh {
			res.RefreshedAuth = true
			creds = refreshedCreds
			snap, err = fetcher.Fetch(ctx, creds.AccessToken, opts)
		}
	}
	if err != nil {
		res.Err = err
		return res
	}

	res.Snapshot = &snap
	return res
}

// RefreshMode controls whether RefreshAccountToken refreshes only expiring tokens or forces a refresh.
type RefreshMode int

const (
	RefreshIfExpiring RefreshMode = iota
	RefreshForced
)

// RefreshAccountToken serializes OAuth refresh under AccountRefreshLockFile, persists updated credentials
// or HealthNeedsReauth transitions in st, and returns the resulting credentials.
func RefreshAccountToken(
	ctx context.Context,
	st store.Store,
	oauthClient oauth.OAuthClient,
	key domain.AccountKey,
	skew time.Duration,
	now time.Time,
	mode RefreshMode,
) (creds domain.AccountCredentials, didRefresh bool, revoked bool, err error) {
	err = platform.WithFileLock(ctx, st.Paths().AccountRefreshLockFile(key), false, func() error {
		latest, loadErr := st.Load(ctx)
		if loadErr != nil {
			return loadErr
		}
		acc, ok := latest.Accounts[key]
		if !ok {
			return fmt.Errorf("account %q not found", key)
		}

		credsToRefresh := acc.Creds
		if mode == RefreshForced {
			credsToRefresh.Expiry = time.Time{}
		}

		updatedCreds, refreshed, refreshErr := oauthClient.Refresh(ctx, credsToRefresh, skew, now)
		if refreshErr != nil {
			if errors.Is(refreshErr, oauth.ErrRefreshRevoked) {
				revoked = true
				_, _ = st.Update(ctx, func(s *domain.StoreState) error {
					if a, exists := s.Accounts[key]; exists {
						a.PoolCooldowns = nil
						a.Health = domain.AccountHealth{
							Status:    domain.HealthNeedsReauth,
							Reason:    refreshErr.Error(),
							UpdatedAt: now,
						}
						s.Accounts[key] = a
					}
					return nil
				})
			}
			return refreshErr
		}

		creds = updatedCreds
		didRefresh = refreshed
		if !refreshed {
			return nil
		}

		_, updErr := st.Update(ctx, func(s *domain.StoreState) error {
			a, exists := s.Accounts[key]
			if !exists {
				return nil
			}
			a.Creds = updatedCreds
			if a.Health.Status == domain.HealthNeedsReauth {
				a.Health = domain.AccountHealth{
					Status:    domain.HealthReady,
					UpdatedAt: now,
				}
			}
			s.Accounts[key] = a
			return nil
		})
		return updErr
	})
	return creds, didRefresh, revoked, err
}

// CanStageWithoutRefresh reports whether creds can be staged for agy when OAuth refresh fails or is omitted.
func CanStageWithoutRefresh(creds domain.AccountCredentials, refreshErr error) bool {
	if refreshErr == nil {
		return true
	}
	if errors.Is(refreshErr, oauth.ErrRefreshRevoked) {
		return false
	}
	if strings.TrimSpace(creds.AccessToken) != "" {
		return true
	}
	if errors.Is(refreshErr, oauth.ErrMissingClientID) && strings.TrimSpace(creds.RefreshToken) != "" {
		return true
	}
	return false
}

func selectTargetKeys(state domain.StoreState, keys []domain.AccountKey) []domain.AccountKey {
	if len(keys) > 0 {
		seen := make(map[domain.AccountKey]bool, len(keys))
		out := make([]domain.AccountKey, 0, len(keys))
		for _, k := range keys {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
		return out
	}

	out := make([]domain.AccountKey, 0, len(state.Accounts))
	for k, acc := range state.Accounts {
		if acc.Health.Status == domain.HealthDisabled {
			continue
		}
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
