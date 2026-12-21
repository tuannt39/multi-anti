package selector

import (
	"testing"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
)

func makeSelectorAccount(
	key string,
	priority int,
	health domain.AccountHealth,
	lastUsed *time.Time,
	buckets ...domain.QuotaBucket,
) domain.Account {
	var q *domain.QuotaSnapshot
	if len(buckets) > 0 {
		q = &domain.QuotaSnapshot{
			Source:  domain.QuotaSourceSummary,
			Tier:    domain.TierPro,
			Buckets: buckets,
		}
	}
	return domain.Account{
		Key:        domain.AccountKey(key),
		Email:      key,
		Priority:   priority,
		Health:     health,
		Quota:      q,
		LastUsedAt: lastUsed,
	}
}

func TestDefaultSelectorModesAndTieBreaking(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	usedOld := now.Add(-30 * time.Minute)
	usedMid := now.Add(-15 * time.Minute)
	usedNew := now.Add(-2 * time.Minute)

	tests := []struct {
		name        string
		mode        domain.SwitchMode
		currentKey  domain.AccountKey
		forceSwitch bool
		exclude     map[domain.AccountKey]bool
		accounts    []domain.Account
		wantOutcome domain.SwitchOutcome
		wantToKey   domain.AccountKey
		wantRem     float64
	}{
		{
			name:       "highest_remaining picks highest pool fraction",
			mode:       domain.SwitchHighestRemaining,
			currentKey: "a@example.com",
			accounts: []domain.Account{
				makeSelectorAccount("a@example.com", 5, domain.AccountHealth{Status: domain.HealthReady}, &usedNew,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.40}),
				makeSelectorAccount("b@example.com", 1, domain.AccountHealth{Status: domain.HealthReady}, &usedNew,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.90}),
				makeSelectorAccount("c@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedOld,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.75}),
			},
			wantOutcome: domain.OutcomeSwitched,
			wantToKey:   "b@example.com",
			wantRem:     0.90,
		},
		{
			name:       "highest_remaining deterministic tie-break: Priority desc -> LastUsedAt oldest -> Key asc",
			mode:       domain.SwitchHighestRemaining,
			currentKey: "d@example.com",
			accounts: []domain.Account{
				makeSelectorAccount("d@example.com", 5, domain.AccountHealth{Status: domain.HealthReady}, &usedNew,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.80}),
				makeSelectorAccount("c@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedMid,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.80}),
				makeSelectorAccount("b@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedOld,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.80}),
				makeSelectorAccount("a@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedOld,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.80}),
			},
			wantOutcome: domain.OutcomeSwitched,
			wantToKey:   "a@example.com",
			wantRem:     0.80,
		},
		{
			name:       "fill_first keeps eligible current account above threshold",
			mode:       domain.SwitchFillFirst,
			currentKey: "a@example.com",
			accounts: []domain.Account{
				makeSelectorAccount("a@example.com", 1, domain.AccountHealth{Status: domain.HealthReady}, &usedNew,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.70}),
				makeSelectorAccount("b@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedOld,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.25}),
			},
			wantOutcome: domain.OutcomeKeepCurrent,
			wantToKey:   "a@example.com",
			wantRem:     0.70,
		},
		{
			name:       "fill_first drains lowest eligible account when current is below threshold",
			mode:       domain.SwitchFillFirst,
			currentKey: "a@example.com",
			accounts: []domain.Account{
				makeSelectorAccount("a@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedNew,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.03}),
				makeSelectorAccount("b@example.com", 1, domain.AccountHealth{Status: domain.HealthReady}, &usedNew,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.20}),
				makeSelectorAccount("c@example.com", 5, domain.AccountHealth{Status: domain.HealthReady}, &usedOld,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.95}),
			},
			wantOutcome: domain.OutcomeSwitched,
			wantToKey:   "b@example.com",
			wantRem:     0.20,
		},
		{
			name:       "round_robin picks oldest LastUsedAt (never-used nil beats timestamps)",
			mode:       domain.SwitchRoundRobin,
			currentKey: "a@example.com",
			accounts: []domain.Account{
				makeSelectorAccount("a@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedNew,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.90}),
				makeSelectorAccount("b@example.com", 1, domain.AccountHealth{Status: domain.HealthReady}, &usedOld,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.50}),
				makeSelectorAccount("c@example.com", 1, domain.AccountHealth{Status: domain.HealthReady}, nil,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.40}),
			},
			wantOutcome: domain.OutcomeSwitched,
			wantToKey:   "c@example.com",
			wantRem:     0.40,
		},
		{
			name:       "priority picks highest priority, breaking ties by oldest LastUsedAt then Key",
			mode:       domain.SwitchPriority,
			currentKey: "a@example.com",
			accounts: []domain.Account{
				makeSelectorAccount("a@example.com", 5, domain.AccountHealth{Status: domain.HealthReady}, &usedOld,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.95}),
				makeSelectorAccount("b@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedNew,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.40}),
				makeSelectorAccount("c@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedMid,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.30}),
			},
			wantOutcome: domain.OutcomeSwitched,
			wantToKey:   "c@example.com",
			wantRem:     0.30,
		},
		{
			name:        "ForceSwitch prevents keeping current account even if it is best",
			mode:        domain.SwitchHighestRemaining,
			currentKey:  "a@example.com",
			forceSwitch: true,
			accounts: []domain.Account{
				makeSelectorAccount("a@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedOld,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.99}),
				makeSelectorAccount("b@example.com", 1, domain.AccountHealth{Status: domain.HealthReady}, &usedNew,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.30}),
			},
			wantOutcome: domain.OutcomeSwitched,
			wantToKey:   "b@example.com",
			wantRem:     0.30,
		},
		{
			name:       "ExcludeKeys skips specified accounts",
			mode:       domain.SwitchHighestRemaining,
			currentKey: "a@example.com",
			exclude:    map[domain.AccountKey]bool{"b@example.com": true},
			accounts: []domain.Account{
				makeSelectorAccount("a@example.com", 1, domain.AccountHealth{Status: domain.HealthReady}, &usedNew,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.50}),
				makeSelectorAccount("b@example.com", 10, domain.AccountHealth{Status: domain.HealthReady}, &usedOld,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.99}),
			},
			wantOutcome: domain.OutcomeKeepCurrent,
			wantToKey:   "a@example.com",
			wantRem:     0.50,
		},
	}

	sel := NewDefaultSelector()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := domain.DefaultSelectionPolicy()
			policy.Mode = tc.mode

			state := domain.StoreState{
				SchemaVersion: domain.CurrentSchemaVersion,
				Policy:        policy,
				Accounts:      make(map[domain.AccountKey]domain.Account, len(tc.accounts)),
			}
			for _, acc := range tc.accounts {
				state.Accounts[acc.Key] = acc
			}

			dec := sel.Evaluate(state, EvalRequest{
				CurrentKey:  tc.currentKey,
				ForceSwitch: tc.forceSwitch,
				ExcludeKeys: tc.exclude,
				Now:         now,
			})
			if dec.Outcome != tc.wantOutcome {
				t.Fatalf("Outcome = %q, want %q (dec=%+v)", dec.Outcome, tc.wantOutcome, dec)
			}
			if dec.ToKey != tc.wantToKey {
				t.Fatalf("ToKey = %q, want %q", dec.ToKey, tc.wantToKey)
			}
			if dec.CandidateRemaining != tc.wantRem {
				t.Fatalf("CandidateRemaining = %v, want %v", dec.CandidateRemaining, tc.wantRem)
			}
		})
	}
}

func TestDefaultSelectorPoolIsolationAndCooldownPromotion(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	expired := now.Add(-10 * time.Second)
	active1 := now.Add(5 * time.Minute)
	active2 := now.Add(15 * time.Minute)

	sel := NewDefaultSelector()

	t.Run("isolates Pool3P and PoolGemini across TargetPool and TargetModel", func(t *testing.T) {
		t.Parallel()

		state := domain.StoreState{
			SchemaVersion: domain.CurrentSchemaVersion,
			Policy:        domain.DefaultSelectionPolicy(),
			Accounts: map[domain.AccountKey]domain.Account{
				"gem@example.com": makeSelectorAccount("gem@example.com", 0, domain.AccountHealth{Status: domain.HealthReady}, nil,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.95},
					domain.QuotaBucket{Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 0.00},
				),
				"threep@example.com": makeSelectorAccount("threep@example.com", 0, domain.AccountHealth{Status: domain.HealthReady}, nil,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.10},
					domain.QuotaBucket{Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 0.85},
				),
			},
		}

		decGemini := sel.Evaluate(state, EvalRequest{TargetPool: domain.PoolGemini, Now: now})
		if decGemini.ToKey != "gem@example.com" || decGemini.Pool != domain.PoolGemini {
			t.Fatalf("PoolGemini decision = %+v", decGemini)
		}

		dec3P := sel.Evaluate(state, EvalRequest{TargetModel: "claude-sonnet-4-6", Now: now})
		if dec3P.ToKey != "threep@example.com" || dec3P.Pool != domain.Pool3P {
			t.Fatalf("Pool3P decision = %+v", dec3P)
		}

		decArgon := sel.Evaluate(state, EvalRequest{TargetModel: "gemini-4-argon-high", Now: now})
		if decArgon.ToKey != "gem@example.com" || decArgon.Pool != domain.PoolGemini {
			t.Fatalf("Argon model PoolGemini decision = %+v", decArgon)
		}

		ranked3P := sel.Rank(state, EvalRequest{TargetPool: domain.Pool3P, Now: now})
		if len(ranked3P) != 2 || !ranked3P[0].Eligible || ranked3P[0].Key != "threep@example.com" {
			t.Fatalf("ranked3P = %+v", ranked3P)
		}
		if ranked3P[1].Eligible {
			t.Fatalf("expected non-eligible account for Pool3P: %+v", ranked3P)
		}
	})

	t.Run("promotes expired cooldown to selectable ready", func(t *testing.T) {
		t.Parallel()

		state := domain.StoreState{
			SchemaVersion: domain.CurrentSchemaVersion,
			Policy:        domain.DefaultSelectionPolicy(),
			Accounts: map[domain.AccountKey]domain.Account{
				"expired-cd@example.com": makeSelectorAccount(
					"expired-cd@example.com", 0,
					domain.AccountHealth{Status: domain.HealthCooldown, CooldownUntil: &expired},
					nil,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.80},
				),
				"active-cd@example.com": makeSelectorAccount(
					"active-cd@example.com", 10,
					domain.AccountHealth{Status: domain.HealthCooldown, CooldownUntil: &active1},
					nil,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.99},
				),
			},
		}

		dec := sel.Evaluate(state, EvalRequest{Now: now})
		if dec.Outcome != domain.OutcomeSwitched || dec.ToKey != "expired-cd@example.com" {
			t.Fatalf("decision = %+v, want switched to expired-cd@example.com", dec)
		}
	})

	t.Run("returns OutcomeNoneReady with EarliestReset ignoring disabled and needs_reauth", func(t *testing.T) {
		t.Parallel()

		earlierNeedsReauth := now.Add(1 * time.Minute)
		exhaustedReset := now.Add(3 * time.Minute)

		state := domain.StoreState{
			SchemaVersion: domain.CurrentSchemaVersion,
			ActiveKey:     "cd2@example.com",
			Policy:        domain.DefaultSelectionPolicy(),
			Accounts: map[domain.AccountKey]domain.Account{
				"reauth@example.com": makeSelectorAccount(
					"reauth@example.com", 0,
					domain.AccountHealth{Status: domain.HealthNeedsReauth, CooldownUntil: &earlierNeedsReauth},
					nil,
				),
				"verify@example.com": makeSelectorAccount(
					"verify@example.com", 0,
					domain.AccountHealth{Status: domain.HealthNeedsVerification, CooldownUntil: &earlierNeedsReauth},
					nil,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.99},
					domain.QuotaBucket{Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 0.99},
				),
				"cd1@example.com": makeSelectorAccount(
					"cd1@example.com", 0,
					domain.AccountHealth{Status: domain.HealthCooldown, CooldownUntil: &active2},
					nil,
				),
				"cd2@example.com": makeSelectorAccount(
					"cd2@example.com", 0,
					domain.AccountHealth{Status: domain.HealthCooldown, CooldownUntil: &active1},
					nil,
				),
				"exhausted@example.com": makeSelectorAccount(
					"exhausted@example.com", 0,
					domain.AccountHealth{Status: domain.HealthReady},
					nil,
					domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.0, ResetAt: &exhaustedReset},
				),
			},
		}

		dec := sel.Evaluate(state, EvalRequest{Now: now})
		if dec.Outcome != domain.OutcomeNoneReady {
			t.Fatalf("Outcome = %q, want OutcomeNoneReady", dec.Outcome)
		}
		if dec.EarliestReset == nil || !dec.EarliestReset.Equal(exhaustedReset) {
			t.Fatalf("EarliestReset = %v, want %v", dec.EarliestReset, exhaustedReset)
		}
		for _, pool := range []domain.QuotaPool{"", domain.PoolGemini, domain.Pool3P} {
			ranked := sel.Rank(state, EvalRequest{TargetPool: pool, Now: now})
			var found bool
			for _, sc := range ranked {
				if sc.Key == "verify@example.com" {
					found = true
					if sc.Eligible || sc.SkipReason != "health_needs_verification" {
						t.Fatalf("pool %q verify candidate = %+v, want ineligible with health_needs_verification", pool, sc)
					}
				}
			}
			if !found {
				t.Fatalf("pool %q missing verify@example.com in Rank output", pool)
			}
		}
	})
}

func TestIsQuotaExhaustedErrorAndMarkCooldown(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		text    string
		wantHit bool
		wantDur time.Duration
		hasDur  bool
	}{
		{
			name:    "RESOURCE_EXHAUSTED with retryDelay",
			text:    `{"error":{"status":"RESOURCE_EXHAUSTED","details":[{"retryDelay":"45s"}]}}`,
			wantHit: true,
			hasDur:  true,
			wantDur: 45 * time.Second,
		},
		{
			name:    "Usage Limit Reached with Go duration",
			text:    "Usage Limit Reached: your quota resets in 2h15m30s",
			wantHit: true,
			hasDur:  true,
			wantDur: 2*time.Hour + 15*time.Minute + 30*time.Second,
		},
		{
			name:    "Individual quota reached",
			text:    "Individual quota reached for this account",
			wantHit: true,
		},
		{
			name:    "weekly limit with human duration",
			text:    "You have hit your weekly limit. Try again in 3 days",
			wantHit: true,
			hasDur:  true,
			wantDur: 72 * time.Hour,
		},
		{
			name:    "weekly quota",
			text:    "Weekly quota exceeded for Claude",
			wantHit: true,
		},
		{
			name:    "5-hour quota",
			text:    "Your 5-hour quota has been depleted",
			wantHit: true,
		},
		{
			name:    "spend-cap",
			text:    "Workspace spend-cap reached",
			wantHit: true,
		},
		{
			name:    "prepaid-balance",
			text:    "Insufficient prepaid-balance remaining",
			wantHit: true,
		},
		{
			name:    "INSUFFICIENT_G1_CREDITS",
			text:    "Error INSUFFICIENT_G1_CREDITS on project",
			wantHit: true,
		},
		{
			name:    "HTTP 429 with Retry-After seconds",
			text:    "HTTP 429 Too Many Requests; Retry-After: 120",
			wantHit: true,
			hasDur:  true,
			wantDur: 120 * time.Second,
		},
		{
			name:    "unrelated 429 inside port or ID does not match",
			text:    "dial tcp 127.0.0.1:4291: connection refused req-429-abc",
			wantHit: false,
		},
		{
			name:    "ordinary error does not match",
			text:    "context deadline exceeded",
			wantHit: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hit, dur := IsQuotaExhaustedError(tc.text)
			if hit != tc.wantHit {
				t.Fatalf("IsQuotaExhaustedError(%q) hit = %v, want %v", tc.text, hit, tc.wantHit)
			}
			if tc.hasDur {
				if dur == nil || *dur != tc.wantDur {
					t.Fatalf("duration = %v, want %v", dur, tc.wantDur)
				}
			} else if dur != nil {
				t.Fatalf("duration = %v, want nil", dur)
			}
		})
	}

	t.Run("MarkAccountCooldown uses future resetAt or falls back to fallback duration", func(t *testing.T) {
		t.Parallel()
		now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
		future := now.Add(20 * time.Minute)
		past := now.Add(-1 * time.Minute)

		acc := domain.Account{Key: "a@example.com"}
		MarkAccountCooldown(&acc, &future, "429", 5*time.Minute, now)
		if acc.Health.Status != domain.HealthCooldown || acc.Health.CooldownUntil == nil || !acc.Health.CooldownUntil.Equal(future) {
			t.Fatalf("Health with future resetAt = %+v", acc.Health)
		}

		MarkAccountCooldown(&acc, &past, "fallback", 7*time.Minute, now)
		if acc.Health.CooldownUntil == nil || !acc.Health.CooldownUntil.Equal(now.Add(7*time.Minute)) {
			t.Fatalf("Health with past resetAt = %+v, want fallback +7m", acc.Health)
		}
	})
}

func TestExcludedCooldownAccountContributesEarliestReset(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	until := now.Add(time.Minute)
	state := domain.StoreState{
		SchemaVersion: domain.CurrentSchemaVersion,
		Policy:        domain.DefaultSelectionPolicy(),
		Accounts: map[domain.AccountKey]domain.Account{
			"a@example.com": makeSelectorAccount("a@example.com", 0,
				domain.AccountHealth{Status: domain.HealthCooldown, CooldownUntil: &until}, nil),
		},
	}

	dec := NewDefaultSelector().Evaluate(state, EvalRequest{
		Now:         now,
		ExcludeKeys: map[domain.AccountKey]bool{"a@example.com": true},
	})
	if dec.Outcome != domain.OutcomeNoneReady {
		t.Fatalf("Outcome = %q, want OutcomeNoneReady", dec.Outcome)
	}
	if dec.EarliestReset == nil || !dec.EarliestReset.Equal(until) {
		t.Fatalf("EarliestReset = %v, want %v", dec.EarliestReset, until)
	}
}

func TestIsQuotaExhaustedExpandedPatternsAndCompoundDurations(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		text    string
		wantHit bool
		wantDur time.Duration
	}{
		{
			name:    "spaced Go duration",
			text:    "RESOURCE_EXHAUSTED: Individual quota reached. Resets in 3h 8m 39s.",
			wantHit: true,
			wantDur: 3*time.Hour + 8*time.Minute + 39*time.Second,
		},
		{
			name:    "compound human duration",
			text:    "Quota exceeded. Try again in 2 hours 15 minutes",
			wantHit: true,
			wantDur: 2*time.Hour + 15*time.Minute,
		},
		{
			name:    "model capacity exhausted",
			text:    "MODEL_CAPACITY_EXHAUSTED: exhausted your capacity for this model",
			wantHit: true,
		},
		{
			name:    "too many requests with retry after",
			text:    "Too Many Requests; Retry-After: 90",
			wantHit: true,
			wantDur: 90 * time.Second,
		},
		{
			name:    "daily limit hit",
			text:    "Daily limit reached on free tier",
			wantHit: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hit, dur := IsQuotaExhaustedError(tc.text)
			if hit != tc.wantHit {
				t.Fatalf("IsQuotaExhaustedError(%q) hit = %v, want %v", tc.text, hit, tc.wantHit)
			}
			if tc.wantDur > 0 {
				if dur == nil || *dur != tc.wantDur {
					t.Fatalf("duration = %v, want %v", dur, tc.wantDur)
				}
			}
		})
	}
}

func TestMarkPoolExhaustedZeroesOnlyTargetPool(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	resetAt := now.Add(2 * time.Hour)
	acc := makeSelectorAccount("a@example.com", 0, domain.AccountHealth{Status: domain.HealthReady}, nil,
		domain.QuotaBucket{GroupID: "g-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.75},
		domain.QuotaBucket{GroupID: "3p-5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 0.80},
	)
	acc.Quota.Models = []domain.ModelQuota{
		{ModelID: "gemini-4-neon-xhigh", RemainingFraction: 0.75},
		{ModelID: "claude-sonnet-5-5", RemainingFraction: 0.80},
	}

	MarkPoolExhausted(&acc, domain.PoolGemini, &resetAt)

	gemRem, gemReset, ok := acc.Quota.PoolRemaining(domain.PoolGemini)
	if !ok || gemRem != 0 || gemReset == nil || !gemReset.Equal(resetAt) {
		t.Fatalf("PoolGemini = (%v, %v, %v), want (0, %v, true)", gemRem, gemReset, ok, resetAt)
	}
	p3Rem, _, ok := acc.Quota.PoolRemaining(domain.Pool3P)
	if !ok || p3Rem != 0.80 {
		t.Fatalf("Pool3P = (%v, %v), want (0.80, true)", p3Rem, ok)
	}
	if acc.Quota.Models[0].RemainingFraction != 0 || acc.Quota.Models[1].RemainingFraction != 0.80 {
		t.Fatalf("unexpected model fractions after MarkPoolExhausted: %+v", acc.Quota.Models)
	}
}

func TestMarkPoolExhausted5hPreservesWeeklyWindow(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	reset5h := now.Add(3*time.Hour + 36*time.Minute)
	resetWk := now.Add(140 * time.Hour)

	acc := domain.Account{
		Key:   "a@example.com",
		Email: "a@example.com",
		Health: domain.AccountHealth{
			Status:        domain.HealthCooldown,
			CooldownUntil: &reset5h,
			UpdatedAt:     now,
		},
		Quota: &domain.QuotaSnapshot{
			FetchedAt: now.Add(-5 * time.Minute),
			Source:    domain.QuotaSourceSummary,
			Tier:      domain.TierPro,
			Buckets: []domain.QuotaBucket{
				{GroupID: "gemini-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.25},
				{GroupID: "gemini-weekly", Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: 0.56, ResetAt: &resetWk},
			},
		},
	}

	MarkPoolExhausted(&acc, domain.PoolGemini, &reset5h)

	if acc.Quota.Buckets[0].RemainingFraction != 0 || acc.Quota.Buckets[0].ResetAt == nil || !acc.Quota.Buckets[0].ResetAt.Equal(reset5h) {
		t.Fatalf("5h bucket = %+v, want remaining 0 with reset %v", acc.Quota.Buckets[0], reset5h)
	}
	if acc.Quota.Buckets[1].RemainingFraction != 0.56 || acc.Quota.Buckets[1].ResetAt == nil || !acc.Quota.Buckets[1].ResetAt.Equal(resetWk) {
		t.Fatalf("weekly bucket unexpectedly clobbered: %+v", acc.Quota.Buckets[1])
	}
	rem, poolReset, ok := acc.Quota.PoolRemaining(domain.PoolGemini)
	if !ok || rem != 0 || poolReset == nil || !poolReset.Equal(reset5h) {
		t.Fatalf("PoolRemaining(PoolGemini) = (%v, %v, %v), want (0, %v, true)", rem, poolReset, ok, reset5h)
	}
}

func TestArgonAndCarbonModelsSelectPoolGemini(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 25, 18, 0, 0, 0, time.UTC)
	sel := NewDefaultSelector()
	state := domain.StoreState{
		SchemaVersion: domain.CurrentSchemaVersion,
		Policy:        domain.DefaultSelectionPolicy(),
		Accounts: map[domain.AccountKey]domain.Account{
			"gem@example.com": makeSelectorAccount("gem@example.com", 0, domain.AccountHealth{Status: domain.HealthReady}, nil,
				domain.QuotaBucket{GroupID: "gemini-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.90},
				domain.QuotaBucket{GroupID: "gemini-weekly", Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: 0.95},
				domain.QuotaBucket{GroupID: "3p-5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 0.10},
				domain.QuotaBucket{GroupID: "3p-weekly", Pool: domain.Pool3P, Window: domain.WindowWeekly, RemainingFraction: 0.10},
			),
			"threep@example.com": makeSelectorAccount("threep@example.com", 0, domain.AccountHealth{Status: domain.HealthReady}, nil,
				domain.QuotaBucket{GroupID: "gemini-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.20},
				domain.QuotaBucket{GroupID: "gemini-weekly", Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: 0.80},
				domain.QuotaBucket{GroupID: "3p-5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 1.00},
				domain.QuotaBucket{GroupID: "3p-weekly", Pool: domain.Pool3P, Window: domain.WindowWeekly, RemainingFraction: 1.00},
			),
		},
	}

	for _, model := range []string{"gemini-4-argon-high", "Argon (High)", "gemini-4-carbon-high", "Carbon (High)"} {
		dec := sel.Evaluate(state, EvalRequest{TargetModel: model, Now: now})
		if dec.Outcome != domain.OutcomeSwitched || dec.ToKey != "gem@example.com" || dec.Pool != domain.PoolGemini {
			t.Fatalf("Evaluate(model=%q) = %+v, want switched to gem@example.com on PoolGemini", model, dec)
		}
	}
}

func TestIsAuthExpiredErrorAndMarkNeedsReauth(t *testing.T) {
	t.Parallel()

	authCases := []struct {
		name string
		text string
		want bool
	}{
		{name: "HTTP 401", text: "HTTP 401: invalid credentials", want: true},
		{name: "401 Unauthorized", text: "401 Unauthorized", want: true},
		{name: "UNAUTHENTICATED", text: "rpc error: code = Unauthenticated desc = invalid token", want: true},
		{name: "invalid_grant", text: "oauth2: cannot fetch token: 400 Bad Request (invalid_grant)", want: true},
		{name: "expired or revoked", text: "Token has been expired or revoked.", want: true},
		{name: "not logged into agy", text: "You are not logged into Antigravity.", want: true},
		{name: "line 401 false positive", text: "syntax error on line 401", want: false},
		{name: "port 4010 false positive", text: "dial tcp 127.0.0.1:4010: connection refused", want: false},
		{name: "ordinary compile error", text: "compile failed", want: false},
	}
	for _, tc := range authCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsAuthExpiredError(tc.text); got != tc.want {
				t.Fatalf("IsAuthExpiredError(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}

	for _, qText := range []string{
		"Account is out of credits",
		"Model token limit reached",
		"Five-hour quota exhausted",
	} {
		if ok, _ := IsQuotaExhaustedError(qText); !ok {
			t.Fatalf("IsQuotaExhaustedError(%q) = false, want true", qText)
		}
	}

	now := time.Date(2026, 12, 2, 8, 45, 0, 0, time.UTC)
	until := now.Add(time.Hour)
	acc := domain.Account{
		Key: "alice@example.com",
		Health: domain.AccountHealth{
			Status:        domain.HealthCooldown,
			Reason:        "old cooldown",
			CooldownUntil: &until,
			UpdatedAt:     now.Add(-time.Minute),
		},
	}
	MarkAccountNeedsReauth(&acc, "token expired", now)
	if acc.Health.Status != domain.HealthNeedsReauth || acc.Health.CooldownUntil != nil || acc.Health.Reason != "token expired" || !acc.Health.UpdatedAt.Equal(now) {
		t.Fatalf("unexpected Health after MarkAccountNeedsReauth: %+v", acc.Health)
	}
}

func TestIsVerificationRequiredErrorAndMarkNeedsVerification(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		text string
		want bool
	}{
		{
			name: "UI verification required with error ID",
			text: "⚠ Verification Required\nError ID: 96a1145b-5363-424a-a1ec-93c983eaac7c-9110",
			want: true,
		},
		{
			name: "transport permission denied verify account",
			text: "transport error (PermissionDenied, HTTP 403): Verify your account to continue.: PERMISSION_DENIED (code 403): Verify your account to continue.",
			want: true,
		},
		{
			name: "RPC VALIDATION_REQUIRED JSON",
			text: `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"reason":"VALIDATION_REQUIRED"}]}}`,
			want: true,
		},
		{
			name: "account ineligible verify account",
			text: "Account ineligible: Your current account is not eligible for Antigravity. Verify your account to continue.",
			want: true,
		},
		{
			name: "uppercase VERIFICATION_REQUIRED",
			text: "VERIFICATION_REQUIRED",
			want: true,
		},
		{
			name: "free tier 403 #3501",
			text: "HTTP 403: #3501 permission denied",
			want: false,
		},
		{
			name: "generic permission denied",
			text: "PERMISSION_DENIED (code 403): permission denied",
			want: false,
		},
		{
			name: "space separated validation required",
			text: "schema validation required for field email",
			want: false,
		},
		{
			name: "signature verification failed",
			text: "compile failed: verification of signature failed",
			want: false,
		},
		{
			name: "quota exhausted 429",
			text: "429 RESOURCE_EXHAUSTED",
			want: false,
		},
		{
			name: "auth expired 401",
			text: "401 UNAUTHENTICATED",
			want: false,
		},
		{
			name: "line number 403",
			text: "syntax error on line 403",
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsVerificationRequiredError(tc.text); got != tc.want {
				t.Fatalf("IsVerificationRequiredError(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}

	now := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	until := now.Add(time.Hour)
	acc := makeSelectorAccount("alice@example.com", 0, domain.AccountHealth{
		Status:        domain.HealthCooldown,
		Reason:        "old cooldown",
		CooldownUntil: &until,
		UpdatedAt:     now.Add(-time.Minute),
	}, nil, domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.87})

	MarkAccountNeedsVerification(&acc, "verification required", now)
	if acc.Health.Status != domain.HealthNeedsVerification || acc.Health.CooldownUntil != nil || acc.Health.Reason != "verification required" || !acc.Health.UpdatedAt.Equal(now) {
		t.Fatalf("unexpected Health after MarkAccountNeedsVerification: %+v", acc.Health)
	}
	if acc.Quota == nil || len(acc.Quota.Buckets) != 1 || acc.Quota.Buckets[0].RemainingFraction != 0.87 {
		t.Fatalf("Quota unexpectedly modified after MarkAccountNeedsVerification: %+v", acc.Quota)
	}

	acc.PoolCooldowns = map[domain.QuotaPool]domain.PoolCooldown{
		domain.PoolGemini: {Reason: "gemini 429", Until: &until, UpdatedAt: now},
	}
	MarkAccountCooldown(&acc, &until, "account-wide 429", 5*time.Minute, now)
	if len(acc.PoolCooldowns) != 0 {
		t.Fatalf("MarkAccountCooldown left stale PoolCooldowns: %+v", acc.PoolCooldowns)
	}
	if eff, _ := acc.EffectiveHealthForPool(domain.Pool3P, now); eff != domain.HealthCooldown {
		t.Fatalf("EffectiveHealthForPool(3p) after account-wide cooldown = %q, want cooldown", eff)
	}
}

func TestClassifySwitchError(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		text        string
		wantTrigger domain.SwitchTrigger
		wantDur     time.Duration
	}{
		{
			name:        "quota with retry duration",
			text:        `429 RESOURCE_EXHAUSTED: retryDelay: "45s"`,
			wantTrigger: domain.SwitchTriggerQuota,
			wantDur:     45 * time.Second,
		},
		{
			name:        "auth expired",
			text:        "UNAUTHENTICATED: invalid_grant",
			wantTrigger: domain.SwitchTriggerAuth,
		},
		{
			name:        "verification required",
			text:        "⚠ Verification Required\nError ID: 96a1145b-5363-424a-a1ec-93c983eaac7c-9110",
			wantTrigger: domain.SwitchTriggerVerification,
		},
		{
			name:        "quota takes precedence over auth and verification",
			text:        "429 RESOURCE_EXHAUSTED UNAUTHENTICATED Verify your account",
			wantTrigger: domain.SwitchTriggerQuota,
		},
		{
			name:        "auth takes precedence over verification",
			text:        "401 Unauthorized Verify your account",
			wantTrigger: domain.SwitchTriggerAuth,
		},
		{
			name:        "ordinary error returns empty trigger",
			text:        "exit status 1: build failed",
			wantTrigger: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, dur := ClassifySwitchError(tc.text)
			if got != tc.wantTrigger {
				t.Fatalf("ClassifySwitchError(%q) trigger = %q, want %q", tc.text, got, tc.wantTrigger)
			}
			if tc.wantDur > 0 {
				if dur == nil || *dur != tc.wantDur {
					t.Fatalf("ClassifySwitchError(%q) dur = %v, want %v", tc.text, dur, tc.wantDur)
				}
			} else if dur != nil {
				t.Fatalf("ClassifySwitchError(%q) dur = %v, want nil", tc.text, dur)
			}
		})
	}
}

func TestQuotaParsingTightenedAndCapacityCooldownDeadline(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 21, 16, 0, 0, 0, time.UTC)

	durCases := []struct {
		name    string
		text    string
		wantHit bool
		wantDur time.Duration
	}{
		{
			name:    "compact days hours minutes",
			text:    "RESOURCE_EXHAUSTED: Individual quota reached. Resets in 2d11h5m.",
			wantHit: true,
			wantDur: 2*24*time.Hour + 11*time.Hour + 5*time.Minute,
		},
		{
			name:    "compact days hours",
			text:    "Weekly limit reached. Resets in 6d23h",
			wantHit: true,
			wantDur: 6*24*time.Hour + 23*time.Hour,
		},
		{
			name:    "spaced days hours minutes",
			text:    "Quota exceeded. Resets in 1d 2h 3m",
			wantHit: true,
			wantDur: 26*time.Hour + 3*time.Minute,
		},
		{
			name:    "RFC3339 resets at",
			text:    "Individual quota reached. Resets at 2026-12-22T03:54:15Z",
			wantHit: true,
			wantDur: 11*time.Hour + 54*time.Minute + 15*time.Second,
		},
		{
			name:    "JSON quotaResetTimeStamp",
			text:    `{"status":"RESOURCE_EXHAUSTED","quotaResetTimeStamp":"2026-12-21T18:30:00Z"}`,
			wantHit: true,
			wantDur: 2*time.Hour + 30*time.Minute,
		},
		{
			name:    "RFC3339 offset without colon",
			text:    "Quota exceeded. Resets at 2026-12-22T01:00:00+0700",
			wantHit: true,
			wantDur: 2 * time.Hour,
		},
		{
			name:    "JSON code 429",
			text:    `{"code": 429, "message": "throttled"}`,
			wantHit: true,
		},
		{
			name:    "JSON status_code 429",
			text:    `{"status_code": 429}`,
			wantHit: true,
		},
		{
			name:    "HTTP/1.1 429",
			text:    "HTTP/1.1 429 Too Many Requests",
			wantHit: true,
		},
		{
			name:    "HTTP/2 429",
			text:    "HTTP/2 429",
			wantHit: true,
		},
		{
			name:    "rejects line 429",
			text:    "syntax error on line 429",
			wantHit: false,
		},
		{
			name:    "rejects panic index 429",
			text:    "panic: index [429] out of range",
			wantHit: false,
		},
		{
			name:    "rejects 429 bytes",
			text:    "read 429 bytes from socket",
			wantHit: false,
		},
		{
			name:    "rejects context window token limit",
			text:    "maximum context length exceeded (context token limit)",
			wantHit: false,
		},
		{
			name:    "rejects bare 5-hour phrase",
			text:    "5-hour meeting reminder",
			wantHit: false,
		},
	}

	for _, tc := range durCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hit, dur := IsQuotaExhaustedErrorAt(tc.text, now)
			if hit != tc.wantHit {
				t.Fatalf("IsQuotaExhaustedErrorAt(%q) hit = %v, want %v", tc.text, hit, tc.wantHit)
			}
			if tc.wantDur > 0 {
				if dur == nil || *dur != tc.wantDur {
					t.Fatalf("IsQuotaExhaustedErrorAt(%q) dur = %v, want %v", tc.text, dur, tc.wantDur)
				}
			} else if dur != nil {
				t.Fatalf("IsQuotaExhaustedErrorAt(%q) dur = %v, want nil", tc.text, dur)
			}
		})
	}

	if !IsCapacityError("MODEL_CAPACITY_EXHAUSTED: exhausted your capacity") {
		t.Fatalf("expected IsCapacityError=true for MODEL_CAPACITY_EXHAUSTED")
	}
	if IsCapacityError("RESOURCE_EXHAUSTED: Individual quota reached") {
		t.Fatalf("expected IsCapacityError=false for personal quota error")
	}

	wkReset := now.Add(6 * 24 * time.Hour)
	healthy := makeSelectorAccount("healthy@example.com", 0, domain.AccountHealth{Status: domain.HealthReady}, nil,
		domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 1.0, ResetAt: ptrTime(now.Add(5 * time.Hour))},
		domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: 0.85, ResetAt: &wkReset},
	)
	if got := ResolveQuotaCooldownDeadline(healthy, domain.PoolGemini, 0.05, nil, true, now); got != nil {
		t.Fatalf("capacity error should return nil deadline, got %v", got)
	}
	if got := ResolveQuotaCooldownDeadline(healthy, domain.PoolGemini, 0.05, nil, false, now); got != nil {
		t.Fatalf("429 without retryDur on healthy quota should return nil deadline, got %v", got)
	}

	lowReset := now.Add(45 * time.Minute)
	depleted := makeSelectorAccount("low@example.com", 0, domain.AccountHealth{Status: domain.HealthReady}, nil,
		domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.01, ResetAt: &lowReset},
	)
	if got := ResolveQuotaCooldownDeadline(depleted, domain.PoolGemini, 0.05, nil, false, now); got == nil || !got.Equal(lowReset) {
		t.Fatalf("depleted quota without retryDur = %v, want %v", got, lowReset)
	}
}

func ptrTime(t time.Time) *time.Time {
	return &t
}

func TestEvaluateModelChainFallback(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 20, 16, 30, 0, 0, time.UTC)
	orch := "gemini-pro-orchestrator-neon"
	claude := "claude-opus-5-5-high"
	chain := []string{orch, claude}
	sel := NewDefaultSelector()

	newThreeAccounts := func() domain.StoreState {
		mk := func(email string, gem, p3 float64) domain.Account {
			return makeSelectorAccount(email, 0, domain.AccountHealth{Status: domain.HealthReady}, nil,
				domain.QuotaBucket{Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: gem},
				domain.QuotaBucket{Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: p3},
			)
		}
		a1 := mk("acc1@example.com", 0.90, 1.00)
		a2 := mk("acc2@example.com", 0.80, 1.00)
		a3 := mk("acc3@example.com", 0.70, 1.00)
		return domain.StoreState{
			ActiveKey: a1.Key,
			Policy:    domain.DefaultSelectionPolicy(),
			Accounts: map[domain.AccountKey]domain.Account{
				a1.Key: a1,
				a2.Key: a2,
				a3.Key: a3,
			},
		}
	}

	t.Run("model_then_account progresses through all 6 stages then reports earliest reset", func(t *testing.T) {
		state := newThreeAccounts()
		curKey := domain.AccountKey("acc1@example.com")
		curModel := orch

		wantSteps := []struct {
			key   domain.AccountKey
			model string
			pool  domain.QuotaPool
		}{
			{"acc1@example.com", claude, domain.Pool3P},
			{"acc2@example.com", orch, domain.PoolGemini},
			{"acc2@example.com", claude, domain.Pool3P},
			{"acc3@example.com", orch, domain.PoolGemini},
			{"acc3@example.com", claude, domain.Pool3P},
		}

		for i, want := range wantSteps {
			acc := state.Accounts[curKey]
			pool := acc.ResolveTargetPool("", curModel)
			resetAt := now.Add(time.Duration(60-i*10) * time.Minute)
			MarkAccountPoolCooldown(&acc, pool, &resetAt, "429", 5*time.Minute, now)
			state.Accounts[curKey] = acc

			dec := sel.Evaluate(state, EvalRequest{
				CurrentKey:    curKey,
				CurrentModel:  curModel,
				ModelChain:    chain,
				FallbackOrder: domain.FallbackModelThenAccount,
				ForceSwitch:   true,
				Now:           now,
			})
			if dec.Outcome != domain.OutcomeSwitched || dec.ToKey != want.key || dec.ToModel != want.model || dec.Pool != want.pool {
				t.Fatalf("step %d: got %+v, want ToKey=%q ToModel=%q Pool=%q", i+1, dec, want.key, want.model, want.pool)
			}
			curKey = dec.ToKey
			curModel = dec.ToModel
		}

		acc3 := state.Accounts[curKey]
		earliest := now.Add(10 * time.Minute)
		MarkAccountPoolCooldown(&acc3, domain.Pool3P, &earliest, "429", 5*time.Minute, now)
		state.Accounts[curKey] = acc3

		finalDec := sel.Evaluate(state, EvalRequest{
			CurrentKey:    curKey,
			CurrentModel:  curModel,
			ModelChain:    chain,
			FallbackOrder: domain.FallbackModelThenAccount,
			ForceSwitch:   true,
			Now:           now,
		})
		if finalDec.Outcome != domain.OutcomeNoneReady || finalDec.EarliestReset == nil || !finalDec.EarliestReset.Equal(earliest) {
			t.Fatalf("final step: got %+v, want OutcomeNoneReady with EarliestReset=%v", finalDec, earliest)
		}
	})

	t.Run("account-wide needs_reauth and needs_verification skip Claude", func(t *testing.T) {
		for _, mark := range []struct {
			name string
			fn   func(*domain.Account, string, time.Time)
		}{
			{"needs_reauth", MarkAccountNeedsReauth},
			{"needs_verification", MarkAccountNeedsVerification},
		} {
			t.Run(mark.name, func(t *testing.T) {
				state := newThreeAccounts()
				a1 := state.Accounts["acc1@example.com"]
				mark.fn(&a1, mark.name, now)
				state.Accounts[a1.Key] = a1

				dec := sel.Evaluate(state, EvalRequest{
					CurrentKey:    a1.Key,
					CurrentModel:  orch,
					ModelChain:    chain,
					FallbackOrder: domain.FallbackModelThenAccount,
					ForceSwitch:   true,
					Now:           now,
				})
				if dec.Outcome != domain.OutcomeSwitched || dec.ToKey != "acc2@example.com" || dec.ToModel != orch {
					t.Fatalf("%s: got %+v, want acc2 with %s", mark.name, dec, orch)
				}
			})
		}
	})

	t.Run("account_then_model exhausts gemini across all accounts before Claude", func(t *testing.T) {
		state := newThreeAccounts()
		a1 := state.Accounts["acc1@example.com"]
		until := now.Add(time.Hour)
		MarkAccountPoolCooldown(&a1, domain.PoolGemini, &until, "429", 5*time.Minute, now)
		state.Accounts[a1.Key] = a1

		dec := sel.Evaluate(state, EvalRequest{
			CurrentKey:    a1.Key,
			CurrentModel:  orch,
			ModelChain:    chain,
			FallbackOrder: domain.FallbackAccountThenModel,
			ForceSwitch:   true,
			Now:           now,
		})
		if dec.Outcome != domain.OutcomeSwitched || dec.ToKey != "acc2@example.com" || dec.ToModel != orch {
			t.Fatalf("got %+v, want acc2 with %s", dec, orch)
		}

		for _, k := range []domain.AccountKey{"acc2@example.com", "acc3@example.com"} {
			acc := state.Accounts[k]
			MarkAccountPoolCooldown(&acc, domain.PoolGemini, &until, "429", 5*time.Minute, now)
			state.Accounts[k] = acc
		}
		dec2 := sel.Evaluate(state, EvalRequest{
			CurrentKey:    "acc3@example.com",
			CurrentModel:  orch,
			ModelChain:    chain,
			FallbackOrder: domain.FallbackAccountThenModel,
			ForceSwitch:   true,
			Now:           now,
		})
		if dec2.Outcome != domain.OutcomeSwitched || dec2.ToModel != claude || dec2.Pool != domain.Pool3P {
			t.Fatalf("got %+v, want fallback to Claude on 3p pool", dec2)
		}
	})

	t.Run("initial selection prefers chain[0] and falls back to chain[1] when all gemini exhausted", func(t *testing.T) {
		state := newThreeAccounts()
		dec := sel.Evaluate(state, EvalRequest{
			ModelChain:    chain,
			FallbackOrder: domain.FallbackModelThenAccount,
			ForceSwitch:   false,
			Now:           now,
		})
		if dec.ToKey != "acc1@example.com" || dec.ToModel != orch {
			t.Fatalf("initial pick = %+v, want acc1 with %s", dec, orch)
		}

		until := now.Add(time.Hour)
		for k, acc := range state.Accounts {
			MarkAccountPoolCooldown(&acc, domain.PoolGemini, &until, "429", 5*time.Minute, now)
			state.Accounts[k] = acc
		}
		dec2 := sel.Evaluate(state, EvalRequest{
			ModelChain:    chain,
			FallbackOrder: domain.FallbackModelThenAccount,
			ForceSwitch:   false,
			Now:           now,
		})
		if dec2.ToModel != claude || dec2.Pool != domain.Pool3P {
			t.Fatalf("fallback initial pick = %+v, want Claude on 3p", dec2)
		}
	})
}
