package hook

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/platform"
	"github.com/tuannt/multi-anti/internal/quota"
	"github.com/tuannt/multi-anti/internal/store"
)

type stubOAuthClient struct {
	refreshFn func(ctx context.Context, creds domain.AccountCredentials, skew time.Duration, now time.Time) (domain.AccountCredentials, bool, error)
}

func (s *stubOAuthClient) Login(context.Context, oauth.LoginOptions) (domain.AccountIdentity, domain.AccountCredentials, error) {
	return domain.AccountIdentity{}, domain.AccountCredentials{}, errors.New("unexpected Login call")
}

func (s *stubOAuthClient) Refresh(ctx context.Context, creds domain.AccountCredentials, skew time.Duration, now time.Time) (domain.AccountCredentials, bool, error) {
	if s.refreshFn != nil {
		return s.refreshFn(ctx, creds, skew, now)
	}
	return creds, false, nil
}

func (s *stubOAuthClient) ImportNativeToken(context.Context, string) (domain.AccountIdentity, domain.AccountCredentials, error) {
	return domain.AccountIdentity{}, domain.AccountCredentials{}, errors.New("unexpected ImportNativeToken call")
}

func setupIsolatedHookEnv(t *testing.T) (platform.Paths, *store.FileStore) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("MULTI_ANTI_HOME", filepath.Join(tmp, "data"))
	t.Setenv("MULTI_ANTI_AGY_HOME", filepath.Join(tmp, "agy-home"))
	t.Setenv("MULTI_ANTI_ACCOUNT", "")
	t.Setenv("MULTI_ANTI_ISOLATED", "")
	t.Setenv("MULTI_ANTI_MANAGED", "")
	t.Setenv("MULTI_ANTI_RUN_ID", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("MULTI_ANTI_REFRESHED_AT", "")
	t.Setenv("MULTI_ANTI_NO_REFRESH", "")

	paths, err := platform.ResolvePaths()
	if err != nil {
		t.Fatalf("ResolvePaths() error = %v", err)
	}
	return paths, store.NewFileStore(paths)
}

func makeHookAccount(email string, rem float64, accessTok, refreshTok string, expiry time.Time) domain.Account {
	return domain.Account{
		Key:   domain.AccountKey(strings.ToLower(email)),
		Email: email,
		Health: domain.AccountHealth{
			Status: domain.HealthReady,
		},
		Creds: domain.AccountCredentials{
			AccessToken:  accessTok,
			RefreshToken: refreshTok,
			TokenType:    "Bearer",
			Expiry:       expiry,
		},
		Quota: &domain.QuotaSnapshot{
			FetchedAt:    expiry.Add(-10 * time.Minute),
			Source:       domain.QuotaSourceSummary,
			EndpointHost: "cloudcode-pa.googleapis.com",
			Tier:         domain.TierPro,
			ProjectID:    "proj-" + email,
			Credits: []domain.CreditInfo{
				{Provider: "GOOGLE_ONE_AI", Remaining: 100},
			},
			Buckets: []domain.QuotaBucket{
				{
					GroupID:           "gemini-5h",
					DisplayName:       "Gemini 5-Hour",
					Pool:              domain.PoolGemini,
					Window:            domain.Window5h,
					RemainingFraction: rem,
				},
			},
		},
		AddedAt: expiry.Add(-24 * time.Hour),
	}
}

func writeNativeToken(t *testing.T, paths platform.Paths, acc domain.Account) {
	t.Helper()
	raw, err := oauth.EncodeAgyTokenFile(acc.Email, acc.Creds)
	if err != nil {
		t.Fatalf("EncodeAgyTokenFile() error = %v", err)
	}
	if err := platform.WriteFileAtomic(paths.NativeAgyTokenPath(), raw, true); err != nil {
		t.Fatalf("WriteFileAtomic(NativeAgyTokenPath) error = %v", err)
	}
}

func TestHandleSessionStart(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

	t.Run("unconfigured store returns empty JSON object", func(t *testing.T) {
		_, st := setupIsolatedHookEnv(t)
		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})

		out, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c1"}`))
		if err != nil {
			t.Fatalf("HandleSessionStart() error = %v", err)
		}
		if strings.TrimSpace(string(out)) != `{}` {
			t.Fatalf("output = %s, want {}", out)
		}
	})

	t.Run("configured store emits systemMessage without metadata and no secrets", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.72, "secret-alice-access", "secret-alice-refresh", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.90, "secret-bob-access", "secret-bob-refresh", now.Add(time.Hour))
		writeNativeToken(t, paths, a)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c1","modelName":"gemini-2.5-pro"}`))
		if err != nil {
			t.Fatalf("HandleSessionStart() error = %v", err)
		}

		var parsed SessionStartOutput
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatalf("json.Unmarshal() error = %v; raw=%s", err, out)
		}
		if len(parsed.InjectSteps) != 1 || parsed.InjectSteps[0].SystemMessage == nil {
			t.Fatalf("unexpected injectSteps: %+v", parsed.InjectSteps)
		}
		sm := parsed.InjectSteps[0].SystemMessage
		if len(sm.Metadata) != 0 || strings.Contains(string(out), `"metadata"`) {
			t.Fatalf("unexpected metadata in session-start output: %s", out)
		}
		if !strings.Contains(sm.SystemMessage, "alice@example.com") || !strings.Contains(sm.SystemMessage, "72%") || !strings.Contains(sm.SystemMessage, "2/2") {
			t.Fatalf("unexpected systemMessage: %q", sm.SystemMessage)
		}
		for _, want := range []string{"```text", "GEMINI 5h/wk", "CLAUDE/GPT 5h/wk", "* alice@example.com", "> bob@example.com"} {
			if !strings.Contains(sm.SystemMessage, want) {
				t.Fatalf("systemMessage missing %q:\n%s", want, sm.SystemMessage)
			}
		}
		if strings.Contains(string(out), "secret-") {
			t.Fatalf("output leaked token secret: %s", out)
		}
	})

	t.Run("malformed stdin degrades gracefully", func(t *testing.T) {
		_, st := setupIsolatedHookEnv(t)
		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleSessionStart(ctx, []byte(`{not-json`))
		if err != nil {
			t.Fatalf("HandleSessionStart() error = %v", err)
		}
		if !json.Valid(out) {
			t.Fatalf("invalid JSON output: %s", out)
		}
	})

	t.Run("syncs fresher native token and records LastUsedAt and ActiveKey", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.60, "old-a", "ref-a", now.Add(5*time.Minute))
		b := makeHookAccount("bob@example.com", 0.90, "old-b", "ref-b", now.Add(5*time.Minute))
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		fresherB := makeHookAccount("bob@example.com", 0.90, "native-fresher-b", "ref-b", now.Add(55*time.Minute))
		writeNativeToken(t, paths, fresherB)

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c-sync"}`))
		if err != nil {
			t.Fatalf("HandleSessionStart() error = %v", err)
		}
		if !strings.Contains(string(out), "bob@example.com") {
			t.Fatalf("expected active bob in session-start output: %s", out)
		}

		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.ActiveKey != b.Key {
			t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, b.Key)
		}
		bobAfter := stAfter.Accounts[b.Key]
		if bobAfter.Creds.AccessToken != "native-fresher-b" {
			t.Fatalf("bob AccessToken = %q, want native-fresher-b", bobAfter.Creds.AccessToken)
		}
		if bobAfter.LastUsedAt == nil || !bobAfter.LastUsedAt.Equal(now) {
			t.Fatalf("bob LastUsedAt = %v, want %v", bobAfter.LastUsedAt, now)
		}
	})

	t.Run("auto-enrolls new native token when SSH_TTY is set", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		t.Setenv("SSH_TTY", "multi-anti")

		carol := makeHookAccount("carol@example.com", 0.75, "tok-carol", "ref-carol", now.Add(time.Hour))
		writeNativeToken(t, paths, carol)

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c-auto-enroll"}`))
		if err != nil {
			t.Fatalf("HandleSessionStart() error = %v", err)
		}
		if !strings.Contains(string(out), "carol@example.com") {
			t.Fatalf("expected enrolled carol in session-start output: %s", out)
		}

		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.ActiveKey != carol.Key {
			t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, carol.Key)
		}
		got, ok := stAfter.Accounts[carol.Key]
		if !ok || got.Creds.AccessToken != "tok-carol" || got.Creds.RefreshToken != "ref-carol" {
			t.Fatalf("unexpected auto-enrolled carol: ok=%v acc=%+v", ok, got)
		}
		if got.LastUsedAt == nil || !got.LastUsedAt.Equal(now) {
			t.Fatalf("carol LastUsedAt = %v, want %v", got.LastUsedAt, now)
		}
	})

	t.Run("includes active reset countdown and cooldown duration", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		resetAt := now.Add(4*time.Hour + 47*time.Minute)
		cooldownUntil := now.Add(15 * time.Minute)
		a := makeHookAccount("alice@example.com", 0.42, "tok-a", "ref-a", now.Add(time.Hour))
		a.Health = domain.AccountHealth{
			Status:        domain.HealthCooldown,
			CooldownUntil: &cooldownUntil,
			Reason:        "rate limited",
			UpdatedAt:     now,
		}
		a.Quota.Buckets[0].ResetAt = &resetAt
		writeNativeToken(t, paths, a)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c-reset","modelName":"gemini-2.5-pro"}`))
		if err != nil {
			t.Fatalf("HandleSessionStart() error = %v", err)
		}

		var parsed SessionStartOutput
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatalf("json.Unmarshal() error = %v; raw=%s", err, out)
		}
		if len(parsed.InjectSteps) != 1 || parsed.InjectSteps[0].SystemMessage == nil {
			t.Fatalf("unexpected injectSteps: %+v", parsed.InjectSteps)
		}
		sm := parsed.InjectSteps[0].SystemMessage
		if len(sm.Metadata) != 0 {
			t.Fatalf("unexpected metadata in session-start output: %+v", sm.Metadata)
		}
		if !strings.Contains(sm.SystemMessage, "cooldown 15m") || !strings.Contains(sm.SystemMessage, "42% remaining, resets in 4h47m") {
			t.Fatalf("unexpected systemMessage with cooldown/reset: %q", sm.SystemMessage)
		}
	})
}

func TestHandleStop(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

	t.Run("quota exhausted in error cools down active account, refreshes and stages next, writes signal", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.50, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.90, "stale-b", "ref-b", now.Add(-time.Minute))
		writeNativeToken(t, paths, a)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		oa := &stubOAuthClient{
			refreshFn: func(_ context.Context, creds domain.AccountCredentials, _ time.Duration, ts time.Time) (domain.AccountCredentials, bool, error) {
				if creds.RefreshToken != "ref-b" {
					return creds, false, errors.New("unexpected refresh token")
				}
				creds.AccessToken = "fresh-tok-b"
				creds.Expiry = ts.Add(time.Hour)
				return creds, true, nil
			},
		}

		h := NewHandler(HandlerConfig{Store: st, OAuth: oa, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-123",
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "ERROR",
			Error:             `429 RESOURCE_EXHAUSTED: retryDelay: "90s"`,
		})

		out, err := h.HandleStop(ctx, stdin)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		var stopOut StopOutput
		if err := json.Unmarshal(out, &stopOut); err != nil {
			t.Fatalf("Unmarshal StopOutput error = %v", err)
		}
		if stopOut.Decision != "allow" || !strings.Contains(stopOut.Reason, "bob@example.com") {
			t.Fatalf("unexpected StopOutput: %+v", stopOut)
		}

		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.NativeBackup == nil || !stAfter.NativeBackup.HadFile {
			t.Fatalf("NativeBackup not captured: %+v", stAfter.NativeBackup)
		}
		if stAfter.ActiveKey != b.Key {
			t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, b.Key)
		}
		aliceAfter := stAfter.Accounts[a.Key]
		if aliceAfter.Health.Status != domain.HealthCooldown || aliceAfter.Health.CooldownUntil == nil || !aliceAfter.Health.CooldownUntil.Equal(now.Add(90*time.Second)) {
			t.Fatalf("alice health = %+v, want cooldown until +90s", aliceAfter.Health)
		}
		if aliceAfter.LastUsedAt == nil || !aliceAfter.LastUsedAt.Equal(now) {
			t.Fatalf("alice LastUsedAt = %v, want %v", aliceAfter.LastUsedAt, now)
		}
		if bobAfter := stAfter.Accounts[b.Key]; bobAfter.LastUsedAt == nil || !bobAfter.LastUsedAt.Equal(now) {
			t.Fatalf("bob LastUsedAt = %v, want %v", bobAfter.LastUsedAt, now)
		}
		if stAfter.LastSwitch == nil || stAfter.LastSwitch.Trigger != "hook_stop" || stAfter.LastSwitch.ToKey != b.Key {
			t.Fatalf("LastSwitch = %+v", stAfter.LastSwitch)
		}

		stagedRaw, err := os.ReadFile(paths.NativeAgyTokenPath())
		if err != nil {
			t.Fatalf("ReadFile(NativeAgyTokenPath) error = %v", err)
		}
		stagedID, stagedCreds, err := oauth.DecodeAgyTokenFile(stagedRaw)
		if err != nil {
			t.Fatalf("DecodeAgyTokenFile() error = %v", err)
		}
		if stagedID.Key != b.Key || stagedCreds.AccessToken != "fresh-tok-b" {
			t.Fatalf("staged token mismatch: id=%+v creds=%+v", stagedID, stagedCreds)
		}

		sig, ok, err := ReadLatestSwitchSignal(paths)
		if err != nil || !ok {
			t.Fatalf("ReadLatestSwitchSignal() = (%+v, %v, %v)", sig, ok, err)
		}
		if sig.ConversationID != "conv-123" || sig.FromKey != a.Key || sig.ToKey != b.Key || sig.Trigger != domain.SwitchTriggerQuota {
			t.Fatalf("latest signal = %+v", sig)
		}
		scopedSig, ok, err := ReadSwitchSignal(paths, "conv-123")
		if err != nil || !ok || scopedSig.ToKey != b.Key {
			t.Fatalf("ReadSwitchSignal() = (%+v, %v, %v)", scopedSig, ok, err)
		}
	})

	t.Run("preserves fresher native token from failing account before overwriting", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.50, "old-a", "ref-a", now.Add(5*time.Minute))
		b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		fresherA := makeHookAccount("alice@example.com", 0.50, "refreshed-by-agy-a", "ref-a", now.Add(55*time.Minute))
		writeNativeToken(t, paths, fresherA)

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-sync",
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "ERROR",
			Error:             "429 RESOURCE_EXHAUSTED",
		})
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}

		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.Accounts[a.Key].Creds.AccessToken != "refreshed-by-agy-a" {
			t.Fatalf("alice fresher token was lost before switch: %+v", stAfter.Accounts[a.Key].Creds)
		}
		if stAfter.ActiveKey != b.Key {
			t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, b.Key)
		}
	})

	t.Run("detects quota exhaustion in last 16KB of transcriptPath", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.40, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.85, "tok-b", "ref-b", now.Add(time.Hour))
		writeNativeToken(t, paths, a)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
		padding := strings.Repeat(`{"type":"STEP","content":"normal log line"}`+"\n", 600)
		tailLine := `{"type":"ERROR","content":"Usage limit reached, resets in 10 minutes"}` + "\n"
		if err := os.WriteFile(transcriptPath, []byte(padding+tailLine), 0o600); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-tail",
			TranscriptPath:    transcriptPath,
			TerminationReason: "ERROR",
		})
		out, err := h.HandleStop(ctx, stdin)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		var stopOut StopOutput
		_ = json.Unmarshal(out, &stopOut)
		if stopOut.Decision != "allow" || !strings.Contains(stopOut.Reason, "bob@example.com") {
			t.Fatalf("unexpected StopOutput: %+v", stopOut)
		}

		stAfter, _ := st.Load(ctx)
		if stAfter.ActiveKey != b.Key {
			t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, b.Key)
		}
		if until := stAfter.Accounts[a.Key].Health.CooldownUntil; until == nil || !until.Equal(now.Add(10*time.Minute)) {
			t.Fatalf("CooldownUntil = %v, want +10m", until)
		}
		if !strings.Contains(stAfter.Accounts[a.Key].Health.Reason, "Usage limit reached") {
			t.Fatalf("cooldown reason should capture tail error, got %q", stAfter.Accounts[a.Key].Health.Reason)
		}
	})

	t.Run("ignores older non-error transcript lines containing quota keywords", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.50, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
		writeNativeToken(t, paths, a)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
		lines := strings.Join([]string{
			`{"type":"GENERIC","status":"DONE","content":"read_file selector.go: RESOURCE_EXHAUSTED 429"}`,
			`{"type":"GENERIC","status":"DONE","content":"normal step"}`,
			`{"type":"GENERIC","status":"ERROR","error":"exit status 1: compile failed"}`,
		}, "\n") + "\n"
		if err := os.WriteFile(transcriptPath, []byte(lines), 0o600); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-false-pos",
			TranscriptPath:    transcriptPath,
			TerminationReason: "ERROR",
			Error:             "exit status 1: compile failed",
		})
		out, err := h.HandleStop(ctx, stdin)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		var stopOut StopOutput
		_ = json.Unmarshal(out, &stopOut)
		if stopOut.Decision != "allow" || stopOut.Reason != "" {
			t.Fatalf("unexpected StopOutput on non-quota error: %+v", stopOut)
		}

		stAfter, _ := st.Load(ctx)
		if stAfter.ActiveKey != a.Key || stAfter.Accounts[a.Key].Health.Status != domain.HealthReady {
			t.Fatalf("account should remain active and ready, got active=%q health=%+v", stAfter.ActiveKey, stAfter.Accounts[a.Key].Health)
		}
	})

	t.Run("non-quota error does not switch or cool down", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.50, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
		writeNativeToken(t, paths, a)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-err",
			TerminationReason: "ERROR",
			Error:             "exit status 1: build failed",
		})
		out, err := h.HandleStop(ctx, stdin)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		var stopOut StopOutput
		_ = json.Unmarshal(out, &stopOut)
		if stopOut.Decision != "allow" || stopOut.Reason != "" {
			t.Fatalf("unexpected StopOutput: %+v", stopOut)
		}

		stAfter, _ := st.Load(ctx)
		if stAfter.ActiveKey != a.Key || stAfter.Accounts[a.Key].Health.Status != domain.HealthReady {
			t.Fatalf("unexpected state change on non-quota error: %+v", stAfter)
		}
	})

	t.Run("already switched idempotency prevents cooling down newly staged account", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.50, "tok-a", "ref-a", now.Add(time.Hour))
		a.Health = domain.AccountHealth{Status: domain.HealthCooldown, CooldownUntil: ptrTime(now.Add(5 * time.Minute))}
		b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
		writeNativeToken(t, paths, b)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-dup",
			TerminationReason: "ERROR",
			Error:             "429 RESOURCE_EXHAUSTED",
		})
		out, err := h.HandleStop(ctx, stdin)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		var stopOut StopOutput
		_ = json.Unmarshal(out, &stopOut)
		if stopOut.Decision != "allow" || !strings.Contains(stopOut.Reason, "already switched") {
			t.Fatalf("unexpected StopOutput: %+v", stopOut)
		}

		stAfter, _ := st.Load(ctx)
		if stAfter.Accounts[b.Key].Health.Status != domain.HealthReady {
			t.Fatalf("bob should remain HealthReady, got %+v", stAfter.Accounts[b.Key].Health)
		}

		t.Setenv("MULTI_ANTI_ACCOUNT", string(a.Key))
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = b.Key
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("second HandleStop() error = %v", err)
		}
		stAfter2, _ := st.Load(ctx)
		if stAfter2.Accounts[b.Key].Health.Status != domain.HealthReady {
			t.Fatalf("bob wrongly cooled down on second Stop hook: %+v", stAfter2.Accounts[b.Key].Health)
		}
	})

	t.Run("revoked next candidate transitions to needs_reauth and falls back to third account", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.30, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.95, "stale-b", "revoked-b", now.Add(-time.Minute))
		c := makeHookAccount("carol@example.com", 0.75, "tok-c", "ref-c", now.Add(time.Hour))
		writeNativeToken(t, paths, a)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			s.Accounts[c.Key] = c
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		oa := &stubOAuthClient{
			refreshFn: func(_ context.Context, creds domain.AccountCredentials, _ time.Duration, _ time.Time) (domain.AccountCredentials, bool, error) {
				if creds.RefreshToken == "revoked-b" {
					return creds, false, oauth.ErrRefreshRevoked
				}
				return creds, false, nil
			},
		}
		h := NewHandler(HandlerConfig{Store: st, OAuth: oa, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-revoked",
			TerminationReason: "ERROR",
			Error:             "429 RESOURCE_EXHAUSTED",
		})
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}

		stAfter, _ := st.Load(ctx)
		if stAfter.Accounts[b.Key].Health.Status != domain.HealthNeedsReauth {
			t.Fatalf("bob health = %+v, want needs_reauth", stAfter.Accounts[b.Key].Health)
		}
		if stAfter.ActiveKey != c.Key {
			t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, c.Key)
		}
	})

	t.Run("stages target with RefreshToken and empty AccessToken when Refresh returns ErrMissingClientID", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.30, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.90, "", "ref-b-only", time.Time{})
		writeNativeToken(t, paths, a)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		oa := &stubOAuthClient{
			refreshFn: func(_ context.Context, creds domain.AccountCredentials, _ time.Duration, _ time.Time) (domain.AccountCredentials, bool, error) {
				return creds, false, oauth.ErrMissingClientID
			},
		}
		h := NewHandler(HandlerConfig{Store: st, OAuth: oa, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-missing-cid",
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "ERROR",
			Error:             `429 RESOURCE_EXHAUSTED: retryDelay: "60s"`,
		})

		out, err := h.HandleStop(ctx, stdin)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		var stopOut StopOutput
		if err := json.Unmarshal(out, &stopOut); err != nil {
			t.Fatalf("Unmarshal StopOutput error = %v", err)
		}
		if stopOut.Decision != "allow" || !strings.Contains(stopOut.Reason, "bob@example.com") {
			t.Fatalf("unexpected StopOutput: %+v", stopOut)
		}

		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.ActiveKey != b.Key {
			t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, b.Key)
		}
		if stAfter.Accounts[b.Key].Health.Status != domain.HealthReady {
			t.Fatalf("bob health = %+v, want HealthReady", stAfter.Accounts[b.Key].Health)
		}

		stagedRaw, err := os.ReadFile(paths.NativeAgyTokenPath())
		if err != nil {
			t.Fatalf("ReadFile(NativeAgyTokenPath) error = %v", err)
		}
		stagedID, stagedCreds, err := oauth.DecodeAgyTokenFile(stagedRaw)
		if err != nil {
			t.Fatalf("DecodeAgyTokenFile() error = %v", err)
		}
		if stagedID.Key != b.Key || stagedCreds.AccessToken != "" || stagedCreds.RefreshToken != "ref-b-only" {
			t.Fatalf("staged token mismatch: id=%+v creds=%+v", stagedID, stagedCreds)
		}
	})
}

func TestHandleStatusLine(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

	t.Run("renders active + next with in-memory stdin overlay without mutating store", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.80, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
		writeNativeToken(t, paths, a)

		initState, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin := `{
			"email": "alice@example.com",
			"plan_tier": "g1-pro-tier",
			"quota": {
				"gemini-5h": {"remaining_fraction": 0.42, "reset_in_seconds": 3600}
			},
			"model": {"id": "gemini-2.5-pro"}
		}`

		line, err := h.HandleStatusLine(ctx, []byte(stdin))
		if err != nil {
			t.Fatalf("HandleStatusLine() error = %v", err)
		}
		if strings.Contains(line, "\r") {
			t.Fatalf("status line must not contain carriage returns, got %q", line)
		}
		lines := strings.Split(line, "\n")
		if len(lines) != 3 {
			t.Fatalf("expected 3 status lines (header + 2 accounts), got %d:\n%s", len(lines), line)
		}
		for _, wantCol := range []string{"multi-anti", "GEMINI 5h/wk", "CLAUDE/GPT 5h/wk", "STATUS"} {
			if !strings.Contains(lines[0], wantCol) {
				t.Fatalf("header missing %q in %q", wantCol, lines[0])
			}
		}
		if strings.Contains(lines[0], "ARGON") {
			t.Fatalf("header unexpectedly contained ARGON: %q", lines[0])
		}
		if !strings.HasPrefix(lines[1], "* alice@example.com") || !strings.Contains(lines[1], "42%(1h)/-") || !strings.HasSuffix(lines[1], "active") {
			t.Fatalf("unexpected row 1: %q", lines[1])
		}
		if !strings.HasPrefix(lines[2], "> bob@example.com") || !strings.Contains(lines[2], "90%/-") || !strings.HasSuffix(lines[2], "next") {
			t.Fatalf("unexpected row 2: %q", lines[2])
		}

		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.Generation != initState.Generation {
			t.Fatalf("HandleStatusLine mutated Generation %d -> %d", initState.Generation, stAfter.Generation)
		}
		aliceQ := stAfter.Accounts[a.Key].Quota
		if aliceQ.Tier != domain.TierPro || aliceQ.EndpointHost != "cloudcode-pa.googleapis.com" || len(aliceQ.Credits) != 1 || aliceQ.ProjectID != "proj-alice@example.com" {
			t.Fatalf("metadata clobbered: %+v", aliceQ)
		}
		if aliceQ.Buckets[0].RemainingFraction != 0.80 {
			t.Fatalf("on-disk bucket remaining = %v, want unchanged 0.80", aliceQ.Buckets[0].RemainingFraction)
		}
	})

	t.Run("degrades gracefully on malformed JSON and empty store", func(t *testing.T) {
		_, st := setupIsolatedHookEnv(t)
		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})

		line, err := h.HandleStatusLine(ctx, []byte(`{bad json`))
		if err != nil {
			t.Fatalf("HandleStatusLine() error = %v", err)
		}
		if line != "[multi-anti: unconfigured]" {
			t.Fatalf("line = %q, want [multi-anti: unconfigured]", line)
		}
	})

	t.Run("handles account with nil quota without panicking", func(t *testing.T) {
		_, st := setupIsolatedHookEnv(t)
		a := domain.Account{
			Key:    "alice@example.com",
			Email:  "alice@example.com",
			Health: domain.AccountHealth{Status: domain.HealthReady},
		}
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		line, err := h.HandleStatusLine(ctx, []byte(`{"email":"alice@example.com"}`))
		if err != nil {
			t.Fatalf("HandleStatusLine() error = %v", err)
		}
		if line != "[multi-anti: alice@example.com]" {
			t.Fatalf("line = %q", line)
		}
	})

	t.Run("renders compact multi-line table with all accounts and full pool quotas", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		reset3P := now.Add(158*time.Hour + 13*time.Minute)
		resetCarol5h := now.Add(3*time.Hour + 36*time.Minute)
		resetCarol3P := now.Add(157*time.Hour + 2*time.Minute)

		a := domain.Account{
			Key:    "alice@example.com",
			Email:  "alice@example.com",
			Health: domain.AccountHealth{Status: domain.HealthReady},
			Creds:  domain.AccountCredentials{RefreshToken: "ref-a", Expiry: now.Add(time.Hour)},
			Quota: &domain.QuotaSnapshot{
				FetchedAt: now,
				Source:    domain.QuotaSourceSummary,
				Tier:      domain.TierPro,
				Buckets: []domain.QuotaBucket{
					{GroupID: "gemini-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.199},
					{GroupID: "gemini-weekly", Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: 0.6155},
					{GroupID: "3p-weekly", Pool: domain.Pool3P, Window: domain.WindowWeekly, RemainingFraction: 0, ResetAt: &reset3P},
				},
			},
		}
		b := domain.Account{
			Key:    "bob@example.com",
			Email:  "bob@example.com",
			Health: domain.AccountHealth{Status: domain.HealthReady},
			Creds:  domain.AccountCredentials{RefreshToken: "ref-b", Expiry: now.Add(time.Hour)},
			Quota: &domain.QuotaSnapshot{
				FetchedAt: now,
				Source:    domain.QuotaSourceSummary,
				Tier:      domain.TierPro,
				Buckets: []domain.QuotaBucket{
					{GroupID: "gemini-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 1},
					{GroupID: "gemini-weekly", Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: 0.4181},
					{GroupID: "3p-5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 1},
					{GroupID: "3p-weekly", Pool: domain.Pool3P, Window: domain.WindowWeekly, RemainingFraction: 0.4922},
				},
			},
		}
		c := domain.Account{
			Key:   "carol@example.com",
			Email: "carol@example.com",
			Health: domain.AccountHealth{
				Status:        domain.HealthCooldown,
				CooldownUntil: &resetCarol5h,
			},
			Creds: domain.AccountCredentials{RefreshToken: "ref-c", Expiry: now.Add(time.Hour)},
			Quota: &domain.QuotaSnapshot{
				FetchedAt: now,
				Source:    domain.QuotaSourceSummary,
				Tier:      domain.TierPro,
				Buckets: []domain.QuotaBucket{
					{GroupID: "gemini-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0, ResetAt: &resetCarol5h},
					{GroupID: "gemini-weekly", Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: 0.5557},
					{GroupID: "3p-weekly", Pool: domain.Pool3P, Window: domain.WindowWeekly, RemainingFraction: 0, ResetAt: &resetCarol3P},
				},
			},
		}
		d := domain.Account{
			Key:    "dave@example.com",
			Email:  "dave@example.com",
			Health: domain.AccountHealth{Status: domain.HealthDisabled},
			Creds:  domain.AccountCredentials{RefreshToken: "ref-d", Expiry: now.Add(time.Hour)},
		}
		writeNativeToken(t, paths, a)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			s.Accounts[c.Key] = c
			s.Accounts[d.Key] = d
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleStatusLine(ctx, []byte(`{"email":"alice@example.com"}`))
		if err != nil {
			t.Fatalf("HandleStatusLine() error = %v", err)
		}
		lines := strings.Split(out, "\n")
		if len(lines) != 5 {
			t.Fatalf("expected 5 lines (header + 4 accounts), got %d:\n%s", len(lines), out)
		}
		for i, ln := range lines {
			if len(ln) >= 100 {
				t.Fatalf("line %d too wide (%d chars >= 100): %q", i, len(ln), ln)
			}
		}
		for _, wantCol := range []string{"multi-anti", "GEMINI 5h/wk", "CLAUDE/GPT 5h/wk", "STATUS"} {
			if !strings.Contains(lines[0], wantCol) {
				t.Fatalf("header missing %q in %q", wantCol, lines[0])
			}
		}
		if strings.Contains(lines[0], "ARGON") {
			t.Fatalf("header unexpectedly contained ARGON: %q", lines[0])
		}
		if !strings.HasPrefix(lines[1], "* alice@example.com") || !strings.Contains(lines[1], "20%/62%") || !strings.Contains(lines[1], "-/0%(6d14h)") || !strings.HasSuffix(lines[1], "active") {
			t.Fatalf("unexpected active row: %q", lines[1])
		}
		if !strings.HasPrefix(lines[2], "> bob@example.com") || !strings.Contains(lines[2], "100%/42%") || !strings.Contains(lines[2], "100%/49%") || !strings.HasSuffix(lines[2], "next") {
			t.Fatalf("unexpected next row: %q", lines[2])
		}
		if !strings.HasPrefix(lines[3], "  carol@example.com") || !strings.Contains(lines[3], "0%(3h36m)/56%") || !strings.Contains(lines[3], "-/0%(6d13h)") || !strings.HasSuffix(lines[3], "cooldown 3h36m") {
			t.Fatalf("unexpected cooldown row: %q", lines[3])
		}
		if !strings.HasPrefix(lines[4], "  dave@example.com") || !strings.Contains(lines[4], "  -  ") || !strings.HasSuffix(lines[4], "disabled") {
			t.Fatalf("unexpected disabled row: %q", lines[4])
		}
	})

	t.Run("windowless statusline key preserves distinct 5h and weekly buckets", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		reset5h := now.Add(4 * time.Hour)
		resetWk := now.Add(140 * time.Hour)

		a := domain.Account{
			Key:    "alice@example.com",
			Email:  "alice@example.com",
			Health: domain.AccountHealth{Status: domain.HealthReady},
			Creds:  domain.AccountCredentials{RefreshToken: "ref-a", Expiry: now.Add(time.Hour)},
			Quota: &domain.QuotaSnapshot{
				FetchedAt: now,
				Source:    domain.QuotaSourceSummary,
				Tier:      domain.TierPro,
				Buckets: []domain.QuotaBucket{
					{GroupID: "gemini-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.20, ResetAt: &reset5h},
					{GroupID: "gemini-weekly", Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: 0.80, ResetAt: &resetWk},
				},
			},
		}
		writeNativeToken(t, paths, a)

		initState, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleStatusLine(ctx, []byte(`{"email":"alice@example.com","quota":{"gemini":{"remaining_fraction":0.65,"reset_in_seconds":504000}}}`))
		if err != nil {
			t.Fatalf("HandleStatusLine(matching reset) error = %v", err)
		}
		lines := strings.Split(out, "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[1], "* alice@example.com") || !strings.Contains(lines[1], "20%(4h)/65%(5d20h)") {
			t.Fatalf("unexpected status table after matching reset:\n%s", out)
		}
		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.Generation != initState.Generation {
			t.Fatalf("HandleStatusLine bumped Generation %d -> %d", initState.Generation, stAfter.Generation)
		}
		buckets := stAfter.Accounts[a.Key].Quota.Buckets
		if buckets[0].RemainingFraction != 0.20 || buckets[1].RemainingFraction != 0.80 {
			t.Fatalf("on-disk buckets mutated after matching reset: %+v", buckets)
		}

		out, err = h.HandleStatusLine(ctx, []byte(`{"email":"alice@example.com","quota":{"gemini":{"remaining_fraction":0.10}}}`))
		if err != nil {
			t.Fatalf("HandleStatusLine(no reset) error = %v", err)
		}
		lines = strings.Split(out, "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[1], "* alice@example.com") || !strings.Contains(lines[1], "20%(4h)/80%(5d20h)") {
			t.Fatalf("unexpected status table after windowless key without reset:\n%s", out)
		}
		stAfter2, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter2.Generation != initState.Generation {
			t.Fatalf("HandleStatusLine(no reset) bumped Generation %d -> %d", initState.Generation, stAfter2.Generation)
		}
		buckets2 := stAfter2.Accounts[a.Key].Quota.Buckets
		if buckets2[0].RemainingFraction != 0.20 || buckets2[1].RemainingFraction != 0.80 {
			t.Fatalf("windowless key clobbered buckets: %+v", buckets2)
		}
	})

	t.Run("renders models-only fallback and store-less multi-bucket input", func(t *testing.T) {
		nilStoreHandler := NewHandler(HandlerConfig{Now: func() time.Time { return now }})
		out, err := nilStoreHandler.HandleStatusLine(ctx, []byte(`{"email":"guest@example.com","quota":{"gemini-5h":{"remaining_fraction":0.42},"gemini-weekly":{"remaining_fraction":0.80},"3p-weekly":{"remaining_fraction":0.50}}}`))
		if err != nil {
			t.Fatalf("HandleStatusLine(nil store) error = %v", err)
		}
		lines := strings.Split(out, "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[1], "* guest@example.com") || !strings.Contains(lines[1], "42%/80%") || !strings.Contains(lines[1], "-/50%") || strings.Contains(lines[0], "ARGON") || !strings.HasSuffix(lines[1], "active") {
			t.Fatalf("unexpected nil-store status table:\n%s", out)
		}

		_, st := setupIsolatedHookEnv(t)
		a := domain.Account{
			Key:    "alice@example.com",
			Email:  "alice@example.com",
			Health: domain.AccountHealth{Status: domain.HealthReady},
			Quota: &domain.QuotaSnapshot{
				FetchedAt: now,
				Source:    domain.QuotaSourceModels,
				Tier:      domain.TierPro,
				Models: []domain.ModelQuota{
					{ModelID: "gemini-2.5-pro", RemainingFraction: 0.75},
					{ModelID: "claude-sonnet-4-5", RemainingFraction: 0.40},
				},
			},
		}
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err = h.HandleStatusLine(ctx, []byte(`{"email":"alice@example.com"}`))
		if err != nil {
			t.Fatalf("HandleStatusLine(models-only) error = %v", err)
		}
		lines = strings.Split(out, "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[1], "* alice@example.com") || !strings.Contains(lines[1], "75%") || !strings.Contains(lines[1], "40%") || strings.Contains(lines[0], "ARGON") || !strings.HasSuffix(lines[1], "active") {
			t.Fatalf("unexpected models-only status table:\n%s", out)
		}
	})

	t.Run("hides statusline when agy sends signed-out JSON payload", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.80, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
		writeNativeToken(t, paths, a)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		signedOutPayloads := []string{
			`{}`,
			`{"email":""}`,
			`{"agent_state":"idle","model":{"id":"gemini-4-neon"}}`,
			`{"email":"","plan_tier":"","quota":{}}`,
			`{"email":"","quota":{"gemini-5h":{}}}`,
		}

		for _, payload := range signedOutPayloads {
			line, err := h.HandleStatusLine(ctx, []byte(payload))
			if err != nil {
				t.Fatalf("HandleStatusLine(%s) with native token error = %v", payload, err)
			}
			if line != "" {
				t.Fatalf("HandleStatusLine(%s) with native token = %q, want empty", payload, line)
			}
		}

		if err := os.Remove(paths.NativeAgyTokenPath()); err != nil {
			t.Fatal(err)
		}
		for _, payload := range signedOutPayloads {
			line, err := h.HandleStatusLine(ctx, []byte(payload))
			if err != nil {
				t.Fatalf("HandleStatusLine(%s) without native token error = %v", payload, err)
			}
			if line != "" {
				t.Fatalf("HandleStatusLine(%s) without native token = %q, want empty", payload, line)
			}
		}

		preview, err := h.HandleStatusLine(ctx, nil)
		if err != nil {
			t.Fatalf("HandleStatusLine(empty) error = %v", err)
		}
		if !strings.Contains(preview, "alice@example.com") || !strings.Contains(preview, "bob@example.com") {
			t.Fatalf("expected managed preview on empty stdin, got:\n%s", preview)
		}

		signedIn, err := h.HandleStatusLine(ctx, []byte(`{"email":"alice@example.com"}`))
		if err != nil {
			t.Fatalf("HandleStatusLine(signed-in) error = %v", err)
		}
		if !strings.Contains(signedIn, "alice@example.com") || !strings.Contains(signedIn, "bob@example.com") {
			t.Fatalf("expected status table for signed-in payload, got:\n%s", signedIn)
		}

		_, emptyStore := setupIsolatedHookEnv(t)
		emptyHandler := NewHandler(HandlerConfig{Store: emptyStore, Now: func() time.Time { return now }})
		for _, payload := range []string{`{}`, `{"email":""}`} {
			line, err := emptyHandler.HandleStatusLine(ctx, []byte(payload))
			if err != nil {
				t.Fatalf("empty store HandleStatusLine(%s) error = %v", payload, err)
			}
			if line != "" {
				t.Fatalf("empty store HandleStatusLine(%s) = %q, want empty", payload, line)
			}
		}
	})

	t.Run("overlays transient email in memory without mutating state on login or logout", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		carol := makeHookAccount("carol@example.com", 0.88, "tok-carol", "ref-carol", now.Add(time.Hour))
		writeNativeToken(t, paths, carol)

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleStatusLine(ctx, []byte(`{"email":"carol@example.com","plan_tier":"g1-pro-tier","quota":{"gemini-5h":{"remaining_fraction":0.88}}}`))
		if err != nil {
			t.Fatalf("HandleStatusLine(/login) error = %v", err)
		}
		if !strings.Contains(out, "* carol@example.com") || !strings.Contains(out, "88%/-") {
			t.Fatalf("unexpected statusline for transient login overlay:\n%s", out)
		}

		stEmpty, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stEmpty.Generation != 0 || stEmpty.ActiveKey != "" || len(stEmpty.Accounts) != 0 {
			t.Fatalf("HandleStatusLine mutated empty store: %+v", stEmpty)
		}

		alice := makeHookAccount("alice@example.com", 0.70, "tok-alice", "ref-alice", now.Add(time.Hour))
		initState, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = alice.Key
			s.Accounts[alice.Key] = alice
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		outOverlay, err := h.HandleStatusLine(ctx, []byte(`{"email":"carol@example.com","plan_tier":"g1-pro-tier","quota":{"gemini-5h":{"remaining_fraction":0.88}}}`))
		if err != nil {
			t.Fatalf("HandleStatusLine(overlay) error = %v", err)
		}
		if !strings.Contains(outOverlay, "* carol@example.com") || !strings.Contains(outOverlay, "88%/-") || !strings.Contains(outOverlay, "alice@example.com") {
			t.Fatalf("unexpected overlay output:\n%s", outOverlay)
		}

		stAfterOverlay, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfterOverlay.Generation != initState.Generation || stAfterOverlay.ActiveKey != alice.Key {
			t.Fatalf("HandleStatusLine mutated store: gen=%d->%d active=%q", initState.Generation, stAfterOverlay.Generation, stAfterOverlay.ActiveKey)
		}
		if _, added := stAfterOverlay.Accounts[carol.Key]; added {
			t.Fatalf("transient overlay persisted carol into store")
		}

		t.Setenv("SSH_TTY", "multi-anti")
		if err := os.Remove(paths.NativeAgyTokenPath()); err != nil {
			t.Fatal(err)
		}
		outLogout, err := h.HandleStatusLine(ctx, []byte(`{}`))
		if err != nil || outLogout != "" {
			t.Fatalf("signed-out payload got out=%q err=%v, want empty", outLogout, err)
		}
		stLogout, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stLogout.Generation != initState.Generation || stLogout.ActiveKey != alice.Key {
			t.Fatalf("signed-out HandleStatusLine mutated store: gen=%d->%d active=%q", initState.Generation, stLogout.Generation, stLogout.ActiveKey)
		}
	})

	t.Run("keeps every line under 100 chars with long emails, all active resets, and active cooldown", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		resetGem5h := now.Add(1*time.Hour + 52*time.Minute)
		resetGemWk := now.Add(6*24*time.Hour + 20*time.Hour + 10*time.Minute)
		reset3P5h := now.Add(3*time.Hour + 15*time.Minute)
		reset3PWk := now.Add(5*24*time.Hour + 12*time.Hour)
		cooldownUntil := now.Add(3*time.Hour + 36*time.Minute)

		longActive := domain.Account{
			Key:   "very.long.developer.account.name+active@example.com",
			Email: "very.long.developer.account.name+active@example.com",
			Health: domain.AccountHealth{
				Status:        domain.HealthCooldown,
				CooldownUntil: &cooldownUntil,
				UpdatedAt:     now,
			},
			Creds: domain.AccountCredentials{RefreshToken: "ref-a", Expiry: now.Add(time.Hour)},
			Quota: &domain.QuotaSnapshot{
				FetchedAt: now,
				Source:    domain.QuotaSourceSummary,
				Tier:      domain.TierPro,
				Buckets: []domain.QuotaBucket{
					{GroupID: "gemini-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.83, ResetAt: &resetGem5h},
					{GroupID: "gemini-wk", Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: 0.94, ResetAt: &resetGemWk},
					{GroupID: "3p-5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 0.50, ResetAt: &reset3P5h},
					{GroupID: "3p-wk", Pool: domain.Pool3P, Window: domain.WindowWeekly, RemainingFraction: 0.75, ResetAt: &reset3PWk},
				},
			},
		}
		longStandby := domain.Account{
			Key:    "another.extremely.long.developer.email+standby@example.com",
			Email:  "another.extremely.long.developer.email+standby@example.com",
			Health: domain.AccountHealth{Status: domain.HealthReady, UpdatedAt: now},
			Creds:  domain.AccountCredentials{RefreshToken: "ref-b", Expiry: now.Add(time.Hour)},
			Quota: &domain.QuotaSnapshot{
				FetchedAt: now,
				Source:    domain.QuotaSourceSummary,
				Tier:      domain.TierPro,
				Buckets: []domain.QuotaBucket{
					{GroupID: "gemini-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.90, ResetAt: &resetGem5h},
					{GroupID: "gemini-wk", Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: 0.95, ResetAt: &resetGemWk},
					{GroupID: "3p-5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 0.88, ResetAt: &reset3P5h},
					{GroupID: "3p-wk", Pool: domain.Pool3P, Window: domain.WindowWeekly, RemainingFraction: 0.92, ResetAt: &reset3PWk},
				},
			},
		}
		writeNativeToken(t, paths, longActive)

		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = longActive.Key
			s.Accounts[longActive.Key] = longActive
			s.Accounts[longStandby.Key] = longStandby
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleStatusLine(ctx, []byte(`{"email":"very.long.developer.account.name+active@example.com"}`))
		if err != nil {
			t.Fatalf("HandleStatusLine() error = %v", err)
		}
		lines := strings.Split(out, "\n")
		if len(lines) != 3 {
			t.Fatalf("expected 3 lines, got %d:\n%s", len(lines), out)
		}
		for i, ln := range lines {
			if len(ln) >= 100 {
				t.Fatalf("line %d too wide (%d chars >= 100): %q", i, len(ln), ln)
			}
		}
		if !strings.Contains(lines[1], "83%(1h52m)/94%(6d20h)") ||
			!strings.Contains(lines[1], "50%(3h15m)/75%(5d12h)") ||
			!strings.HasSuffix(lines[1], "active (cooldown 3h36m)") {
			t.Fatalf("unexpected active cooldown row: %q", lines[1])
		}
	})
}

func TestInstallerPluginAndStatusLine(t *testing.T) {
	ctx := context.Background()

	t.Run("installs plugin, quotes binary command, enables disabled config entry, and uninstalls cleanly", func(t *testing.T) {
		paths, _ := setupIsolatedHookEnv(t)
		cfgPath := filepath.Join(paths.NativeGeminiConfigDir(), "config.json")
		initialCfg := `{
  "theme": "solarized",
  "plugins": {
    "other-plugin": {"enabled": false},
    "multi-anti": {"enabled": false, "pinned": true}
  }
}`
		if err := platform.WriteFileAtomic(cfgPath, []byte(initialCfg), false); err != nil {
			t.Fatal(err)
		}

		binWithSpace := filepath.Join(t.TempDir(), "my bin", "multi-anti")
		if err := InstallPlugin(ctx, paths, InstallOptions{BinaryCommand: binWithSpace}); err != nil {
			t.Fatalf("InstallPlugin() error = %v", err)
		}

		st, err := InspectPlugin(paths)
		if err != nil {
			t.Fatalf("InspectPlugin() error = %v", err)
		}
		if !st.Installed || st.DisabledInConfig {
			t.Fatalf("unexpected PluginStatus: %+v", st)
		}

		hooksRaw, err := os.ReadFile(filepath.Join(paths.NativePluginDir(), "hooks.json"))
		if err != nil {
			t.Fatal(err)
		}
		var hooksDoc map[string]hookPluginSpec
		if err := json.Unmarshal(hooksRaw, &hooksDoc); err != nil {
			t.Fatalf("parse hooks.json error = %v\nraw=%s", err, hooksRaw)
		}
		spec, ok := hooksDoc[pluginName]
		if !ok || !spec.Enabled {
			t.Fatalf("unexpected multi-anti hook spec: %+v (ok=%v)", spec, ok)
		}
		wantStart := quoteCommand(binWithSpace, "hook session-start")
		wantStop := quoteCommand(binWithSpace, "hook stop")
		if len(spec.SessionStart) != 1 || spec.SessionStart[0].Command != wantStart {
			t.Fatalf("SessionStart = %+v, want command %q", spec.SessionStart, wantStart)
		}
		if len(spec.Stop) != 1 || spec.Stop[0].Command != wantStop {
			t.Fatalf("Stop = %+v, want command %q", spec.Stop, wantStop)
		}

		cfgRaw, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg["theme"] != "solarized" {
			t.Fatalf("unrelated theme key lost: %v", cfg)
		}
		plugins := cfg["plugins"].(map[string]any)
		if plugins["other-plugin"].(map[string]any)["enabled"] != false {
			t.Fatalf("other-plugin modified: %v", plugins)
		}
		ma := plugins["multi-anti"].(map[string]any)
		if ma["enabled"] != true || ma["pinned"] != true {
			t.Fatalf("multi-anti entry unexpected: %v", ma)
		}

		if agyBin, lookErr := exec.LookPath("agy"); lookErr == nil {
			cmd := exec.Command(agyBin, "plugin", "validate", "--strict", "--json", paths.NativePluginDir())
			out, valErr := cmd.CombinedOutput()
			if valErr != nil {
				t.Fatalf("agy plugin validate --strict --json failed: %v\noutput: %s", valErr, out)
			}
			var report struct {
				Findings []any `json:"findings"`
			}
			if err := json.Unmarshal(out, &report); err != nil {
				t.Fatalf("parse agy validate output error = %v\nraw=%s", err, out)
			}
			if len(report.Findings) != 0 {
				t.Fatalf("expected 0 findings from agy validate, got %s", out)
			}
		}

		if err := UninstallPlugin(paths); err != nil {
			t.Fatalf("UninstallPlugin() error = %v", err)
		}
		if _, err := os.Stat(paths.NativePluginDir()); !os.IsNotExist(err) {
			t.Fatalf("plugin dir still exists after uninstall")
		}
	})

	t.Run("installs and restores prior statusLine while preserving unrelated settings", func(t *testing.T) {
		paths, _ := setupIsolatedHookEnv(t)
		initialSettings := `{
  "model": "gemini-2.5-pro",
  "statusLine": {
    "type": "command",
    "command": "custom-statusline --json",
    "stack_with_default": false
  }
}`
		if err := platform.WriteFileAtomic(paths.NativeAgySettingsPath(), []byte(initialSettings), false); err != nil {
			t.Fatal(err)
		}

		if err := InstallStatusLine(paths, "/opt/bin/multi-anti"); err != nil {
			t.Fatalf("InstallStatusLine() error = %v", err)
		}
		if err := InstallStatusLine(paths, "/opt/bin/multi-anti"); err != nil {
			t.Fatalf("second InstallStatusLine() error = %v", err)
		}

		st, err := InspectPlugin(paths)
		if err != nil {
			t.Fatal(err)
		}
		wantCmd := statusLineCommandForOS(runtime.GOOS, "/opt/bin/multi-anti", paths.StatusLineCacheFile())
		if !st.StatusLineEnabled || st.StatusLineCommand != wantCmd {
			t.Fatalf("unexpected statusLine status: %+v (want %q)", st, wantCmd)
		}

		if err := UninstallStatusLine(paths); err != nil {
			t.Fatalf("UninstallStatusLine() error = %v", err)
		}

		restoredRaw, err := os.ReadFile(paths.NativeAgySettingsPath())
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(restoredRaw, &doc); err != nil {
			t.Fatal(err)
		}
		if doc["model"] != "gemini-2.5-pro" {
			t.Fatalf("unrelated setting lost: %v", doc)
		}
		sl := doc["statusLine"].(map[string]any)
		if sl["command"] != "custom-statusline --json" || sl["stack_with_default"] != false {
			t.Fatalf("original statusLine not restored: %v", sl)
		}
	})

	t.Run("quotes commands safely for both Unix and Windows", func(t *testing.T) {
		if got := quoteCommandForOS("linux", "/tmp/my dir/multi-anti", "hook stop"); got != "'/tmp/my dir/multi-anti' hook stop" {
			t.Fatalf("linux quote = %q", got)
		}
		if got := quoteCommandForOS("windows", `C:\Program Files\multi-anti.exe`, "statusline"); got != `"C:\Program Files\multi-anti.exe" statusline` {
			t.Fatalf("windows quote = %q", got)
		}
		winQuoted := quoteCommandForOS("windows", `C:\Users\runner\my bin\multi-anti.exe`, "hook stop")
		if winQuoted != `"C:\Users\runner\my bin\multi-anti.exe" hook stop` {
			t.Fatalf("windows quote with backslash/space = %q", winQuoted)
		}
		rawHandler, err := json.Marshal(hookCommandHandler{Type: "command", Command: winQuoted, Timeout: 15})
		if err != nil {
			t.Fatalf("marshal hookCommandHandler error = %v", err)
		}
		var decodedHandler hookCommandHandler
		if err := json.Unmarshal(rawHandler, &decodedHandler); err != nil {
			t.Fatalf("unmarshal hookCommandHandler error = %v", err)
		}
		if decodedHandler.Command != winQuoted {
			t.Fatalf("decoded JSON command = %q, want %q", decodedHandler.Command, winQuoted)
		}
		if got := statusLineCommandForOS("linux", "/opt/bin/multi-anti", "/tmp/multi-anti-statusline.txt"); got != "/opt/bin/multi-anti statusline" {
			t.Fatalf("linux statusLine command = %q", got)
		}
		winStatusCmd := statusLineCommandForOS("windows", `C:\bin\multi-anti.exe`, `C:\Users\runner\AppData\Local\multi-anti\multi-anti-statusline.txt`)
		wantWinStatusCmd := `if exist C:\Users\runner\AppData\Local\multi-anti\multi-anti-statusline.txt type C:\Users\runner\AppData\Local\multi-anti\multi-anti-statusline.txt`
		if winStatusCmd != wantWinStatusCmd {
			t.Fatalf("windows statusLine command = %q, want %q", winStatusCmd, wantWinStatusCmd)
		}
		if strings.Contains(winStatusCmd, `"`) {
			t.Fatalf("windows statusLine command unexpectedly contained double quotes: %q", winStatusCmd)
		}
		rawCfg, err := json.Marshal(statusLineConfig{Type: "command", Command: winStatusCmd, StackWithDefault: true})
		if err != nil {
			t.Fatalf("marshal statusLineConfig error = %v", err)
		}
		if !isMultiAntiStatusLine(rawCfg) {
			t.Fatalf("expected isMultiAntiStatusLine=true for %s", rawCfg)
		}

		spacedCmd := statusLineCommandForOS("windows", `C:\bin\multi-anti.exe`, `C:\Users\John Doe\AppData\Local\multi-anti\multi-anti-statusline.txt`)
		wantSpacedCmd := `cd /d C:\Users\John Doe\AppData\Local\multi-anti 2>nul && (if exist multi-anti-statusline.txt type multi-anti-statusline.txt) || exit /b 0`
		if spacedCmd != wantSpacedCmd {
			t.Fatalf("windows spaced statusLine command = %q, want %q", spacedCmd, wantSpacedCmd)
		}
		if strings.Contains(spacedCmd, `"`) {
			t.Fatalf("windows spaced statusLine command unexpectedly contained double quotes: %q", spacedCmd)
		}
		spacedCfg, err := json.Marshal(statusLineConfig{Type: "command", Command: spacedCmd, StackWithDefault: true})
		if err != nil {
			t.Fatalf("marshal spaced statusLineConfig error = %v", err)
		}
		if !isMultiAntiStatusLine(spacedCfg) {
			t.Fatalf("expected isMultiAntiStatusLine=true for %s", spacedCfg)
		}
	})
}

func ptrTime(t time.Time) *time.Time {
	return &t
}

func TestHandleStopResolvesSubagentRootConversationAndWritesRunSignal(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 25, 16, 40, 8, 0, time.UTC)
	paths, st := setupIsolatedHookEnv(t)

	exhaustedAcc := makeHookAccount("tuantranxinchao2000@gmail.com", 0.50, "tok-2000", "ref-2000", now.Add(time.Hour))
	nextAcc := makeHookAccount("tuannt.bkset@gmail.com", 0.90, "tok-bkset", "ref-bkset", now.Add(time.Hour))
	writeNativeToken(t, paths, exhaustedAcc)

	if _, err := st.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = exhaustedAcc.Key
		s.Accounts[exhaustedAcc.Key] = exhaustedAcc
		s.Accounts[nextAcc.Key] = nextAcc
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	brainDir := filepath.Join(t.TempDir(), "brain")
	rootID := "ceb19e39-6c65-41c8-8dfb-61ad2951a142"
	subID := "3e8d6efd-bfe5-4c68-84d1-3ce86641122d"

	rootTranscript := filepath.Join(brainDir, rootID, ".system_generated", "logs", "transcript.jsonl")
	subTranscript := filepath.Join(brainDir, subID, ".system_generated", "logs", "transcript.jsonl")
	if err := os.MkdirAll(filepath.Dir(rootTranscript), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(subTranscript), 0o700); err != nil {
		t.Fatal(err)
	}
	rootStep := `{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","content":"<USER_REQUEST>\nhi\n</USER_REQUEST>"}` + "\n"
	subStep := `{"step_index":0,"source":"SYSTEM","type":"SYSTEM_MESSAGE","content":"[Message] timestamp=2026-11-25T16:38:10Z sender=ceb19e39-6c65-41c8-8dfb-61ad2951a142 priority=MESSAGE_PRIORITY_HIGH"}` + "\n"
	if err := os.WriteFile(rootTranscript, []byte(rootStep), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subTranscript, []byte(subStep), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MULTI_ANTI_ACCOUNT", string(exhaustedAcc.Key))
	t.Setenv("MULTI_ANTI_RUN_ID", "run-42")

	h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
	subStdin, _ := json.Marshal(HookInput{
		ConversationID:    subID,
		TranscriptPath:    subTranscript,
		ModelName:         "gemini-4-hydrogen-xhigh",
		TerminationReason: "ERROR",
		Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 3h58m27s.",
	})

	out, err := h.HandleStop(ctx, subStdin)
	if err != nil {
		t.Fatalf("HandleStop(subagent) error = %v", err)
	}
	var stopOut StopOutput
	if err := json.Unmarshal(out, &stopOut); err != nil {
		t.Fatalf("Unmarshal StopOutput error = %v", err)
	}
	if stopOut.Decision != "allow" || !strings.Contains(stopOut.Reason, "tuannt.bkset@gmail.com") {
		t.Fatalf("unexpected subagent StopOutput: %+v", stopOut)
	}

	runSig, ok, err := ReadRunSwitchSignal(paths, "run-42")
	if err != nil || !ok {
		t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v), want present", runSig, ok, err)
	}
	if runSig.ConversationID != rootID || runSig.ToKey != nextAcc.Key {
		t.Fatalf("runSig = %+v, want ConversationID=%q ToKey=%q", runSig, rootID, nextAcc.Key)
	}
	latestSig, ok, err := ReadLatestSwitchSignal(paths)
	if err != nil || !ok || latestSig.ConversationID != rootID || latestSig.ToKey != nextAcc.Key {
		t.Fatalf("latestSig = (%+v, %v, %v), want ConversationID=%q ToKey=%q", latestSig, ok, err, rootID, nextAcc.Key)
	}

	stAfter, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantUntil := now.Add(3*time.Hour + 58*time.Minute + 27*time.Second)
	gotUntil := stAfter.Accounts[exhaustedAcc.Key].Health.CooldownUntil
	if stAfter.Accounts[exhaustedAcc.Key].Health.Status != domain.HealthCooldown || gotUntil == nil || !gotUntil.Equal(wantUntil) {
		t.Fatalf("exhaustedAcc health = %+v, want cooldown until %v", stAfter.Accounts[exhaustedAcc.Key].Health, wantUntil)
	}

	if err := os.Remove(RunSignalPath(paths, "run-42")); err != nil {
		t.Fatalf("Remove(RunSignalPath) error = %v", err)
	}

	parentStdin, _ := json.Marshal(HookInput{
		ConversationID:    rootID,
		TranscriptPath:    rootTranscript,
		ModelName:         "gemini-4-hydrogen-xhigh",
		TerminationReason: "ERROR",
		Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 3h58m19s.",
	})
	if _, err := h.HandleStop(ctx, parentStdin); err != nil {
		t.Fatalf("HandleStop(parent) error = %v", err)
	}

	stAfterParent, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stAfterParent.Accounts[nextAcc.Key].Health.EffectiveStatus(now) != domain.HealthReady {
		t.Fatalf("nextAcc health = %+v, want HealthReady", stAfterParent.Accounts[nextAcc.Key].Health)
	}
	recreatedSig, ok, err := ReadRunSwitchSignal(paths, "run-42")
	if err != nil || !ok {
		t.Fatalf("ReadRunSwitchSignal() after parent Stop = (%+v, %v, %v), want recreated", recreatedSig, ok, err)
	}
	if recreatedSig.ConversationID != rootID || recreatedSig.ToKey != nextAcc.Key {
		t.Fatalf("recreatedSig = %+v, want ConversationID=%q ToKey=%q", recreatedSig, rootID, nextAcc.Key)
	}
}

func TestHandleStatusLineUnderContendedStateLock(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

	paths, st := setupIsolatedHookEnv(t)
	a := makeHookAccount("alice@example.com", 0.80, "tok-a", "ref-a", now.Add(time.Hour))
	b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))

	if _, err := st.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = a.Key
		s.Accounts[a.Key] = a
		s.Accounts[b.Key] = b
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	fresherA := makeHookAccount("alice@example.com", 0.80, "fresh-tok-a", "ref-a", now.Add(2*time.Hour))
	writeNativeToken(t, paths, fresherA)

	held := make(chan struct{})
	release := make(chan struct{})
	holderErr := make(chan error, 1)
	go func() {
		holderErr <- platform.WithFileLock(ctx, paths.StateLockFile(), false, func() error {
			close(held)
			<-release
			return nil
		})
	}()

	<-held
	h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
	payload := `{"email":"alice@example.com","plan_tier":"g1-pro-tier","quota":{"gemini-5h":{"remaining_fraction":0.42,"reset_in_seconds":3600}}}`

	start := time.Now()
	out, err := h.HandleStatusLine(ctx, []byte(payload))
	elapsed := time.Since(start)

	close(release)
	if hErr := <-holderErr; hErr != nil {
		t.Fatalf("lock holder error = %v", hErr)
	}
	if err != nil {
		t.Fatalf("HandleStatusLine() error = %v", err)
	}
	if elapsed >= 1*time.Second {
		t.Fatalf("HandleStatusLine() took %v under contended lock, want < 1s", elapsed)
	}
	if !strings.Contains(out, "alice@example.com") || !strings.Contains(out, "bob@example.com") {
		t.Fatalf("expected full multi-account status table, got:\n%s", out)
	}
	if !strings.Contains(out, "42%(1h)/-") {
		t.Fatalf("expected live incoming quota 42%%(1h)/- in statusline output, got:\n%s", out)
	}

	stAfter, loadErr := st.Load(ctx)
	if loadErr != nil {
		t.Fatalf("st.Load() after contended statusline error = %v", loadErr)
	}
	if got := stAfter.Accounts[a.Key].Quota.Buckets[0].RemainingFraction; got != 0.80 {
		t.Fatalf("on-disk quota = %v, want 0.80 when state lock was contended", got)
	}
}

func TestHandleStatusLineIgnoresStaleHigherQuotaInSameResetWindow(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	resetAt := now.Add(2 * time.Hour)

	paths, st := setupIsolatedHookEnv(t)
	a := makeHookAccount("alice@example.com", 0.77, "tok-a", "ref-a", now.Add(time.Hour))
	a.Quota.Buckets[0].ResetAt = &resetAt
	b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
	writeNativeToken(t, paths, a)

	initialState, err := st.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = a.Key
		s.Accounts[a.Key] = a
		s.Accounts[b.Key] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	baseGen := initialState.Generation

	h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
	sendPayload := func(rem float64, resetTime string, resetInSec *float64) string {
		t.Helper()
		payloadBytes, mErr := json.Marshal(StatusLineInput{
			Email: "alice@example.com",
			Quota: map[string]StatusLineQuotaBucket{
				"gemini-5h": {
					RemainingFraction: &rem,
					ResetTime:         resetTime,
					ResetInSeconds:    resetInSec,
				},
			},
		})
		if mErr != nil {
			t.Fatal(mErr)
		}
		out, hErr := h.HandleStatusLine(ctx, payloadBytes)
		if hErr != nil {
			t.Fatalf("HandleStatusLine() error = %v", hErr)
		}
		return out
	}

	out := sendPayload(0.87, resetAt.Format(time.RFC3339), nil)
	stAfter, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stAfter.Generation != baseGen {
		t.Fatalf("stale higher quota bumped Generation = %d, want %d", stAfter.Generation, baseGen)
	}
	if got := stAfter.Accounts[a.Key].Quota.Buckets[0].RemainingFraction; got != 0.77 {
		t.Fatalf("RemainingFraction = %v, want 0.77", got)
	}
	if !strings.Contains(out, "77%(2h)") || strings.Contains(out, "87%") {
		t.Fatalf("expected rendered output to keep fresher 77%%(2h), got:\n%s", out)
	}

	_ = sendPayload(0.95, resetAt.Add(-5*time.Hour).Format(time.RFC3339), nil)
	stAfter, err = st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stAfter.Generation != baseGen {
		t.Fatalf("older reset window bumped Generation = %d, want %d", stAfter.Generation, baseGen)
	}
	if got := stAfter.Accounts[a.Key].Quota.Buckets[0]; got.RemainingFraction != 0.77 || got.ResetAt == nil || !got.ResetAt.Equal(resetAt) {
		t.Fatalf("older reset window mutated bucket: %+v", got)
	}

	jitterSec := 7201.4
	_ = sendPayload(0.77, "", &jitterSec)
	stAfter, err = st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stAfter.Generation != baseGen {
		t.Fatalf("relative reset jitter bumped Generation = %d, want %d", stAfter.Generation, baseGen)
	}
	if got := stAfter.Accounts[a.Key].Quota.Buckets[0]; got.ResetAt == nil || !got.ResetAt.Equal(resetAt) {
		t.Fatalf("relative reset jitter mutated ResetAt: %+v", got)
	}

	out = sendPayload(0.65, resetAt.Format(time.RFC3339), nil)
	stAfter, err = st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stAfter.Generation != baseGen {
		t.Fatalf("lower quota bumped Generation = %d, want unchanged %d", stAfter.Generation, baseGen)
	}
	if got := stAfter.Accounts[a.Key].Quota.Buckets[0].RemainingFraction; got != 0.77 {
		t.Fatalf("on-disk RemainingFraction = %v, want unchanged 0.77", got)
	}
	if !strings.Contains(out, "65%(2h)") {
		t.Fatalf("expected rendered output to show 65%%(2h), got:\n%s", out)
	}

	nextReset := resetAt.Add(5 * time.Hour)
	out = sendPayload(1.0, nextReset.Format(time.RFC3339), nil)
	stAfter, err = st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stAfter.Generation != baseGen {
		t.Fatalf("window rollover bumped Generation = %d, want unchanged %d", stAfter.Generation, baseGen)
	}
	if got := stAfter.Accounts[a.Key].Quota.Buckets[0]; got.RemainingFraction != 0.77 || got.ResetAt == nil || !got.ResetAt.Equal(resetAt) {
		t.Fatalf("on-disk bucket mutated on rollover = %+v, want rem=0.77 reset=%v", got, resetAt)
	}
	if !strings.Contains(out, "100%/-") {
		t.Fatalf("expected rendered output to show 100%%/-, got:\n%s", out)
	}
}

type stubQuotaFetcher struct {
	mu      sync.Mutex
	tokens  []string
	fetchFn func(ctx context.Context, accessToken string, opts quota.FetchOptions) (domain.QuotaSnapshot, error)
}

func (f *stubQuotaFetcher) Fetch(ctx context.Context, accessToken string, opts quota.FetchOptions) (domain.QuotaSnapshot, error) {
	f.mu.Lock()
	f.tokens = append(f.tokens, accessToken)
	f.mu.Unlock()
	if f.fetchFn != nil {
		return f.fetchFn(ctx, accessToken, opts)
	}
	return domain.QuotaSnapshot{
		FetchedAt: opts.Now,
		Source:    domain.QuotaSourceSummary,
		Tier:      domain.TierPro,
		Buckets: []domain.QuotaBucket{
			{GroupID: "gemini-5h", DisplayName: "Gemini 5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: 0.90},
		},
	}, nil
}

func (f *stubQuotaFetcher) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.tokens))
	copy(out, f.tokens)
	return out
}

type countingStore struct {
	*store.FileStore
	mu        sync.Mutex
	loadCount int
	deadlines []bool
}

func (s *countingStore) Load(ctx context.Context) (domain.StoreState, error) {
	_, hasDeadline := ctx.Deadline()
	s.mu.Lock()
	s.loadCount++
	s.deadlines = append(s.deadlines, hasDeadline)
	s.mu.Unlock()
	return s.FileStore.Load(ctx)
}

func (s *countingStore) loads() (int, []bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := make([]bool, len(s.deadlines))
	copy(d, s.deadlines)
	return s.loadCount, d
}

func TestHandleSessionStartRefreshesAllAccounts(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 8, 30, 0, 0, time.UTC)

	t.Run("refreshes all non-disabled accounts and updates systemMessage", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.40, "tok-alice", "ref-alice", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.30, "tok-bob", "ref-bob", now.Add(time.Hour))
		writeNativeToken(t, paths, a)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		fetcher := &stubQuotaFetcher{
			fetchFn: func(_ context.Context, accessToken string, opts quota.FetchOptions) (domain.QuotaSnapshot, error) {
				rem := 0.95
				if accessToken == "tok-bob" {
					rem = 0.85
				}
				return domain.QuotaSnapshot{
					FetchedAt: opts.Now,
					Source:    domain.QuotaSourceSummary,
					Tier:      domain.TierPro,
					Buckets: []domain.QuotaBucket{
						{GroupID: "gemini-5h", DisplayName: "Gemini 5-Hour", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: rem},
					},
				}, nil
			},
		}

		h := NewHandler(HandlerConfig{Store: st, Fetcher: fetcher, Now: func() time.Time { return now }})
		out, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c-refresh","modelName":"gemini-2.5-pro"}`))
		if err != nil {
			t.Fatalf("HandleSessionStart() error = %v", err)
		}

		calls := fetcher.calls()
		if len(calls) != 2 {
			t.Fatalf("expected 2 fetch calls, got %d (%v)", len(calls), calls)
		}

		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got := stAfter.Accounts[a.Key].Quota.Buckets[0].RemainingFraction; got != 0.95 {
			t.Fatalf("alice remaining = %v, want 0.95", got)
		}
		if got := stAfter.Accounts[b.Key].Quota.Buckets[0].RemainingFraction; got != 0.85 {
			t.Fatalf("bob remaining = %v, want 0.85", got)
		}
		if !strings.Contains(string(out), "95% remaining") {
			t.Fatalf("expected refreshed quota in session-start output, got: %s", out)
		}
	})

	t.Run("skips refresh within fresh window, refreshes after expiry, and respects no-refresh", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.40, "tok-alice", "ref-alice", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.30, "tok-bob", "ref-bob", now.Add(time.Hour))
		writeNativeToken(t, paths, a)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		fetcher := &stubQuotaFetcher{}
		h := NewHandler(HandlerConfig{Store: st, Fetcher: fetcher, Now: func() time.Time { return now }})

		t.Setenv("MULTI_ANTI_REFRESHED_AT", strconv.FormatInt(now.Add(-5*time.Second).Unix(), 10))
		if _, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c-dedup"}`)); err != nil {
			t.Fatalf("HandleSessionStart(dedup) error = %v", err)
		}
		if calls := fetcher.calls(); len(calls) != 0 {
			t.Fatalf("expected 0 fetch calls within fresh window, got %v", calls)
		}

		t.Setenv("MULTI_ANTI_REFRESHED_AT", strconv.FormatInt(now.Add(-20*time.Second).Unix(), 10))
		if _, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c-expired"}`)); err != nil {
			t.Fatalf("HandleSessionStart(expired) error = %v", err)
		}
		if calls := fetcher.calls(); len(calls) != 2 {
			t.Fatalf("expected 2 fetch calls after fresh window expired, got %v", calls)
		}

		t.Setenv("MULTI_ANTI_REFRESHED_AT", "")
		t.Setenv("MULTI_ANTI_NO_REFRESH", "1")
		if _, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c-norefresh"}`)); err != nil {
			t.Fatalf("HandleSessionStart(no-refresh) error = %v", err)
		}
		if calls := fetcher.calls(); len(calls) != 2 {
			t.Fatalf("expected no additional fetch calls with MULTI_ANTI_NO_REFRESH=1, got %v", calls)
		}
	})

	t.Run("degrades gracefully when fetcher fails", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.40, "tok-alice", "ref-alice", now.Add(time.Hour))
		writeNativeToken(t, paths, a)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		fetcher := &stubQuotaFetcher{
			fetchFn: func(_ context.Context, _ string, _ quota.FetchOptions) (domain.QuotaSnapshot, error) {
				return domain.QuotaSnapshot{}, errors.New("network down")
			},
		}
		h := NewHandler(HandlerConfig{Store: st, Fetcher: fetcher, Now: func() time.Time { return now }})
		out, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c-fail","modelName":"gemini-2.5-pro"}`))
		if err != nil {
			t.Fatalf("HandleSessionStart(fetch error) error = %v", err)
		}
		if !json.Valid(out) {
			t.Fatalf("invalid JSON output: %s", out)
		}
		if !strings.Contains(string(out), "alice@example.com") || !strings.Contains(string(out), "40% remaining") {
			t.Fatalf("expected cached fallback output, got: %s", out)
		}
	})
}

func TestHandleStatusLineLoadsStateOnceWhenUnchanged(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 8, 30, 0, 0, time.UTC)

	paths, rawStore := setupIsolatedHookEnv(t)
	cs := &countingStore{FileStore: rawStore}
	a := makeHookAccount("alice@example.com", 0.80, "tok-a", "ref-a", now.Add(time.Hour))
	b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
	writeNativeToken(t, paths, a)

	if _, err := rawStore.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = a.Key
		s.Accounts[a.Key] = a
		s.Accounts[b.Key] = b
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(HandlerConfig{Store: cs, Now: func() time.Time { return now }})
	out, err := h.HandleStatusLine(ctx, []byte(`{"email":"alice@example.com","quota":{"gemini-5h":{"remaining_fraction":0.80}}}`))
	if err != nil {
		t.Fatalf("HandleStatusLine() error = %v", err)
	}
	if !strings.Contains(out, "alice@example.com") || !strings.Contains(out, "bob@example.com") {
		t.Fatalf("unexpected statusline output:\n%s", out)
	}

	count, deadlines := cs.loads()
	if count != 1 {
		t.Fatalf("Store.Load called %d times, want 1", count)
	}
	if len(deadlines) != 1 || !deadlines[0] {
		t.Fatalf("Store.Load deadlines = %v, want [true]", deadlines)
	}
}

func TestHandleStopAuthExpiredAndBroaderDetection(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 8, 45, 0, 0, time.UTC)

	t.Run("UNAUTHENTICATED invalid_grant marks needs_reauth, preserves quota, stages next, writes auth signal", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.65, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.80, "tok-b", "ref-b", now.Add(time.Hour))
		writeNativeToken(t, paths, a)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-auth-1",
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "ERROR",
			Error:             "UNAUTHENTICATED: oauth2: cannot fetch token (invalid_grant)",
		})
		out, err := h.HandleStop(ctx, stdin)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}

		var stopOut StopOutput
		if err := json.Unmarshal(out, &stopOut); err != nil {
			t.Fatalf("Unmarshal StopOutput error = %v", err)
		}
		if stopOut.Decision != "allow" || !strings.Contains(stopOut.Reason, "bob@example.com") || !strings.Contains(stopOut.Reason, "auth expired") {
			t.Fatalf("unexpected StopOutput: %+v", stopOut)
		}

		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.ActiveKey != b.Key {
			t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, b.Key)
		}
		aliceAfter := stAfter.Accounts[a.Key]
		if aliceAfter.Health.Status != domain.HealthNeedsReauth || aliceAfter.Health.CooldownUntil != nil || !strings.Contains(aliceAfter.Health.Reason, "auth/token expired") {
			t.Fatalf("alice health = %+v, want HealthNeedsReauth", aliceAfter.Health)
		}
		if aliceAfter.Quota.Buckets[0].RemainingFraction != 0.65 {
			t.Fatalf("alice quota modified on auth error: %v, want 0.65", aliceAfter.Quota.Buckets[0].RemainingFraction)
		}

		stagedRaw, err := os.ReadFile(paths.NativeAgyTokenPath())
		if err != nil {
			t.Fatal(err)
		}
		stagedID, _, err := oauth.DecodeAgyTokenFile(stagedRaw)
		if err != nil || stagedID.Key != b.Key {
			t.Fatalf("staged token = (%+v, %v), want %q", stagedID, err, b.Key)
		}

		sig, ok, err := ReadLatestSwitchSignal(paths)
		if err != nil || !ok || sig.ToKey != b.Key || sig.Trigger != domain.SwitchTriggerAuth || !strings.Contains(sig.Reason, "auth expired") {
			t.Fatalf("latest signal = (%+v, %v, %v)", sig, ok, err)
		}
	})

	t.Run("detects quota exhaustion directly from TerminationReason when Error is empty", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.50, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.85, "tok-b", "ref-b", now.Add(time.Hour))
		writeNativeToken(t, paths, a)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-term-quota",
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "RESOURCE_EXHAUSTED",
		})
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}

		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.ActiveKey != b.Key || stAfter.Accounts[a.Key].Health.Status != domain.HealthCooldown {
			t.Fatalf("unexpected state after TerminationReason quota stop: active=%q alice=%+v", stAfter.ActiveKey, stAfter.Accounts[a.Key].Health)
		}
	})

	t.Run("detects HTTP 401 in transcript JSONL message field on AUTH_ERROR", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.50, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.85, "tok-b", "ref-b", now.Add(time.Hour))
		writeNativeToken(t, paths, a)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
		if err := os.WriteFile(transcriptPath, []byte(`{"type":"ERROR","status":"ERROR","message":"HTTP 401 Unauthorized: token expired"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-transcript-auth",
			TranscriptPath:    transcriptPath,
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "AUTH_ERROR",
		})
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}

		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.ActiveKey != b.Key || stAfter.Accounts[a.Key].Health.Status != domain.HealthNeedsReauth {
			t.Fatalf("unexpected state after transcript auth stop: active=%q alice=%+v", stAfter.ActiveKey, stAfter.Accounts[a.Key].Health)
		}
	})
}

func TestHandleStopVerificationRequiredAndStatusLine(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 8, 15, 0, 0, time.UTC)

	setupPair := func(t *testing.T) (platform.Paths, *store.FileStore, domain.Account, domain.Account) {
		t.Helper()
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.87, "tok-a", "ref-a", now.Add(time.Hour))
		b := makeHookAccount("bob@example.com", 0.62, "tok-b", "ref-b", now.Add(time.Hour))
		writeNativeToken(t, paths, a)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			s.Accounts[b.Key] = b
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return paths, st, a, b
	}

	t.Run("transport PermissionDenied verify account switches and preserves quota", func(t *testing.T) {
		paths, st, a, b := setupPair(t)
		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-verify-1",
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "ERROR",
			Error:             "transport error (PermissionDenied, HTTP 403): Verify your account to continue.: https://accounts.google.com/v3/signin/continue?plt=SECRET_HOOK_PLT PERMISSION_DENIED (code 403): Verify your account to continue.",
		})
		out, err := h.HandleStop(ctx, stdin)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		var stopOut StopOutput
		if err := json.Unmarshal(out, &stopOut); err != nil {
			t.Fatal(err)
		}
		if stopOut.Decision != "allow" || !strings.Contains(stopOut.Reason, "bob@example.com") {
			t.Fatalf("unexpected StopOutput: %+v", stopOut)
		}
		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.ActiveKey != b.Key {
			t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, b.Key)
		}
		aliceAfter := stAfter.Accounts[a.Key]
		if aliceAfter.Health.Status != domain.HealthNeedsVerification || aliceAfter.Health.CooldownUntil != nil {
			t.Fatalf("alice health = %+v, want HealthNeedsVerification with nil CooldownUntil", aliceAfter.Health)
		}
		if strings.Contains(aliceAfter.Health.Reason, "SECRET_HOOK_PLT") || strings.Contains(aliceAfter.Health.Reason, "plt=") {
			t.Fatalf("alice health reason leaked validation URL token: %q", aliceAfter.Health.Reason)
		}
		if aliceAfter.Quota.Buckets[0].RemainingFraction != 0.87 {
			t.Fatalf("alice quota modified: %v, want 0.87", aliceAfter.Quota.Buckets[0].RemainingFraction)
		}
		sig, ok, err := ReadLatestSwitchSignal(paths)
		if err != nil || !ok || sig.ToKey != b.Key || sig.Trigger != domain.SwitchTriggerVerification || !strings.Contains(sig.Reason, "verification required") {
			t.Fatalf("latest signal = (%+v, %v, %v)", sig, ok, err)
		}
	})

	t.Run("syncSkippedStopSwitch preserves verification trigger on concurrent run signal", func(t *testing.T) {
		paths, st, a, b := setupPair(t)
		writeNativeToken(t, paths, b)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = b.Key
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MULTI_ANTI_ACCOUNT", string(a.Key))
		t.Setenv("MULTI_ANTI_RUN_ID", "run-concurrent-verify")

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-verify-skip",
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "ERROR",
			Error:             "Verification Required\nError ID: 96a1145b-5363-424a-a1ec-93c983eaac7c-9116",
		})
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		sig, ok, err := ReadRunSwitchSignal(paths, "run-concurrent-verify")
		if err != nil || !ok {
			t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v)", sig, ok, err)
		}
		if sig.FromKey != a.Key || sig.ToKey != b.Key || sig.Trigger != domain.SwitchTriggerVerification {
			t.Fatalf("run signal = %+v, want from=%q to=%q trigger=verification", sig, a.Key, b.Key)
		}
		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.Accounts[a.Key].Health.Status != domain.HealthNeedsVerification {
			t.Fatalf("alice health = %+v, want HealthNeedsVerification", stAfter.Accounts[a.Key].Health)
		}
	})

	t.Run("UI Verification Required Error ID switches cleanly", func(t *testing.T) {
		_, st, a, b := setupPair(t)
		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-verify-ui",
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "ERROR",
			Error:             "⚠ Verification Required\nError ID: 96a1145b-5363-424a-a1ec-93c983eaac7c-9110",
		})
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.ActiveKey != b.Key || stAfter.Accounts[a.Key].Health.Status != domain.HealthNeedsVerification {
			t.Fatalf("unexpected state: active=%q alice=%+v", stAfter.ActiveKey, stAfter.Accounts[a.Key].Health)
		}
	})

	t.Run("transcript tail fallback on PERMISSION_DENIED detects VALIDATION_REQUIRED", func(t *testing.T) {
		_, st, a, b := setupPair(t)
		transcriptPath := filepath.Join(t.TempDir(), "transcript.jsonl")
		if err := os.WriteFile(transcriptPath, []byte(`{"type":"ERROR","status":"ERROR","message":"VALIDATION_REQUIRED: Verify your account to continue."}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-verify-tail",
			TranscriptPath:    transcriptPath,
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "PERMISSION_DENIED",
		})
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.ActiveKey != b.Key || stAfter.Accounts[a.Key].Health.Status != domain.HealthNeedsVerification {
			t.Fatalf("unexpected state: active=%q alice=%+v", stAfter.ActiveKey, stAfter.Accounts[a.Key].Health)
		}
	})

	t.Run("HTTP 403 #3501 permission denied does not switch", func(t *testing.T) {
		_, st, a, _ := setupPair(t)
		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    "conv-3501",
			ModelName:         "gemini-2.5-pro",
			TerminationReason: "ERROR",
			Error:             "HTTP 403: #3501 permission denied",
		})
		out, err := h.HandleStop(ctx, stdin)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		var stopOut StopOutput
		if err := json.Unmarshal(out, &stopOut); err != nil {
			t.Fatal(err)
		}
		if stopOut.Decision != "allow" || stopOut.Reason != "" {
			t.Fatalf("unexpected StopOutput on #3501: %+v", stopOut)
		}
		stAfter, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.ActiveKey != a.Key || stAfter.Accounts[a.Key].Health.Status != domain.HealthReady {
			t.Fatalf("unexpected state change on #3501: active=%q alice=%+v", stAfter.ActiveKey, stAfter.Accounts[a.Key].Health)
		}
	})

	t.Run("statusline renders verify for inactive and active (verify) for active", func(t *testing.T) {
		paths, st, a, b := setupPair(t)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			alice := s.Accounts[a.Key]
			alice.Health = domain.AccountHealth{Status: domain.HealthNeedsVerification, Reason: "verify", UpdatedAt: now}
			s.Accounts[a.Key] = alice
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		outActive, err := h.HandleStatusLine(ctx, []byte(`{"email":"alice@example.com"}`))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(outActive, "active (verify)") {
			t.Fatalf("expected active (verify) in statusline:\n%s", outActive)
		}

		writeNativeToken(t, paths, b)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = b.Key
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		outInactive, err := h.HandleStatusLine(ctx, []byte(`{"email":"bob@example.com"}`))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(outInactive, "verify") || strings.Contains(outInactive, "active (verify)") {
			t.Fatalf("expected inactive verify row in statusline:\n%s", outInactive)
		}
	})
}

func TestHandleStatusLineSyncsPlanTier(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)

	t.Run("renders plan_tier payload cleanly without mutating stored Tier or metadata", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.80, "tok-a", "ref-a", now.Add(time.Hour))
		writeNativeToken(t, paths, a)
		initState, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleStatusLine(ctx, []byte(`{"email":"alice@example.com","plan_tier":"free-tier","quota":{"gemini-5h":{"remaining_fraction":0.80}}}`))
		if err != nil {
			t.Fatalf("HandleStatusLine() error = %v", err)
		}
		if !strings.Contains(out, "* alice@example.com") || !strings.Contains(out, "80%/-") {
			t.Fatalf("unexpected statusline output:\n%s", out)
		}

		after, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if after.Generation != initState.Generation {
			t.Fatalf("HandleStatusLine mutated Generation %d -> %d", initState.Generation, after.Generation)
		}
		q := after.Accounts[a.Key].Quota
		if q == nil || q.Tier != domain.TierPro {
			t.Fatalf("on-disk Quota.Tier = %v, want unchanged %v", q, domain.TierPro)
		}
		if q.EndpointHost != "cloudcode-pa.googleapis.com" || q.ProjectID != "proj-alice@example.com" || len(q.Credits) != 1 {
			t.Fatalf("metadata clobbered: %+v", q)
		}
	})

	t.Run("plan_tier-only payloads do not write to state.json", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		a := makeHookAccount("alice@example.com", 0.80, "tok-a", "ref-a", now.Add(time.Hour))
		writeNativeToken(t, paths, a)
		initState, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = a.Key
			s.Accounts[a.Key] = a
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		for _, payload := range []string{
			`{"email":"alice@example.com","plan_tier":"free-tier"}`,
			`{"email":"alice@example.com","plan_tier":""}`,
			`{"email":"alice@example.com","plan_tier":"unknown-xyz"}`,
		} {
			out, err := h.HandleStatusLine(ctx, []byte(payload))
			if err != nil {
				t.Fatalf("HandleStatusLine(%s) error = %v", payload, err)
			}
			if !strings.Contains(out, "* alice@example.com") {
				t.Fatalf("unexpected statusline output for %s:\n%s", payload, out)
			}
			cur, err := st.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if cur.Generation != initState.Generation {
				t.Fatalf("payload %s unexpectedly bumped Generation %d -> %d", payload, initState.Generation, cur.Generation)
			}
			if cur.Accounts[a.Key].Quota.Tier != domain.TierPro {
				t.Fatalf("payload %s overwrote on-disk Tier to %v", payload, cur.Accounts[a.Key].Quota.Tier)
			}
		}
	})
}

func TestStatusLineCacheLifecycle(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 4, 8, 30, 0, 0, time.UTC)
	paths, st := setupIsolatedHookEnv(t)

	a := makeHookAccount("alice@example.com", 0.50, "tok-a", "ref-a", now.Add(time.Hour))
	b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
	writeNativeToken(t, paths, a)
	if _, err := st.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = a.Key
		s.Accounts[a.Key] = a
		s.Accounts[b.Key] = b
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
	if _, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"conv-cache","modelName":"gemini-2.5-pro"}`)); err != nil {
		t.Fatalf("HandleSessionStart() error = %v", err)
	}

	cachePath := paths.StatusLineCacheFile()
	cachedBytes, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("ReadFile(%q) after SessionStart error = %v", cachePath, err)
	}
	cached := string(cachedBytes)
	if !strings.Contains(cached, "* alice@example.com") || !strings.Contains(cached, "bob@example.com") {
		t.Fatalf("unexpected cached statusline after SessionStart:\n%s", cached)
	}

	stopIn, _ := json.Marshal(HookInput{
		ConversationID:    "conv-cache",
		ModelName:         "gemini-2.5-pro",
		TerminationReason: "ERROR",
		Error:             "429 RESOURCE_EXHAUSTED",
	})
	if _, err := h.HandleStop(ctx, stopIn); err != nil {
		t.Fatalf("HandleStop() error = %v", err)
	}

	cachedAfterStop, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("ReadFile(%q) after Stop error = %v", cachePath, err)
	}
	if !strings.Contains(string(cachedAfterStop), "* bob@example.com") {
		t.Fatalf("expected bob active in cached statusline after Stop, got:\n%s", cachedAfterStop)
	}

	rendered, err := RefreshAndRenderStatusLine(ctx, st, nil, now)
	if err != nil {
		t.Fatalf("RefreshAndRenderStatusLine() error = %v", err)
	}
	if !strings.Contains(rendered, "* bob@example.com") {
		t.Fatalf("expected bob active in RefreshAndRenderStatusLine output, got:\n%s", rendered)
	}

	if err := InstallStatusLine(paths, `C:\bin\multi-anti.exe`); err != nil {
		t.Fatalf("InstallStatusLine() error = %v", err)
	}
	if err := UninstallStatusLine(paths); err != nil {
		t.Fatalf("UninstallStatusLine() error = %v", err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("expected statusline cache %q removed on UninstallStatusLine, err=%v", cachePath, err)
	}
}

func TestWindowsStatusLineCommandRunsUnderExecCmd(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only exec cmd /c test")
	}

	for _, dirName := range []string{"nospace", "user with spaces"} {
		t.Run(dirName, func(t *testing.T) {
			subDir := filepath.Join(t.TempDir(), dirName)
			if err := os.MkdirAll(subDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cachePath := filepath.Join(subDir, "multi-anti-statusline.txt")
			if err := os.WriteFile(cachePath, []byte("multi-anti  STATUS\n* alice@example.com  active\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			cmdStr := statusLineCommandForOS("windows", `C:\bin\multi-anti.exe`, cachePath)
			out, err := exec.Command("cmd", "/c", cmdStr).CombinedOutput()
			if err != nil || !strings.Contains(string(out), "* alice@example.com") {
				t.Fatalf("exec cmd /c %q with existing file failed: err=%v out=%q", cmdStr, err, string(out))
			}

			if err := os.Remove(cachePath); err != nil {
				t.Fatal(err)
			}
			out, err = exec.Command("cmd", "/c", cmdStr).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "" {
				t.Fatalf("exec cmd /c %q with missing file failed: err=%v out=%q", cmdStr, err, string(out))
			}

			if err := os.RemoveAll(subDir); err != nil {
				t.Fatal(err)
			}
			out, err = exec.Command("cmd", "/c", cmdStr).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "" {
				t.Fatalf("exec cmd /c %q with missing dir failed: err=%v out=%q", cmdStr, err, string(out))
			}
		})
	}
}

func TestHandleStatusLineDoesNotTouchCacheFile(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 0, 20, 0, 0, time.UTC)

	paths, st := setupIsolatedHookEnv(t)
	a := makeHookAccount("alice@example.com", 0.70, "tok-a", "ref-a", now.Add(time.Hour))
	b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
	writeNativeToken(t, paths, a)
	if _, err := st.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = a.Key
		s.Accounts[a.Key] = a
		s.Accounts[b.Key] = b
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
	cachePath := paths.StatusLineCacheFile()
	signedInPayload := []byte(`{"email":"alice@example.com","plan_tier":"g1-pro-tier"}`)

	if out, err := h.HandleStatusLine(ctx, signedInPayload); err != nil || !strings.Contains(out, "alice@example.com") {
		t.Fatalf("HandleStatusLine(signedIn) out=%q err=%v", out, err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("expected cache file %q absent after signed-in HandleStatusLine, err=%v", cachePath, err)
	}

	if out, err := h.HandleStatusLine(ctx, []byte(`{}`)); err != nil || out != "" {
		t.Fatalf("HandleStatusLine({}) out=%q err=%v", out, err)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("expected cache file %q absent after signed-out HandleStatusLine, err=%v", cachePath, err)
	}

	const sentinel = "sentinel-cache\n"
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cachePath, []byte(sentinel), 0o644); err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}

	if out, err := h.HandleStatusLine(ctx, signedInPayload); err != nil || !strings.Contains(out, "alice@example.com") {
		t.Fatalf("HandleStatusLine(signedIn) with sentinel out=%q err=%v", out, err)
	}
	if out, err := h.HandleStatusLine(ctx, []byte(`{}`)); err != nil || out != "" {
		t.Fatalf("HandleStatusLine({}) with sentinel out=%q err=%v", out, err)
	}

	afterInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("os.Stat(%q) after HandleStatusLine error = %v", cachePath, err)
	}
	if !os.SameFile(beforeInfo, afterInfo) {
		t.Fatalf("HandleStatusLine replaced cache file inode (os.SameFile=false)")
	}
	gotBytes, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != sentinel {
		t.Fatalf("cache file content = %q, want %q", string(gotBytes), sentinel)
	}
}

func TestRefreshStatusLineCacheSkipsUnchangedAndHonorsContext(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 8, 0, 20, 0, 0, time.UTC)
	resetAt := now.Add(2 * time.Hour)

	paths, st := setupIsolatedHookEnv(t)
	a := makeHookAccount("alice@example.com", 0.70, "tok-a", "ref-a", now.Add(time.Hour))
	a.Quota.Buckets[0].ResetAt = &resetAt
	b := makeHookAccount("bob@example.com", 0.90, "tok-b", "ref-b", now.Add(time.Hour))
	writeNativeToken(t, paths, a)
	if _, err := st.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = a.Key
		s.Accounts[a.Key] = a
		s.Accounts[b.Key] = b
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	cachePath := paths.StatusLineCacheFile()
	rendered, err := RefreshAndRenderStatusLine(ctx, st, nil, now)
	if err != nil {
		t.Fatalf("RefreshAndRenderStatusLine() error = %v", err)
	}
	if !strings.Contains(rendered, "* alice@example.com") {
		t.Fatalf("unexpected rendered statusline:\n%s", rendered)
	}
	beforeInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("os.Stat(%q) after initial refresh error = %v", cachePath, err)
	}

	if _, err := RefreshAndRenderStatusLine(ctx, st, nil, now); err != nil {
		t.Fatalf("second RefreshAndRenderStatusLine() error = %v", err)
	}
	sameInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(beforeInfo, sameInfo) {
		t.Fatalf("second RefreshAndRenderStatusLine replaced cache file even though content was unchanged")
	}

	later := now.Add(2 * time.Minute)
	laterRendered, err := RefreshAndRenderStatusLine(ctx, st, nil, later)
	if err != nil {
		t.Fatalf("RefreshAndRenderStatusLine(later) error = %v", err)
	}
	if laterRendered == rendered {
		t.Fatalf("expected rendered statusline to change after countdown shift, still %q", laterRendered)
	}
	changedInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(beforeInfo, changedInfo) {
		t.Fatalf("expected RefreshAndRenderStatusLine(later) to replace cache file inode when content changed")
	}
	gotBytes, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotBytes), "1h58m") {
		t.Fatalf("expected updated countdown 1h58m in cache file, got:\n%s", string(gotBytes))
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = RefreshAndRenderStatusLine(canceledCtx, st, nil, later.Add(time.Minute))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RefreshAndRenderStatusLine(canceledCtx) error = %v, want context.Canceled", err)
	}
	afterCancelInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(changedInfo, afterCancelInfo) {
		t.Fatalf("canceled RefreshAndRenderStatusLine modified cache file inode")
	}
}

func TestHandleStopSkipsAgySubprocessRefreshWhenClientIDUnset(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 1, 3, 47, 0, time.UTC)

	origID, origSecret := oauth.DefaultClientID, oauth.DefaultClientSecret
	oauth.DefaultClientID = ""
	oauth.DefaultClientSecret = ""
	t.Cleanup(func() {
		oauth.DefaultClientID = origID
		oauth.DefaultClientSecret = origSecret
	})
	t.Setenv("MULTI_ANTI_OAUTH_CLIENT_ID", "")
	t.Setenv("MULTI_ANTI_OAUTH_CLIENT_SECRET", "")

	sentinelDir := t.TempDir()
	markerPath := filepath.Join(sentinelDir, "agy-invoked")
	srcPath := filepath.Join(sentinelDir, "main.go")
	binName := "sentinel-agy"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	sentinelBin := filepath.Join(sentinelDir, binName)
	src := `package main
import "os"
func main() {
	if p := os.Getenv("SENTINEL_MARKER"); p != "" {
		_ = os.WriteFile(p, []byte("called"), 0o600)
	}
	os.Exit(1)
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", sentinelBin, srcPath).CombinedOutput(); err != nil {
		t.Fatalf("compile sentinel binary: %v\n%s", err, out)
	}
	t.Setenv("SENTINEL_MARKER", markerPath)

	paths, st := setupIsolatedHookEnv(t)
	alice := makeHookAccount("alice@example.com", 0.50, "tok-alice", "ref-alice", now.Add(time.Hour))
	bob := makeHookAccount("bob@example.com", 0.90, "expired-tok-bob", "ref-bob", now.Add(-30*time.Minute))
	writeNativeToken(t, paths, alice)

	if _, err := st.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = alice.Key
		s.Accounts[alice.Key] = alice
		s.Accounts[bob.Key] = bob
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MULTI_ANTI_ACCOUNT", string(alice.Key))
	t.Setenv("MULTI_ANTI_RUN_ID", "run-no-agy")

	realOAuth := oauth.NewGoogleOAuthClient(oauth.Config{AgyBinary: sentinelBin})
	h := NewHandler(HandlerConfig{Store: st, OAuth: realOAuth, Now: func() time.Time { return now }})
	stdin, _ := json.Marshal(HookInput{
		ConversationID:    "conv-no-agy",
		ModelName:         "gemini-4-neon",
		TerminationReason: "ERROR",
		Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Please upgrade your subscription to increase your limits. Resets in 12m3s.",
	})

	start := time.Now()
	out, err := h.HandleStop(ctx, stdin)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("HandleStop() error = %v", err)
	}
	if elapsed >= time.Second {
		t.Fatalf("HandleStop() took %v, want < 1s without agy subprocess spawn", elapsed)
	}
	if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("sentinel agy binary was unexpectedly invoked during HandleStop")
	}

	var stopOut StopOutput
	if err := json.Unmarshal(out, &stopOut); err != nil {
		t.Fatalf("Unmarshal StopOutput error = %v", err)
	}
	if stopOut.Decision != "allow" || !strings.Contains(stopOut.Reason, "bob@example.com") {
		t.Fatalf("unexpected StopOutput: %+v", stopOut)
	}

	stAfter, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantUntil := now.Add(12*time.Minute + 3*time.Second)
	gotAlice := stAfter.Accounts[alice.Key]
	if gotAlice.Health.Status != domain.HealthCooldown || gotAlice.Health.CooldownUntil == nil || !gotAlice.Health.CooldownUntil.Equal(wantUntil) {
		t.Fatalf("alice health = %+v, want cooldown until %v", gotAlice.Health, wantUntil)
	}
	if stAfter.ActiveKey != bob.Key {
		t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, bob.Key)
	}

	stagedRaw, err := os.ReadFile(paths.NativeAgyTokenPath())
	if err != nil {
		t.Fatalf("ReadFile(NativeAgyTokenPath) error = %v", err)
	}
	stagedID, stagedCreds, err := oauth.DecodeAgyTokenFile(stagedRaw)
	if err != nil {
		t.Fatalf("DecodeAgyTokenFile() error = %v", err)
	}
	if stagedID.Key != bob.Key || stagedCreds.RefreshToken != "ref-bob" {
		t.Fatalf("staged token = (%+v, %+v), want bob", stagedID, stagedCreds)
	}

	sig, ok, err := ReadRunSwitchSignal(paths, "run-no-agy")
	if err != nil || !ok {
		t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v), want present", sig, ok, err)
	}
	if sig.ConversationID != "conv-no-agy" || sig.FromKey != alice.Key || sig.ToKey != bob.Key {
		t.Fatalf("run signal = %+v, want switch alice -> bob", sig)
	}
}

func TestHandleStopBoundsDirectOAuthRefreshBudget(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 1, 3, 47, 0, time.UTC)

	paths, st := setupIsolatedHookEnv(t)
	alice := makeHookAccount("alice@example.com", 0.50, "tok-alice", "ref-alice", now.Add(time.Hour))
	bob := makeHookAccount("bob@example.com", 0.90, "stale-tok-bob", "ref-bob", now.Add(-time.Minute))
	bob.Creds.ClientID = "direct-client-id"
	writeNativeToken(t, paths, alice)

	if _, err := st.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = alice.Key
		s.Accounts[alice.Key] = alice
		s.Accounts[bob.Key] = bob
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	callStart := time.Now()
	var sawBoundedDeadline bool
	oa := &stubOAuthClient{
		refreshFn: func(refreshCtx context.Context, creds domain.AccountCredentials, _ time.Duration, _ time.Time) (domain.AccountCredentials, bool, error) {
			dl, ok := refreshCtx.Deadline()
			if ok && dl.Sub(callStart) <= stopSwitchRefreshBudget+time.Second {
				sawBoundedDeadline = true
			}
			return creds, false, context.DeadlineExceeded
		},
	}

	t.Setenv("MULTI_ANTI_ACCOUNT", string(alice.Key))
	t.Setenv("MULTI_ANTI_RUN_ID", "run-budget")

	h := NewHandler(HandlerConfig{Store: st, OAuth: oa, Now: func() time.Time { return now }})
	stdin, _ := json.Marshal(HookInput{
		ConversationID:    "conv-budget",
		ModelName:         "gemini-4-neon",
		TerminationReason: "ERROR",
		Error:             "429 RESOURCE_EXHAUSTED: Individual quota reached. Resets in 12m3s.",
	})

	out, err := h.HandleStop(ctx, stdin)
	if err != nil {
		t.Fatalf("HandleStop() error = %v", err)
	}
	if !sawBoundedDeadline {
		t.Fatalf("expected OAuth Refresh ctx to have deadline <= stopSwitchRefreshBudget (%v)", stopSwitchRefreshBudget)
	}

	var stopOut StopOutput
	if err := json.Unmarshal(out, &stopOut); err != nil {
		t.Fatalf("Unmarshal StopOutput error = %v", err)
	}
	if stopOut.Decision != "allow" || !strings.Contains(stopOut.Reason, "bob@example.com") {
		t.Fatalf("unexpected StopOutput: %+v", stopOut)
	}

	stAfter, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stAfter.ActiveKey != bob.Key {
		t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, bob.Key)
	}

	stagedRaw, err := os.ReadFile(paths.NativeAgyTokenPath())
	if err != nil {
		t.Fatalf("ReadFile(NativeAgyTokenPath) error = %v", err)
	}
	stagedID, _, err := oauth.DecodeAgyTokenFile(stagedRaw)
	if err != nil || stagedID.Key != bob.Key {
		t.Fatalf("staged token = (%+v, %v), want bob", stagedID, err)
	}

	sig, ok, err := ReadRunSwitchSignal(paths, "run-budget")
	if err != nil || !ok || sig.ToKey != bob.Key {
		t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v), want bob", sig, ok, err)
	}
}

func TestHandleStopDoesNotReuseExhaustedNativeTokenAndRecordsPool(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 9, 1, 10, 0, 0, time.UTC)

	paths, st := setupIsolatedHookEnv(t)
	alice := makeHookAccount("alice@example.com", 0.40, "tok-a", "ref-a", now.Add(time.Hour))
	bob := makeHookAccount("bob@example.com", 0.0, "tok-b", "ref-b", now.Add(time.Hour))
	carol := makeHookAccount("carol@example.com", 0.85, "tok-c", "ref-c", now.Add(time.Hour))
	carol.Quota.Buckets = append(carol.Quota.Buckets, domain.QuotaBucket{
		GroupID: "3p-5h", DisplayName: "Claude/GPT 5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 0.85,
	})
	bob.Quota.Buckets = append(bob.Quota.Buckets, domain.QuotaBucket{
		GroupID: "3p-5h", DisplayName: "Claude/GPT 5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 0.0,
	})
	alice.Quota.Buckets = append(alice.Quota.Buckets, domain.QuotaBucket{
		GroupID: "3p-5h", DisplayName: "Claude/GPT 5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: 0.40,
	})

	// Native token points to bob (HealthReady, but 0% remaining quota).
	writeNativeToken(t, paths, bob)
	if _, err := st.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = alice.Key
		s.Accounts[alice.Key] = alice
		s.Accounts[bob.Key] = bob
		s.Accounts[carol.Key] = carol
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MULTI_ANTI_ACCOUNT", string(alice.Key))
	t.Setenv("MULTI_ANTI_RUN_ID", "run-exhausted-native")

	h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
	stdin, _ := json.Marshal(HookInput{
		ConversationID:    "conv-pool",
		ModelName:         "claude-opus-4-6",
		TerminationReason: "ERROR",
		Error:             "429 RESOURCE_EXHAUSTED: Individual quota reached. Resets in 12m3s.",
	})
	out, err := h.HandleStop(ctx, stdin)
	if err != nil {
		t.Fatalf("HandleStop() error = %v", err)
	}
	var stopOut StopOutput
	if err := json.Unmarshal(out, &stopOut); err != nil {
		t.Fatalf("Unmarshal StopOutput error = %v", err)
	}
	if strings.Contains(stopOut.Reason, "already switched") {
		t.Fatalf("HandleStop falsely reused exhausted native token: %+v", stopOut)
	}
	if !strings.Contains(stopOut.Reason, "carol@example.com") {
		t.Fatalf("expected switch to carol, got: %+v", stopOut)
	}

	stAfter, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stAfter.ActiveKey != carol.Key {
		t.Fatalf("ActiveKey = %q, want %q", stAfter.ActiveKey, carol.Key)
	}

	sig, ok, err := ReadRunSwitchSignal(paths, "run-exhausted-native")
	if err != nil || !ok {
		t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v), want present", sig, ok, err)
	}
	if sig.ToKey != carol.Key || sig.Pool != domain.Pool3P {
		t.Fatalf("signal = %+v, want ToKey=%q Pool=%q", sig, carol.Key, domain.Pool3P)
	}
}

func TestHandleStopResolvesSubagentWithSessionStartPrefix(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 16, 0, 5, 0, time.UTC)

	setup := func(t *testing.T) (platform.Paths, store.Store, domain.Account, domain.Account, string) {
		t.Helper()
		paths, st := setupIsolatedHookEnv(t)
		exhaustedAcc := makeHookAccount("elobuddy@example.com", 0.50, "tok-elo", "ref-elo", now.Add(time.Hour))
		nextAcc := makeHookAccount("tuannt@example.com", 0.90, "tok-tuan", "ref-tuan", now.Add(time.Hour))
		writeNativeToken(t, paths, exhaustedAcc)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = exhaustedAcc.Key
			s.Accounts[exhaustedAcc.Key] = exhaustedAcc
			s.Accounts[nextAcc.Key] = nextAcc
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MULTI_ANTI_ACCOUNT", string(exhaustedAcc.Key))
		t.Setenv("MULTI_ANTI_RUN_ID", "run-sdk-prefix")
		return paths, st, exhaustedAcc, nextAcc, filepath.Join(t.TempDir(), "brain")
	}

	writeTranscript := func(t *testing.T, brainDir, convID string, steps []map[string]any) string {
		t.Helper()
		p := filepath.Join(brainDir, convID, ".system_generated", "logs", "transcript.jsonl")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, step := range steps {
			raw, err := json.Marshal(step)
			if err != nil {
				t.Fatal(err)
			}
			b.Write(raw)
			b.WriteByte('\n')
		}
		if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	quotaErr := "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 1h28m12s."

	t.Run("single subagent with SYSTEM_SDK line 0 and large SYSTEM sender line 1", func(t *testing.T) {
		paths, st, _, nextAcc, brainDir := setup(t)
		rootID := "54aac184-0ca0-49e3-9be2-8a39245b1d38"
		subID := "58e9c2e3-ac8b-4fdd-a405-568ae593a61d"

		writeTranscript(t, brainDir, rootID, []map[string]any{
			{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nhi\n</USER_REQUEST>"},
		})
		largePrompt := strings.Repeat("x", 22*1024)
		subTranscript := writeTranscript(t, brainDir, subID, []map[string]any{
			{"step_index": 0, "source": "SYSTEM_SDK", "type": "SYSTEM_MESSAGE", "content": "SessionStart multi-anti table"},
			{"step_index": 1, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "[Message] timestamp=2026-12-20T15:58:20Z sender=" + rootID + " priority=MESSAGE_PRIORITY_HIGH content=" + largePrompt},
			{"step_index": 2, "source": "MODEL", "type": "PLANNER_RESPONSE", "content": "working"},
		})

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    subID,
			TranscriptPath:    subTranscript,
			ModelName:         "gemini-helium-high",
			TerminationReason: "ERROR",
			Error:             quotaErr,
		})
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}

		runSig, ok, err := ReadRunSwitchSignal(paths, "run-sdk-prefix")
		if err != nil || !ok || runSig.ConversationID != rootID || runSig.ToKey != nextAcc.Key {
			t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v), want ConversationID=%q ToKey=%q", runSig, ok, err, rootID, nextAcc.Key)
		}
		latestSig, ok, err := ReadLatestSwitchSignal(paths)
		if err != nil || !ok || latestSig.ConversationID != rootID || latestSig.ToKey != nextAcc.Key {
			t.Fatalf("ReadLatestSwitchSignal() = (%+v, %v, %v), want ConversationID=%q ToKey=%q", latestSig, ok, err, rootID, nextAcc.Key)
		}
	})

	t.Run("nested grandchild -> child -> root all with SYSTEM_SDK prefixes", func(t *testing.T) {
		paths, st, _, nextAcc, brainDir := setup(t)
		rootID := "11111111-1111-1111-1111-111111111111"
		childID := "22222222-2222-2222-2222-222222222222"
		grandchildID := "33333333-3333-3333-3333-333333333333"

		writeTranscript(t, brainDir, rootID, []map[string]any{
			{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nstart\n</USER_REQUEST>"},
			{"step_index": 1, "source": "SYSTEM_SDK", "type": "SYSTEM_MESSAGE", "content": "SessionStart"},
			{"step_index": 2, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "[Message] sender=" + childID + " done"},
		})
		writeTranscript(t, brainDir, childID, []map[string]any{
			{"step_index": 0, "source": "SYSTEM_SDK", "type": "SYSTEM_MESSAGE", "content": "SessionStart"},
			{"step_index": 1, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "[Message] sender=" + rootID + " delegate"},
		})
		grandchildTranscript := writeTranscript(t, brainDir, grandchildID, []map[string]any{
			{"step_index": 0, "source": "SYSTEM_SDK", "type": "SYSTEM_MESSAGE", "content": "SessionStart"},
			{"step_index": 1, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "[Message] sender=" + childID + " leaf"},
		})

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    grandchildID,
			TranscriptPath:    grandchildTranscript,
			ModelName:         "gemini-helium-high",
			TerminationReason: "ERROR",
			Error:             quotaErr,
		})
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}

		runSig, ok, err := ReadRunSwitchSignal(paths, "run-sdk-prefix")
		if err != nil || !ok || runSig.ConversationID != rootID || runSig.ToKey != nextAcc.Key {
			t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v), want ConversationID=%q ToKey=%q", runSig, ok, err, rootID, nextAcc.Key)
		}
	})

	t.Run("root conversation with later subagent reply never resolves downward", func(t *testing.T) {
		paths, st, _, _, brainDir := setup(t)
		rootID := "44444444-4444-4444-4444-444444444444"
		subID := "55555555-5555-5555-5555-555555555555"

		rootTranscript := writeTranscript(t, brainDir, rootID, []map[string]any{
			{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nroot\n</USER_REQUEST>"},
			{"step_index": 1, "source": "SYSTEM_SDK", "type": "SYSTEM_MESSAGE", "content": "SessionStart"},
			{"step_index": 2, "source": "MODEL", "type": "PLANNER_RESPONSE", "content": "invoked subagent"},
			{"step_index": 3, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "[Message] sender=" + subID + " report"},
		})

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		stdin, _ := json.Marshal(HookInput{
			ConversationID:    rootID,
			TranscriptPath:    rootTranscript,
			ModelName:         "gemini-4-neon-xhigh",
			TerminationReason: "ERROR",
			Error:             quotaErr,
		})
		if _, err := h.HandleStop(ctx, stdin); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}

		runSig, ok, err := ReadRunSwitchSignal(paths, "run-sdk-prefix")
		if err != nil || !ok || runSig.ConversationID != rootID {
			t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v), want ConversationID=%q", runSig, ok, err, rootID)
		}
	})

	t.Run("unreadable subagent Stop does not clobber existing root run signal", func(t *testing.T) {
		rootID := "66666666-6666-6666-6666-666666666666"
		cases := []struct {
			name string
			make func(t *testing.T, brainDir, subID string) string
		}{
			{
				name: "missing transcript",
				make: func(_ *testing.T, brainDir, subID string) string {
					return filepath.Join(brainDir, subID, ".system_generated", "logs", "transcript.jsonl")
				},
			},
			{
				name: "empty transcript",
				make: func(t *testing.T, brainDir, subID string) string {
					return writeTranscript(t, brainDir, subID, nil)
				},
			},
			{
				name: "SYSTEM_SDK only transcript",
				make: func(t *testing.T, brainDir, subID string) string {
					return writeTranscript(t, brainDir, subID, []map[string]any{
						{"step_index": 0, "source": "SYSTEM_SDK", "type": "SYSTEM_MESSAGE", "content": "SessionStart"},
					})
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				paths, st, _, _, brainDir := setup(t)
				subID := "77777777-7777-7777-7777-777777777777"
				rootTranscript := writeTranscript(t, brainDir, rootID, []map[string]any{
					{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nhi\n</USER_REQUEST>"},
				})
				subTranscript := tc.make(t, brainDir, subID)

				h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
				rootStdin, _ := json.Marshal(HookInput{
					ConversationID:    rootID,
					TranscriptPath:    rootTranscript,
					ModelName:         "gemini-4-neon-xhigh",
					TerminationReason: "ERROR",
					Error:             quotaErr,
				})
				if _, err := h.HandleStop(ctx, rootStdin); err != nil {
					t.Fatalf("HandleStop(root) error = %v", err)
				}

				subStdin, _ := json.Marshal(HookInput{
					ConversationID:    subID,
					TranscriptPath:    subTranscript,
					ModelName:         "gemini-helium-high",
					TerminationReason: "ERROR",
					Error:             quotaErr,
				})
				if _, err := h.HandleStop(ctx, subStdin); err != nil {
					t.Fatalf("HandleStop(sub) error = %v", err)
				}

				runSig, ok, err := ReadRunSwitchSignal(paths, "run-sdk-prefix")
				if err != nil || !ok || runSig.ConversationID != rootID {
					t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v), want ConversationID=%q", runSig, ok, err, rootID)
				}
				latestSig, ok, err := ReadLatestSwitchSignal(paths)
				if err != nil || !ok || latestSig.ConversationID != rootID {
					t.Fatalf("ReadLatestSwitchSignal() = (%+v, %v, %v), want ConversationID=%q", latestSig, ok, err, rootID)
				}
				if _, statErr := os.Stat(SignalPath(paths, subID)); !os.IsNotExist(statErr) {
					t.Fatalf("expected %s not to exist, statErr=%v", SignalPath(paths, subID), statErr)
				}
			})
		}
	})

	t.Run("confirmed root Stop upgrades earlier unconfirmed subagent run signal", func(t *testing.T) {
		paths, st, _, _, brainDir := setup(t)
		rootID := "88888888-8888-8888-8888-888888888888"
		subID := "99999999-9999-9999-9999-999999999999"

		rootTranscript := writeTranscript(t, brainDir, rootID, []map[string]any{
			{"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nhi\n</USER_REQUEST>"},
		})
		missingSubTranscript := filepath.Join(brainDir, subID, ".system_generated", "logs", "transcript.jsonl")

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		subStdin, _ := json.Marshal(HookInput{
			ConversationID:    subID,
			TranscriptPath:    missingSubTranscript,
			ModelName:         "gemini-helium-high",
			TerminationReason: "ERROR",
			Error:             quotaErr,
		})
		if _, err := h.HandleStop(ctx, subStdin); err != nil {
			t.Fatalf("HandleStop(sub) error = %v", err)
		}
		if _, ok, _ := ReadSwitchSignal(paths, subID); !ok {
			t.Fatalf("expected initial unconfirmed sub signal file %s to exist", SignalPath(paths, subID))
		}

		rootStdin, _ := json.Marshal(HookInput{
			ConversationID:    rootID,
			TranscriptPath:    rootTranscript,
			ModelName:         "gemini-4-neon-xhigh",
			TerminationReason: "ERROR",
			Error:             quotaErr,
		})
		if _, err := h.HandleStop(ctx, rootStdin); err != nil {
			t.Fatalf("HandleStop(root) error = %v", err)
		}

		runSig, ok, err := ReadRunSwitchSignal(paths, "run-sdk-prefix")
		if err != nil || !ok || runSig.ConversationID != rootID {
			t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v), want ConversationID=%q", runSig, ok, err, rootID)
		}
		latestSig, ok, err := ReadLatestSwitchSignal(paths)
		if err != nil || !ok || latestSig.ConversationID != rootID {
			t.Fatalf("ReadLatestSwitchSignal() = (%+v, %v, %v), want ConversationID=%q", latestSig, ok, err, rootID)
		}
		if _, statErr := os.Stat(SignalPath(paths, subID)); !os.IsNotExist(statErr) {
			t.Fatalf("expected stale sub signal %s to be removed, statErr=%v", SignalPath(paths, subID), statErr)
		}
	})
}

func TestHandleStopModelChainAndStatusLinePoolCooldown(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 16, 30, 0, 0, time.UTC)
	orch := "gemini-pro-orchestrator-neon"
	claude := "claude-opus-5-5-high"

	mkDualAccount := func(email, tok, ref string, gemRem, p3Rem float64) domain.Account {
		acc := makeHookAccount(email, gemRem, tok, ref, now.Add(time.Hour))
		acc.Quota.Buckets = append(acc.Quota.Buckets, domain.QuotaBucket{
			GroupID: "3p-5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: p3Rem,
		})
		return acc
	}

	paths, st := setupIsolatedHookEnv(t)
	acc1 := mkDualAccount("acc1@example.com", "tok-1", "ref-1", 0.90, 1.00)
	acc2 := mkDualAccount("acc2@example.com", "tok-2", "ref-2", 0.80, 1.00)
	writeNativeToken(t, paths, acc1)
	if _, err := st.Update(ctx, func(s *domain.StoreState) error {
		s.ActiveKey = acc1.Key
		s.Accounts[acc1.Key] = acc1
		s.Accounts[acc2.Key] = acc2
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MULTI_ANTI_ACCOUNT", string(acc1.Key))
	t.Setenv("MULTI_ANTI_MODEL", orch)
	t.Setenv("MULTI_ANTI_MODEL_CHAIN", orch+","+claude)
	t.Setenv("MULTI_ANTI_FALLBACK_ORDER", string(domain.FallbackModelThenAccount))
	t.Setenv("MULTI_ANTI_RUN_ID", "run-chain")

	h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})

	step1Stdin, _ := json.Marshal(HookInput{
		ConversationID:    "conv-chain-1",
		ModelName:         "gemini-helium-xhigh",
		TerminationReason: "ERROR",
		Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 1h30m.",
	})
	if _, err := h.HandleStop(ctx, step1Stdin); err != nil {
		t.Fatalf("HandleStop(step1) error = %v", err)
	}

	sig1, ok, err := ReadRunSwitchSignal(paths, "run-chain")
	if err != nil || !ok || sig1.ToKey != acc1.Key || sig1.ToModel != claude || sig1.Pool != domain.Pool3P {
		t.Fatalf("step1 signal = (%+v, %v, %v), want ToKey=%q ToModel=%q Pool=3p", sig1, ok, err, acc1.Key, claude)
	}
	st1, _ := st.Load(ctx)
	if eff, _ := st1.Accounts[acc1.Key].EffectiveHealthForPool(domain.PoolGemini, now); eff != domain.HealthCooldown {
		t.Fatalf("acc1 gemini health = %q, want cooldown", eff)
	}
	if eff, _ := st1.Accounts[acc1.Key].EffectiveHealthForPool(domain.Pool3P, now); eff != domain.HealthReady {
		t.Fatalf("acc1 3p health = %q, want ready", eff)
	}
	if natID, _, hasNat := readNativeToken(paths); !hasNat || natID.Key != acc1.Key {
		t.Fatalf("native token unexpectedly swapped on same-account model switch: has=%v id=%+v", hasNat, natID)
	}

	sl, err := h.HandleStatusLine(ctx, nil)
	if err != nil {
		t.Fatalf("HandleStatusLine() error = %v", err)
	}
	if !strings.Contains(sl, "gemini cd 1h30m") {
		t.Fatalf("statusline missing gemini cd label:\n%s", sl)
	}

	dupStdin, _ := json.Marshal(HookInput{
		ConversationID:    "conv-chain-sub",
		ModelName:         "gemini-4-neon-xhigh",
		TerminationReason: "ERROR",
		Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 1h30m.",
	})
	dupOut, err := h.HandleStop(ctx, dupStdin)
	if err != nil {
		t.Fatalf("HandleStop(dup) error = %v", err)
	}
	if !strings.Contains(string(dupOut), "already switched model") {
		t.Fatalf("expected same-account dedup message, got %s", dupOut)
	}
	if sigDup, _, _ := ReadRunSwitchSignal(paths, "run-chain"); sigDup.ToKey != acc1.Key || sigDup.ToModel != claude {
		t.Fatalf("dup hook overwrote same-account signal: %+v", sigDup)
	}

	manualClaudeStdin, _ := json.Marshal(HookInput{
		ConversationID:    "conv-chain-1",
		ModelName:         claude,
		TerminationReason: "ERROR",
		Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 2h.",
	})
	if _, err := h.HandleStop(ctx, manualClaudeStdin); err != nil {
		t.Fatalf("HandleStop(manualClaude) error = %v", err)
	}
	sigAfterManual, ok, err := ReadRunSwitchSignal(paths, "run-chain")
	if err != nil || !ok || sigAfterManual.ToKey != acc2.Key || sigAfterManual.ToModel != orch || sigAfterManual.Pool != domain.PoolGemini {
		t.Fatalf("manual claude 429 signal = (%+v, %v, %v), want ToKey=%q ToModel=%q Pool=gemini", sigAfterManual, ok, err, acc2.Key, orch)
	}
	if natID, _, hasNat := readNativeToken(paths); !hasNat || natID.Key != acc2.Key {
		t.Fatalf("expected native token staged for acc2, got has=%v id=%+v", hasNat, natID)
	}

	for _, tc := range []struct {
		name string
		err  string
	}{
		{"401", "UNAUTHENTICATED: Token has been expired or revoked"},
		{"403", "Verification Required\nError ID: 96a1145b-5363-424a-a1ec-93c983eaac7c-9999"},
	} {
		t.Run("account-wide "+tc.name+" skips Claude", func(t *testing.T) {
			p2, s2 := setupIsolatedHookEnv(t)
			a1 := mkDualAccount("a1@example.com", "t1", "r1", 0.90, 1.00)
			a2 := mkDualAccount("a2@example.com", "t2", "r2", 0.80, 1.00)
			writeNativeToken(t, p2, a1)
			if _, err := s2.Update(ctx, func(s *domain.StoreState) error {
				s.ActiveKey = a1.Key
				s.Accounts[a1.Key] = a1
				s.Accounts[a2.Key] = a2
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			t.Setenv("MULTI_ANTI_ACCOUNT", string(a1.Key))
			t.Setenv("MULTI_ANTI_MODEL", orch)
			t.Setenv("MULTI_ANTI_RUN_ID", "run-auth-"+tc.name)
			h2 := NewHandler(HandlerConfig{Store: s2, Now: func() time.Time { return now }})
			in, _ := json.Marshal(HookInput{
				ConversationID:    "conv-auth-" + tc.name,
				ModelName:         orch,
				TerminationReason: "ERROR",
				Error:             tc.err,
			})
			if _, err := h2.HandleStop(ctx, in); err != nil {
				t.Fatalf("HandleStop(%s) error = %v", tc.name, err)
			}
			sig, ok, err := ReadRunSwitchSignal(p2, "run-auth-"+tc.name)
			if err != nil || !ok || sig.ToKey != a2.Key || sig.ToModel != orch {
				t.Fatalf("%s signal = (%+v, %v, %v), want ToKey=%q ToModel=%q", tc.name, sig, ok, err, a2.Key, orch)
			}
		})
	}
}

func TestHandleStopStayOnCurrentAndSessionStartStatusLinePoolCooldown(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	orch := "gemini-pro-orchestrator-neon"
	claude := "claude-opus-5-5-high"

	mkDual := func(email, tok, ref string, gemRem, p3Rem float64) domain.Account {
		acc := makeHookAccount(email, gemRem, tok, ref, now.Add(time.Hour))
		acc.Quota.Buckets = append(acc.Quota.Buckets, domain.QuotaBucket{
			GroupID: "3p-5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: p3Rem,
		})
		return acc
	}

	t.Run("rogue gemini subagent 429 while already on claude persists cooldown without switch signal", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		alice := mkDual("alice@example.com", "tok-a", "ref-a", 0.50, 1.00)
		bob := mkDual("bob@example.com", "tok-b", "ref-b", 0.80, 1.00)
		writeNativeToken(t, paths, alice)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = alice.Key
			s.Policy.ModelChain = []string{orch, claude}
			s.Policy.FallbackOrder = domain.FallbackModelThenAccount
			s.Accounts[alice.Key] = alice
			s.Accounts[bob.Key] = bob
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		t.Setenv("MULTI_ANTI_ACCOUNT", string(alice.Key))
		t.Setenv("MULTI_ANTI_MODEL", claude)
		t.Setenv("MULTI_ANTI_MODEL_CHAIN", orch+","+claude)
		t.Setenv("MULTI_ANTI_FALLBACK_ORDER", string(domain.FallbackModelThenAccount))
		t.Setenv("MULTI_ANTI_RUN_ID", "run-stay")

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		in, _ := json.Marshal(HookInput{
			ConversationID:    "conv-sub-gem",
			ModelName:         "gemini-helium-high",
			TerminationReason: "ERROR",
			Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 1h.",
		})
		out, err := h.HandleStop(ctx, in)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		var stopOut StopOutput
		if err := json.Unmarshal(out, &stopOut); err != nil {
			t.Fatal(err)
		}
		want := "staying on alice@example.com (claude-opus-5-5-high); gemini pool in cooldown"
		if !strings.Contains(stopOut.Reason, want) {
			t.Fatalf("StopOutput.Reason = %q, want substring %q", stopOut.Reason, want)
		}
		if _, ok, _ := ReadRunSwitchSignal(paths, "run-stay"); ok {
			t.Fatalf("expected no run switch signal on stayOnCurrent")
		}
		if _, ok, _ := ReadLatestSwitchSignal(paths); ok {
			t.Fatalf("expected no latest switch signal on stayOnCurrent")
		}
		after, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if after.LastSwitch != nil {
			t.Fatalf("expected LastSwitch to remain nil, got %+v", after.LastSwitch)
		}
		if eff, _ := after.Accounts[alice.Key].EffectiveHealthForPool(domain.PoolGemini, now); eff != domain.HealthCooldown {
			t.Fatalf("alice gemini health = %q, want cooldown", eff)
		}
		if eff, _ := after.Accounts[alice.Key].EffectiveHealthForPool(domain.Pool3P, now); eff != domain.HealthReady {
			t.Fatalf("alice 3p health = %q, want ready", eff)
		}
	})

	t.Run("HandleSessionStart counts partial-pool cooldown account ready under ModelChain", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		until := now.Add(45 * time.Minute)
		alice := mkDual("alice@example.com", "tok-a", "ref-a", 0.0, 1.00)
		alice.Health = domain.AccountHealth{Status: domain.HealthCooldown, CooldownUntil: &until, UpdatedAt: now}
		alice.PoolCooldowns = map[domain.QuotaPool]domain.PoolCooldown{
			domain.PoolGemini: {Reason: "429", Until: &until, UpdatedAt: now},
		}
		bob := mkDual("bob@example.com", "tok-b", "ref-b", 0.70, 1.00)
		writeNativeToken(t, paths, alice)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = alice.Key
			s.Policy.ModelChain = []string{orch, claude}
			s.Policy.FallbackOrder = domain.FallbackModelThenAccount
			s.Accounts[alice.Key] = alice
			s.Accounts[bob.Key] = bob
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MULTI_ANTI_MODEL", claude)
		t.Setenv("MULTI_ANTI_MODEL_CHAIN", "")
		t.Setenv("MULTI_ANTI_NO_REFRESH", "1")

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleSessionStart(ctx, []byte(`{"conversationId":"c-pool-cd","modelName":"gemini-pro-orchestrator-neon"}`))
		if err != nil {
			t.Fatalf("HandleSessionStart() error = %v", err)
		}
		s := string(out)
		for _, want := range []string{"[claude-opus-5-5-high]", "gemini cd", "100% remaining", "ready: 2/2"} {
			if !strings.Contains(s, want) {
				t.Fatalf("SessionStart output missing %q:\n%s", want, s)
			}
		}
	})

	t.Run("HandleStatusLine uses ModelChain with model ID and respects MULTI_ANTI_MODEL_CHAIN=none", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		alice := mkDual("alice@example.com", "tok-a", "ref-a", 0.0, 0.0)
		bob := mkDual("bob@example.com", "tok-b", "ref-b", 0.0, 1.00)
		writeNativeToken(t, paths, alice)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = alice.Key
			s.Policy.ModelChain = []string{orch, claude}
			s.Policy.FallbackOrder = domain.FallbackModelThenAccount
			s.Accounts[alice.Key] = alice
			s.Accounts[bob.Key] = bob
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MULTI_ANTI_MODEL_CHAIN", "")
		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		payload := []byte(`{"email":"alice@example.com","model":{"id":"gemini-pro-orchestrator-neon"}}`)
		out, err := h.HandleStatusLine(ctx, payload)
		if err != nil {
			t.Fatalf("HandleStatusLine() error = %v", err)
		}
		if !strings.Contains(out, "> bob@example.com") {
			t.Fatalf("expected bob marked next under ModelChain even with model ID set:\n%s", out)
		}

		t.Setenv("MULTI_ANTI_MODEL_CHAIN", "none")
		pinnedOut, err := h.HandleStatusLine(ctx, payload)
		if err != nil {
			t.Fatalf("HandleStatusLine(pinned) error = %v", err)
		}
		if strings.Contains(pinnedOut, "> bob@example.com") {
			t.Fatalf("expected pinned statusline to suppress ModelChain next marker:\n%s", pinnedOut)
		}
	})

	t.Run("HandleStatusLine sorts by ModelChain[0] even when model ID is claude", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		alice := mkDual("alice@example.com", "tok-a", "ref-a", 0.50, 0.20)
		bob := mkDual("bob@example.com", "tok-b", "ref-b", 0.90, 0.10)
		carol := mkDual("carol@example.com", "tok-c", "ref-c", 0.20, 0.95)
		writeNativeToken(t, paths, alice)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = alice.Key
			s.Policy.ModelChain = []string{orch, claude}
			s.Policy.FallbackOrder = domain.FallbackModelThenAccount
			s.Accounts[alice.Key] = alice
			s.Accounts[bob.Key] = bob
			s.Accounts[carol.Key] = carol
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MULTI_ANTI_MODEL_CHAIN", "")
		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		out, err := h.HandleStatusLine(ctx, []byte(`{"email":"alice@example.com","model":{"id":"claude-opus-5-5-high"}}`))
		if err != nil {
			t.Fatalf("HandleStatusLine() error = %v", err)
		}
		lines := strings.Split(out, "\n")
		if len(lines) < 4 || !strings.HasPrefix(lines[2], "> bob@example.com") {
			t.Fatalf("expected bob marked next using ModelChain[0]=gemini:\n%s", out)
		}
		if !strings.Contains(lines[3], "carol@example.com") {
			t.Fatalf("expected carol sorted after bob by ModelChain[0]=gemini:\n%s", out)
		}
	})

	t.Run("writeStopSwitchSignal preserves root ConversationID when unconfirmed subagent advances target", func(t *testing.T) {
		paths, _ := setupIsolatedHookEnv(t)
		t.Setenv("MULTI_ANTI_RUN_ID", "run-preserve-root")

		writeStopSwitchSignal(paths, domain.HookSwitchSignal{
			ConversationID: "root-conv-1111",
			FromKey:        "acc1@example.com",
			ToKey:          "acc1@example.com",
			FromModel:      orch,
			ToModel:        claude,
			Pool:           domain.Pool3P,
			Trigger:        domain.SwitchTriggerQuota,
			Reason:         "gemini 429",
			At:             now,
		}, true)
		writeStopSwitchSignal(paths, domain.HookSwitchSignal{
			ConversationID: "sub-conv-2222",
			FromKey:        "acc1@example.com",
			ToKey:          "acc2@example.com",
			FromModel:      orch,
			ToModel:        orch,
			Pool:           domain.PoolGemini,
			Trigger:        domain.SwitchTriggerQuota,
			Reason:         "claude 429",
			At:             now.Add(time.Second),
		}, false)

		sig, ok, err := ReadRunSwitchSignal(paths, "run-preserve-root")
		if err != nil || !ok {
			t.Fatalf("ReadRunSwitchSignal() = (%+v, %v, %v)", sig, ok, err)
		}
		if sig.ToKey != "acc2@example.com" || sig.ConversationID != "root-conv-1111" {
			t.Fatalf("expected target advanced to acc2 while preserving root-conv-1111, got %+v", sig)
		}
		if _, rootExists, _ := ReadSwitchSignal(paths, "root-conv-1111"); !rootExists {
			t.Fatalf("expected root-conv-1111 signal file preserved")
		}
	})
}

func TestHandleStopQuotaHardeningEdgeCases(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 16, 0, 0, 0, time.UTC)
	orch := "gemini-pro-orchestrator-neon"
	claude := "claude-opus-5-5-high"

	mkDual := func(email, tok, ref string, gem5h, gemWk, p3 float64) domain.Account {
		wkReset := now.Add(6 * 24 * time.Hour)
		h5Reset := now.Add(5 * time.Hour)
		acc := makeHookAccount(email, gem5h, tok, ref, now.Add(time.Hour))
		acc.Quota.Buckets = []domain.QuotaBucket{
			{GroupID: "gemini-5h", Pool: domain.PoolGemini, Window: domain.Window5h, RemainingFraction: gem5h, ResetAt: &h5Reset},
			{GroupID: "gemini-weekly", Pool: domain.PoolGemini, Window: domain.WindowWeekly, RemainingFraction: gemWk, ResetAt: &wkReset},
			{GroupID: "3p-5h", Pool: domain.Pool3P, Window: domain.Window5h, RemainingFraction: p3},
		}
		return acc
	}

	t.Run("capacity error uses short default cooldown and keeps buckets intact", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		acc1 := mkDual("acc1@example.com", "t1", "r1", 1.0, 0.85, 1.0)
		acc2 := mkDual("acc2@example.com", "t2", "r2", 0.90, 0.90, 1.0)
		writeNativeToken(t, paths, acc1)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = acc1.Key
			s.Policy.ModelChain = []string{orch, claude}
			s.Policy.FallbackOrder = domain.FallbackModelThenAccount
			s.Accounts[acc1.Key] = acc1
			s.Accounts[acc2.Key] = acc2
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MULTI_ANTI_ACCOUNT", string(acc1.Key))
		t.Setenv("MULTI_ANTI_MODEL", orch)
		t.Setenv("MULTI_ANTI_RUN_ID", "run-cap")
		t.Setenv("MULTI_ANTI_AUTO_RELAUNCH", "1")

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		in, _ := json.Marshal(HookInput{
			ConversationID:    "conv-cap",
			ModelName:         orch,
			TerminationReason: "ERROR",
			Error:             "MODEL_CAPACITY_EXHAUSTED: exhausted your capacity for this model",
		})
		if _, err := h.HandleStop(ctx, in); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		after, _ := st.Load(ctx)
		a1 := after.Accounts[acc1.Key]
		wantUntil := now.Add(domain.DefaultSelectionPolicy().CooldownDefault)
		pc := a1.PoolCooldowns[domain.PoolGemini]
		if pc.Until == nil || !pc.Until.Equal(wantUntil) {
			t.Fatalf("gemini cooldown until = %v, want %v (not 6d weekly reset)", pc.Until, wantUntil)
		}
		if a1.Quota.Buckets[0].RemainingFraction != 1.0 || a1.Quota.Buckets[1].RemainingFraction != 0.85 {
			t.Fatalf("capacity error wrongly zeroed buckets: %+v", a1.Quota.Buckets)
		}
	})

	t.Run("direct agy and no-auto-relaunch skip same-account model switch", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			runID       string
			autoRelaunch string
		}{
			{"direct agy", "", ""},
			{"no auto relaunch", "run-norelaunch", "0"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				paths, st := setupIsolatedHookEnv(t)
				acc1 := mkDual("acc1@example.com", "t1", "r1", 0.90, 0.90, 1.0)
				acc2 := mkDual("acc2@example.com", "t2", "r2", 0.80, 0.80, 1.0)
				writeNativeToken(t, paths, acc1)
				if _, err := st.Update(ctx, func(s *domain.StoreState) error {
					s.ActiveKey = acc1.Key
					s.Policy.ModelChain = []string{orch, claude}
					s.Policy.FallbackOrder = domain.FallbackModelThenAccount
					s.Accounts[acc1.Key] = acc1
					s.Accounts[acc2.Key] = acc2
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				t.Setenv("MULTI_ANTI_ACCOUNT", string(acc1.Key))
				t.Setenv("MULTI_ANTI_MODEL", orch)
				t.Setenv("MULTI_ANTI_RUN_ID", tc.runID)
				t.Setenv("MULTI_ANTI_AUTO_RELAUNCH", tc.autoRelaunch)

				h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
				in, _ := json.Marshal(HookInput{
					ConversationID:    "conv-direct",
					ModelName:         orch,
					TerminationReason: "ERROR",
					Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 1h.",
				})
				if _, err := h.HandleStop(ctx, in); err != nil {
					t.Fatalf("HandleStop() error = %v", err)
				}
				after, _ := st.Load(ctx)
				if after.ActiveKey != acc2.Key {
					t.Fatalf("ActiveKey = %q, want %q (account switch)", after.ActiveKey, acc2.Key)
				}
				natID, _, ok := readNativeToken(paths)
				if !ok || natID.Key != acc2.Key {
					t.Fatalf("native token = (%+v, %v), want %q", natID, ok, acc2.Key)
				}
			})
		}
	})

	t.Run("isolate mode enforces stopHookDedupWindow on stale conversation signal", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		acc1 := mkDual("acc1@example.com", "t1", "r1", 0.90, 0.90, 1.0)
		acc2 := mkDual("acc2@example.com", "t2", "r2", 0.80, 0.80, 1.0)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = acc1.Key
			s.Accounts[acc1.Key] = acc1
			s.Accounts[acc2.Key] = acc2
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := WriteSwitchSignal(paths, domain.HookSwitchSignal{
			ConversationID: "conv-stale",
			FromKey:        acc1.Key,
			ToKey:          acc2.Key,
			Pool:           domain.PoolGemini,
			Trigger:        domain.SwitchTriggerQuota,
			At:             now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MULTI_ANTI_ISOLATED", "1")
		t.Setenv("MULTI_ANTI_ACCOUNT", string(acc1.Key))
		t.Setenv("MULTI_ANTI_RUN_ID", "run-iso")

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		in, _ := json.Marshal(HookInput{
			ConversationID:    "conv-stale",
			ModelName:         orch,
			TerminationReason: "ERROR",
			Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 1h.",
		})
		out, err := h.HandleStop(ctx, in)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		if strings.Contains(string(out), "already switched") {
			t.Fatalf("isolate mode wrongly reused stale signal: %s", out)
		}
		sig, ok, _ := ReadRunSwitchSignal(paths, "run-iso")
		if !ok || sig.ToKey != acc2.Key || !sig.At.Equal(now) {
			t.Fatalf("expected fresh switch signal at %v, got (%+v, %v)", now, sig, ok)
		}
	})

	t.Run("matchReusableSignal compares pool rather than exact model name", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		acc1 := mkDual("acc1@example.com", "t1", "r1", 0.0, 0.0, 1.0)
		acc2 := mkDual("acc2@example.com", "t2", "r2", 0.85, 0.85, 1.0)
		writeNativeToken(t, paths, acc1)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = acc1.Key
			s.Policy.ModelChain = []string{orch, claude}
			s.Policy.FallbackOrder = domain.FallbackModelThenAccount
			s.Accounts[acc1.Key] = acc1
			s.Accounts[acc2.Key] = acc2
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MULTI_ANTI_ACCOUNT", string(acc1.Key))
		t.Setenv("MULTI_ANTI_MODEL", orch)
		t.Setenv("MULTI_ANTI_RUN_ID", "run-pool-dedup")
		t.Setenv("MULTI_ANTI_AUTO_RELAUNCH", "1")
		if err := WriteSwitchSignal(paths, domain.HookSwitchSignal{
			ConversationID: "conv-pd",
			FromKey:        acc1.Key,
			ToKey:          acc1.Key,
			FromModel:      orch,
			ToModel:        claude,
			Pool:           domain.Pool3P,
			Trigger:        domain.SwitchTriggerQuota,
			At:             now.Add(-2 * time.Second),
		}); err != nil {
			t.Fatal(err)
		}

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		in, _ := json.Marshal(HookInput{
			ConversationID:    "conv-pd",
			ModelName:         "claude-sonnet-5-5-high",
			TerminationReason: "ERROR",
			Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 1h.",
		})
		out, err := h.HandleStop(ctx, in)
		if err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		if strings.Contains(string(out), "already switched") {
			t.Fatalf("expected claude-sonnet failure in same 3p pool to advance off acc1, got %s", out)
		}
		sig, ok, _ := ReadRunSwitchSignal(paths, "run-pool-dedup")
		if !ok || sig.ToKey != acc2.Key {
			t.Fatalf("expected switch to acc2, got (%+v, %v)", sig, ok)
		}
	})

	t.Run("detectTranscriptTailSwitchError sees error behind SYSTEM_SDK lines and stops at USER_INPUT", func(t *testing.T) {
		tailBehindSDK := strings.Join([]string{
			`{"source":"MODEL","type":"ERROR","status":"ERROR","error":"RESOURCE_EXHAUSTED: Resets in 30m"}`,
			`{"source":"SYSTEM_SDK","type":"SYSTEM_MESSAGE","content":"hook notice 1"}`,
			`{"source":"SYSTEM_SDK","type":"SYSTEM_MESSAGE","content":"hook notice 2"}`,
		}, "\n")
		trig, dur, _ := detectTranscriptTailSwitchError(tailBehindSDK, now)
		if trig != domain.SwitchTriggerQuota || dur == nil || *dur != 30*time.Minute {
			t.Fatalf("behind SDK = (%q, %v), want (quota, 30m)", trig, dur)
		}

		tailAcrossTurn := strings.Join([]string{
			`{"source":"MODEL","type":"ERROR","status":"ERROR","error":"RESOURCE_EXHAUSTED: Resets in 30m"}`,
			`{"source":"USER_EXPLICIT","type":"USER_INPUT","content":"retry please"}`,
			`{"source":"SYSTEM_SDK","type":"SYSTEM_MESSAGE","content":"hook notice"}`,
		}, "\n")
		if trig, _, _ := detectTranscriptTailSwitchError(tailAcrossTurn, now); trig != "" {
			t.Fatalf("expected USER_EXPLICIT boundary to stop scan, got %q", trig)
		}

		tailAfterRecovered := strings.Join([]string{
			`{"source":"MODEL","type":"ERROR","status":"ERROR","error":"RESOURCE_EXHAUSTED: Resets in 30m"}`,
			`{"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"recovered"}`,
			`{"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","content":"still running"}`,
			`{"source":"MODEL","type":"ERROR","status":"ERROR","error":"exit status 1: build failed"}`,
		}, "\n")
		if trig, _, _ := detectTranscriptTailSwitchError(tailAfterRecovered, now); trig != "" {
			t.Fatalf("expected non-error MODEL steps to stop tail scan before recovered error, got %q", trig)
		}
	})

	t.Run("same-account switch does not overwrite ActiveKey when native token moved", func(t *testing.T) {
		paths, st := setupIsolatedHookEnv(t)
		acc1 := mkDual("acc1@example.com", "t1", "r1", 0.90, 0.90, 1.0)
		acc2 := mkDual("acc2@example.com", "t2", "r2", 0.80, 0.80, 1.0)
		writeNativeToken(t, paths, acc2)
		if _, err := st.Update(ctx, func(s *domain.StoreState) error {
			s.ActiveKey = acc2.Key
			s.Policy.ModelChain = []string{orch, claude}
			s.Policy.FallbackOrder = domain.FallbackModelThenAccount
			s.Accounts[acc1.Key] = acc1
			s.Accounts[acc2.Key] = acc2
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MULTI_ANTI_ACCOUNT", string(acc1.Key))
		t.Setenv("MULTI_ANTI_MODEL", orch)
		t.Setenv("MULTI_ANTI_RUN_ID", "run-keep-active")
		t.Setenv("MULTI_ANTI_AUTO_RELAUNCH", "1")

		h := NewHandler(HandlerConfig{Store: st, Now: func() time.Time { return now }})
		in, _ := json.Marshal(HookInput{
			ConversationID:    "conv-keep",
			ModelName:         orch,
			TerminationReason: "ERROR",
			Error:             "RESOURCE_EXHAUSTED (code 429): Individual quota reached. Resets in 1h.",
		})
		if _, err := h.HandleStop(ctx, in); err != nil {
			t.Fatalf("HandleStop() error = %v", err)
		}
		after, _ := st.Load(ctx)
		if after.ActiveKey != acc2.Key {
			t.Fatalf("ActiveKey overwritten to %q, want %q", after.ActiveKey, acc2.Key)
		}
	})
}
