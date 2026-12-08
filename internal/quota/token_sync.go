package quota

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/platform"
	"github.com/tuannt/multi-anti/internal/store"
)

var errNativeTokenNotFresher = errors.New("native token not fresher")

// TokenSyncOptions controls how a token file written by agy is synchronized into the store.
type TokenSyncOptions struct {
	ExpectedEmail string
	SetActive     bool
	RecordUsed    bool
	Now           time.Time
	InitialState  *domain.StoreState
}

// UpsertTokenFromFile enrolls a new account or updates fresher credentials from tokenPath into st.
func UpsertTokenFromFile(ctx context.Context, st store.Store, tokenPath string, opts TokenSyncOptions) (domain.AccountKey, bool, error) {
	if st == nil || strings.TrimSpace(tokenPath) == "" {
		return "", false, nil
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	raw, err := platform.ReadFileAtomicContext(ctx, tokenPath)
	if err != nil {
		return "", false, nil
	}
	decodedID, decodedCreds, err := oauth.DecodeAgyTokenFile(raw)
	if err != nil {
		return "", false, nil
	}
	if !tokenIdentityMatchesExpectedEmail(decodedID, opts.ExpectedEmail) {
		return "", false, nil
	}

	var state domain.StoreState
	if opts.InitialState != nil {
		state = *opts.InitialState
	} else {
		var loadErr error
		state, loadErr = st.Load(ctx)
		if loadErr != nil {
			return "", false, loadErr
		}
	}
	if targetKey, cur, exists := state.FindAccount(decodedID.Key, decodedID.Email); exists {
		if !accountNeedsTokenSync(cur, decodedID, decodedCreds, state.ActiveKey, opts, now) {
			return targetKey, false, nil
		}
	}

	var resultKey domain.AccountKey
	changed := false
	_, updErr := st.Update(ctx, func(s *domain.StoreState) error {
		k, acc, exists := s.FindAccount(decodedID.Key, decodedID.Email)
		if !exists {
			resultKey = decodedID.Key
			newAcc := domain.Account{
				Key:         decodedID.Key,
				Email:       strings.TrimSpace(decodedID.Email),
				AccountID:   strings.TrimSpace(decodedID.AccountID),
				DisplayName: strings.TrimSpace(decodedID.DisplayName),
				Health: domain.AccountHealth{
					Status:    domain.HealthReady,
					UpdatedAt: now,
				},
				Creds:   decodedCreds,
				AddedAt: now,
			}
			if opts.RecordUsed {
				usedAt := now
				newAcc.LastUsedAt = &usedAt
			}
			if s.Accounts == nil {
				s.Accounts = make(map[domain.AccountKey]domain.Account)
			}
			s.Accounts[decodedID.Key] = newAcc
			if opts.SetActive || s.ActiveKey == "" {
				s.ActiveKey = decodedID.Key
			}
			changed = true
			return nil
		}

		resultKey = k
		if !accountNeedsTokenSync(acc, decodedID, decodedCreds, s.ActiveKey, opts, now) {
			return errNativeTokenNotFresher
		}
		if domain.IsCredentialsFresher(acc.Creds, decodedCreds) {
			MergeNativeCredentials(&acc, decodedCreds, now)
		} else if acc.Health.Status == domain.HealthNeedsReauth && !oauth.NeedsRefresh(decodedCreds, 0, now) {
			acc.Health = domain.AccountHealth{
				Status:    domain.HealthReady,
				UpdatedAt: now,
			}
			if acc.Quota != nil && acc.Quota.FetchError != "" {
				qCopy := *acc.Quota
				qCopy.FetchError = ""
				acc.Quota = &qCopy
			}
		}
		if acc.Email == "" && strings.TrimSpace(decodedID.Email) != "" {
			acc.Email = strings.TrimSpace(decodedID.Email)
		}
		if acc.AccountID == "" && strings.TrimSpace(decodedID.AccountID) != "" {
			acc.AccountID = strings.TrimSpace(decodedID.AccountID)
		}
		if acc.DisplayName == "" && strings.TrimSpace(decodedID.DisplayName) != "" {
			acc.DisplayName = strings.TrimSpace(decodedID.DisplayName)
		}
		if opts.RecordUsed && (acc.LastUsedAt == nil || !acc.LastUsedAt.Equal(now)) {
			usedAt := now
			acc.LastUsedAt = &usedAt
		}
		s.Accounts[k] = acc
		if opts.SetActive {
			s.ActiveKey = k
		}
		changed = true
		return nil
	})
	if errors.Is(updErr, errNativeTokenNotFresher) {
		return resultKey, false, nil
	}
	if updErr != nil {
		return "", false, updErr
	}
	return resultKey, changed, nil
}

// ClearActiveKeyIfLoggedOut clears ActiveKey while preserving all stored accounts
// when the native token file has been deleted (for example by agy /logout).
func ClearActiveKeyIfLoggedOut(ctx context.Context, st store.Store, tokenPath string, onlyIfActiveKey domain.AccountKey) (bool, error) {
	if st == nil || strings.TrimSpace(tokenPath) == "" {
		return false, nil
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		return false, nil
	}

	state, err := st.Load(ctx)
	if err != nil {
		return false, err
	}
	if state.ActiveKey == "" || (onlyIfActiveKey != "" && state.ActiveKey != onlyIfActiveKey) {
		return false, nil
	}

	cleared := false
	_, updErr := st.Update(ctx, func(s *domain.StoreState) error {
		if _, statErr := os.Stat(tokenPath); !os.IsNotExist(statErr) {
			return errNativeTokenNotFresher
		}
		if s.ActiveKey == "" || (onlyIfActiveKey != "" && s.ActiveKey != onlyIfActiveKey) {
			return errNativeTokenNotFresher
		}
		s.ActiveKey = ""
		cleared = true
		return nil
	})
	if errors.Is(updErr, errNativeTokenNotFresher) {
		return false, nil
	}
	if updErr != nil {
		return false, updErr
	}
	return cleared, nil
}

// SyncNativeTokenIfFresher imports fresher credentials written by agy into NativeAgyTokenPath()
// for an already managed account before multi-anti overwrites the staged token or renders state.
func SyncNativeTokenIfFresher(ctx context.Context, st store.Store, now time.Time) (bool, error) {
	if st == nil {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	raw, err := platform.ReadFileAtomicContext(ctx, st.Paths().NativeAgyTokenPath())
	if err != nil {
		return false, nil
	}
	decodedID, decodedCreds, err := oauth.DecodeAgyTokenFile(raw)
	if err != nil {
		return false, nil
	}

	state, err := st.Load(ctx)
	if err != nil || len(state.Accounts) == 0 {
		return false, err
	}
	targetKey, cur, ok := state.FindAccount(decodedID.Key, decodedID.Email)
	if !ok || !domain.IsCredentialsFresher(cur.Creds, decodedCreds) {
		return false, nil
	}

	changed := false
	_, updErr := st.Update(ctx, func(s *domain.StoreState) error {
		k, acc, exists := s.FindAccount(decodedID.Key, decodedID.Email)
		if !exists {
			return errNativeTokenNotFresher
		}
		targetKey = k
		if !domain.IsCredentialsFresher(acc.Creds, decodedCreds) {
			return errNativeTokenNotFresher
		}

		MergeNativeCredentials(&acc, decodedCreds, now)
		s.Accounts[targetKey] = acc
		changed = true
		return nil
	})
	if errors.Is(updErr, errNativeTokenNotFresher) {
		return false, nil
	}
	if updErr != nil {
		return false, updErr
	}
	return changed, nil
}

// MergeNativeCredentials updates acc credentials with decodedCreds while preserving existing
// client metadata, clearing needs_reauth, and clearing resolved fetch errors.
func MergeNativeCredentials(acc *domain.Account, decodedCreds domain.AccountCredentials, now time.Time) {
	merged := acc.Creds.MergePreserving(decodedCreds)
	acc.Creds = merged
	if acc.Health.Status == domain.HealthNeedsReauth {
		acc.Health = domain.AccountHealth{
			Status:    domain.HealthReady,
			UpdatedAt: now,
		}
	}
	if acc.Quota != nil && acc.Quota.FetchError != "" && !oauth.NeedsRefresh(merged, 0, now) {
		qCopy := *acc.Quota
		qCopy.FetchError = ""
		acc.Quota = &qCopy
	}
}

func tokenIdentityMatchesExpectedEmail(id domain.AccountIdentity, expectedEmail string) bool {
	wantEmail := strings.TrimSpace(expectedEmail)
	if wantEmail == "" {
		return true
	}
	if e := strings.TrimSpace(id.Email); e != "" && strings.EqualFold(e, wantEmail) {
		return true
	}
	wantKey, err := domain.NormalizeAccountKey(wantEmail, "")
	return err == nil && id.Key == wantKey
}

func accountNeedsTokenSync(
	acc domain.Account,
	decodedID domain.AccountIdentity,
	decodedCreds domain.AccountCredentials,
	activeKey domain.AccountKey,
	opts TokenSyncOptions,
	now time.Time,
) bool {
	if domain.IsCredentialsFresher(acc.Creds, decodedCreds) {
		return true
	}
	if acc.Health.Status == domain.HealthNeedsReauth && !oauth.NeedsRefresh(decodedCreds, 0, now) {
		return true
	}
	if (acc.Email == "" && strings.TrimSpace(decodedID.Email) != "") ||
		(acc.AccountID == "" && strings.TrimSpace(decodedID.AccountID) != "") ||
		(acc.DisplayName == "" && strings.TrimSpace(decodedID.DisplayName) != "") {
		return true
	}
	if opts.SetActive && activeKey != acc.Key {
		return true
	}
	if opts.RecordUsed && (acc.LastUsedAt == nil || !acc.LastUsedAt.Equal(now)) {
		return true
	}
	return false
}
