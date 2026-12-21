package domain

import (
	"errors"
	"strings"
	"time"
)

// CurrentSchemaVersion is the persisted state.json schema version.
const CurrentSchemaVersion = 1

// ErrMissingIdentity indicates neither an email nor an account ID was supplied.
var ErrMissingIdentity = errors.New("missing account identity: email or account_id required")

// AccountKey uniquely identifies a managed Antigravity account.
type AccountKey string

// NormalizeAccountKey derives a canonical AccountKey from email or accountID.
func NormalizeAccountKey(email, accountID string) (AccountKey, error) {
	if cleanEmail := strings.ToLower(strings.TrimSpace(email)); cleanEmail != "" {
		return AccountKey(cleanEmail), nil
	}
	if cleanID := strings.TrimSpace(accountID); cleanID != "" {
		return AccountKey("id:" + cleanID), nil
	}
	return "", ErrMissingIdentity
}

// AccountIdentity holds the identifying metadata for an account.
type AccountIdentity struct {
	Key         AccountKey `json:"key"`
	Email       string     `json:"email,omitempty"`
	AccountID   string     `json:"account_id,omitempty"`
	DisplayName string     `json:"display_name,omitempty"`
}

// HealthStatus represents the operational state of an account.
type HealthStatus string

const (
	HealthReady             HealthStatus = "ready"
	HealthCooldown          HealthStatus = "cooldown"
	HealthNeedsReauth       HealthStatus = "needs_reauth"
	HealthNeedsVerification HealthStatus = "needs_verification"
	HealthDisabled          HealthStatus = "disabled"
)

// IsValid reports whether s is a recognized HealthStatus value.
func (s HealthStatus) IsValid() bool {
	switch s {
	case HealthReady, HealthCooldown, HealthNeedsReauth, HealthNeedsVerification, HealthDisabled:
		return true
	default:
		return false
	}
}

// AccountHealth tracks account availability and active cooldown deadlines.
type AccountHealth struct {
	Status        HealthStatus `json:"status"`
	Reason        string       `json:"reason,omitempty"`
	CooldownUntil *time.Time   `json:"cooldown_until,omitempty"`
	UpdatedAt     time.Time    `json:"updated_at,omitzero"`
}

// PoolCooldown tracks a quota cooldown scoped to a single QuotaPool.
type PoolCooldown struct {
	Reason    string     `json:"reason,omitempty"`
	Until     *time.Time `json:"until,omitempty"`
	UpdatedAt time.Time  `json:"updated_at,omitzero"`
}

// EffectiveStatus resolves the account status at now, promoting expired cooldowns to ready.
func (h AccountHealth) EffectiveStatus(now time.Time) HealthStatus {
	if h.Status == HealthCooldown && h.CooldownUntil != nil && !now.Before(*h.CooldownUntil) {
		return HealthReady
	}
	return h.Status
}

// CanSelect reports whether the account is eligible for selection at now.
func (h AccountHealth) CanSelect(now time.Time) bool {
	return h.EffectiveStatus(now) == HealthReady
}

// AccountCredentials stores OAuth tokens and client metadata for an account.
type AccountCredentials struct {
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	Expiry       time.Time `json:"expiry,omitzero"`
	IDToken      string    `json:"id_token,omitempty"`
	ClientID     string    `json:"client_id,omitempty"`
}

// IsCredentialsFresher reports whether candidate carries newer auth state than cur.
func IsCredentialsFresher(cur, candidate AccountCredentials) bool {
	candAT := strings.TrimSpace(candidate.AccessToken)
	curAT := strings.TrimSpace(cur.AccessToken)
	if candAT != "" && curAT == "" {
		return true
	}
	if candAT != "" && candidate.Expiry.After(cur.Expiry) {
		return true
	}
	candRT := strings.TrimSpace(candidate.RefreshToken)
	curRT := strings.TrimSpace(cur.RefreshToken)
	if candRT != "" && candRT != curRT && !candidate.Expiry.Before(cur.Expiry) {
		return true
	}
	return false
}

// MergePreserving returns incoming while retaining c's ClientID, RefreshToken,
// and IDToken when the corresponding incoming fields are empty.
func (c AccountCredentials) MergePreserving(incoming AccountCredentials) AccountCredentials {
	merged := incoming
	if strings.TrimSpace(merged.ClientID) == "" {
		merged.ClientID = c.ClientID
	}
	if strings.TrimSpace(merged.RefreshToken) == "" {
		merged.RefreshToken = c.RefreshToken
	}
	if strings.TrimSpace(merged.IDToken) == "" {
		merged.IDToken = c.IDToken
	}
	return merged
}

// Account represents a managed Antigravity account and its persisted state.
type Account struct {
	Key           AccountKey                 `json:"key"`
	Email         string                     `json:"email,omitempty"`
	AccountID     string                     `json:"account_id,omitempty"`
	DisplayName   string                     `json:"display_name,omitempty"`
	Priority      int                        `json:"priority,omitempty"`
	Health        AccountHealth              `json:"health"`
	PoolCooldowns map[QuotaPool]PoolCooldown `json:"pool_cooldowns,omitempty"`
	Creds         AccountCredentials         `json:"creds"`
	Quota         *QuotaSnapshot             `json:"quota,omitempty"`
	AddedAt       time.Time                  `json:"added_at"`
	LastUsedAt    *time.Time                 `json:"last_used_at,omitempty"`
}

func copyTimeUTC(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

func earliestActivePoolCooldown(pcs map[QuotaPool]PoolCooldown, now time.Time) (active bool, earliest *time.Time) {
	hasUnbounded := false
	for _, pc := range pcs {
		if pc.Until != nil && !now.Before(*pc.Until) {
			continue
		}
		active = true
		if pc.Until == nil {
			hasUnbounded = true
			continue
		}
		if earliest == nil || pc.Until.Before(*earliest) {
			earliest = copyTimeUTC(pc.Until)
		}
	}
	if hasUnbounded {
		return true, nil
	}
	return active, earliest
}

// EffectiveHealthForPool resolves the account's operational status for pool at now.
// Account-wide blocks (disabled, needs_reauth, needs_verification) apply to every pool.
func (a Account) EffectiveHealthForPool(pool QuotaPool, now time.Time) (HealthStatus, *time.Time) {
	eff := a.Health.EffectiveStatus(now)
	switch eff {
	case HealthDisabled, HealthNeedsReauth, HealthNeedsVerification:
		return eff, nil
	}
	if pool != "" && pool != PoolOther && len(a.PoolCooldowns) > 0 {
		if pc, ok := a.PoolCooldowns[pool]; ok && (pc.Until == nil || now.Before(*pc.Until)) {
			return HealthCooldown, copyTimeUTC(pc.Until)
		}
		return HealthReady, nil
	}
	if len(a.PoolCooldowns) > 0 {
		if active, earliest := earliestActivePoolCooldown(a.PoolCooldowns, now); active {
			return HealthCooldown, earliest
		}
		return HealthReady, nil
	}
	if eff == HealthCooldown {
		return HealthCooldown, copyTimeUTC(a.Health.CooldownUntil)
	}
	return eff, nil
}

// ActivePoolCooldowns returns the subset of PoolCooldowns still active at now, or nil if none.
func (a Account) ActivePoolCooldowns(now time.Time) map[QuotaPool]PoolCooldown {
	if len(a.PoolCooldowns) == 0 {
		return nil
	}
	var out map[QuotaPool]PoolCooldown
	for p, pc := range a.PoolCooldowns {
		if pc.Until != nil && !now.Before(*pc.Until) {
			continue
		}
		if out == nil {
			out = make(map[QuotaPool]PoolCooldown, len(a.PoolCooldowns))
		}
		pc.Until = copyTimeUTC(pc.Until)
		out[p] = pc
	}
	return out
}

// PruneExpiredPoolCooldowns removes expired entries from PoolCooldowns and reconciles Health.CooldownUntil.
func (a *Account) PruneExpiredPoolCooldowns(now time.Time) bool {
	if len(a.PoolCooldowns) == 0 {
		return false
	}
	changed := false
	for p, pc := range a.PoolCooldowns {
		if pc.Until != nil && !now.Before(*pc.Until) {
			delete(a.PoolCooldowns, p)
			changed = true
		}
	}
	if len(a.PoolCooldowns) == 0 {
		a.PoolCooldowns = nil
		if a.Health.Status == HealthCooldown && a.Health.EffectiveStatus(now) == HealthReady {
			a.Health = AccountHealth{
				Status:    HealthReady,
				UpdatedAt: now,
			}
		}
		return changed
	}
	if a.Health.Status == HealthCooldown {
		_, earliest := earliestActivePoolCooldown(a.PoolCooldowns, now)
		a.Health.CooldownUntil = earliest
	}
	return changed
}

// NativeBackupRecord captures the original native agy token file state before multi-anti modifies it.
type NativeBackupRecord struct {
	CapturedAt time.Time `json:"captured_at"`
	SourcePath string    `json:"source_path"`
	BackupPath string    `json:"backup_path,omitempty"`
	SHA256     string    `json:"sha256,omitempty"`
	HadFile    bool      `json:"had_file"`
}

// SwitchTrigger identifies what failure class initiated a Stop-hook or headless account switch.
type SwitchTrigger string

const (
	SwitchTriggerQuota        SwitchTrigger = "quota"
	SwitchTriggerAuth         SwitchTrigger = "auth"
	SwitchTriggerVerification SwitchTrigger = "verification"
)

// HookSwitchSignal coordinates an account or model switch triggered by a Stop hook with the wrapper launcher.
type HookSwitchSignal struct {
	ConversationID string        `json:"conversation_id,omitempty"`
	RunID          string        `json:"run_id,omitempty"`
	RootConfirmed  bool          `json:"root_confirmed,omitempty"`
	FromKey        AccountKey    `json:"from_key,omitempty"`
	ToKey          AccountKey    `json:"to_key"`
	FromModel      string        `json:"from_model,omitempty"`
	ToModel        string        `json:"to_model,omitempty"`
	Pool           QuotaPool     `json:"pool,omitempty"`
	Trigger        SwitchTrigger `json:"trigger,omitempty"`
	Reason         string        `json:"reason,omitempty"`
	At             time.Time     `json:"at"`
}

// StoreState is the root persistent state saved in state.json.
type StoreState struct {
	SchemaVersion int                    `json:"schema_version"`
	Generation    uint64                 `json:"generation"`
	ActiveKey     AccountKey             `json:"active_key,omitempty"`
	Policy        SelectionPolicy        `json:"policy"`
	Accounts      map[AccountKey]Account `json:"accounts"`
	NativeBackup  *NativeBackupRecord    `json:"native_backup,omitempty"`
	LastSwitch    *SwitchAuditEntry      `json:"last_switch,omitempty"`
}

// ResolveTargetPool infers the QuotaPool for targetModel using a's quota snapshot,
// falling back to policyPool when targetModel is empty or unrecognized.
func (a Account) ResolveTargetPool(policyPool QuotaPool, targetModel string) QuotaPool {
	if model := strings.TrimSpace(targetModel); model != "" {
		if a.Quota != nil {
			if p := a.Quota.InferPoolForModel(model); p != PoolOther {
				return p
			}
		}
		if p := (QuotaSnapshot{}).InferPoolForModel(model); p != PoolOther {
			return p
		}
	}
	return policyPool
}

// ResolveTargetPool selects the effective QuotaPool for explicitPool or targetModel,
// falling back to s.Policy.TargetPool.
func (s StoreState) ResolveTargetPool(explicitPool QuotaPool, targetModel string) QuotaPool {
	if explicitPool != "" {
		return explicitPool
	}
	if model := strings.TrimSpace(targetModel); model != "" {
		if p := (QuotaSnapshot{}).InferPoolForModel(model); p != PoolOther {
			return p
		}
		for _, acc := range s.Accounts {
			if acc.Quota == nil {
				continue
			}
			if p := acc.Quota.InferPoolForModel(model); p != PoolOther {
				return p
			}
		}
	}
	return s.Policy.TargetPool
}

// FindAccount looks up an account by exact key first, then case-insensitive email.
func (s StoreState) FindAccount(key AccountKey, email string) (AccountKey, Account, bool) {
	if acc, ok := s.Accounts[key]; ok {
		return key, acc, true
	}
	if clean := strings.TrimSpace(email); clean != "" {
		for k, acc := range s.Accounts {
			if strings.EqualFold(strings.TrimSpace(acc.Email), clean) {
				return k, acc, true
			}
		}
	}
	return "", Account{}, false
}
