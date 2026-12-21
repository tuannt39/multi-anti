package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"sync"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/platform"
)

// ErrNoNativeBackup is returned by RestoreNativeBackup when no native backup has been captured.
var ErrNoNativeBackup = errors.New("no native backup recorded")

const legacyPoolGeminiArgon domain.QuotaPool = "gemini-argon"

// Store manages serialized persistent state and native token backups.
type Store interface {
	Paths() platform.Paths
	Load(ctx context.Context) (domain.StoreState, error)
	Update(ctx context.Context, fn func(*domain.StoreState) error) (domain.StoreState, error)
	EnsureNativeBackup(ctx context.Context) (domain.NativeBackupRecord, error)
	RestoreNativeBackup(ctx context.Context) (domain.NativeBackupRecord, error)
}

// FileStore persists StoreState as JSON in Paths.StateFile(), serialized via Paths.StateLockFile().
type FileStore struct {
	paths platform.Paths
}

// NewFileStore constructs a FileStore bound to paths.
func NewFileStore(paths platform.Paths) *FileStore {
	return &FileStore{paths: paths}
}

// Paths returns the resolved filesystem paths used by this store.
func (s *FileStore) Paths() platform.Paths {
	return s.paths
}

type noSyncContextKey struct{}
type tryLockContextKey struct{}

// WithNoSync returns a context that instructs FileStore.Update to commit state.json
// via atomic rename without fsync/dirsync so latency-bounded hooks avoid disk flush stalls.
func WithNoSync(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, noSyncContextKey{}, true)
}

func isNoSyncContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(noSyncContextKey{}).(bool)
	return v
}

// WithTryLock returns a context that instructs FileStore.Update to attempt acquiring
// the state lock once without blocking, failing immediately with platform.ErrLockBusy if contended.
func WithTryLock(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, tryLockContextKey{}, true)
}

func isTryLockContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(tryLockContextKey{}).(bool)
	return v
}

// Load reads and validates the persisted StoreState directly from state.json.
// Writes replace state.json via atomic rename, so reads observe a complete snapshot
// without blocking on writers performing disk flushes.
// If state.json does not exist yet, it returns an initialized default StoreState.
func (s *FileStore) Load(ctx context.Context) (domain.StoreState, error) {
	if err := ctx.Err(); err != nil {
		return domain.StoreState{}, err
	}
	state, _, err := s.readStateRawLocked(ctx)
	return state, err
}

// Update runs fn against the latest StoreState under an exclusive file lock,
// increments Generation, validates invariants, and writes state.json atomically.
func (s *FileStore) Update(ctx context.Context, fn func(*domain.StoreState) error) (domain.StoreState, error) {
	if fn == nil {
		return domain.StoreState{}, errors.New("store update: nil callback")
	}

	lockFn := platform.WithFileLock
	if isTryLockContext(ctx) {
		lockFn = platform.WithTryFileLock
	}
	var updated domain.StoreState
	err := lockFn(ctx, s.paths.StateLockFile(), false, func() error {
		state, origRaw, readErr := s.readStateRawLocked(ctx)
		if readErr != nil {
			return readErr
		}
		prevGen := state.Generation

		if err := fn(&state); err != nil {
			return err
		}

		normalizeState(&state)
		state.Generation = prevGen + 1
		if err := validateState(&state); err != nil {
			return err
		}
		if err := s.writeStateLocked(ctx, state, origRaw, !isNoSyncContext(ctx)); err != nil {
			return err
		}
		updated = state
		return nil
	})
	if err != nil {
		return domain.StoreState{}, err
	}
	return updated, nil
}

func (s *FileStore) readStateRawLocked(ctx context.Context) (domain.StoreState, []byte, error) {
	raw, err := platform.ReadFileAtomicContext(ctx, s.paths.StateFile())
	if err != nil {
		if os.IsNotExist(err) {
			return domain.StoreState{
				SchemaVersion: domain.CurrentSchemaVersion,
				Policy:        domain.DefaultSelectionPolicy(),
				Accounts:      make(map[domain.AccountKey]domain.Account),
			}, nil, nil
		}
		return domain.StoreState{}, nil, fmt.Errorf("read state file %q: %w", s.paths.StateFile(), err)
	}

	if len(bytes.TrimSpace(raw)) == 0 {
		return domain.StoreState{}, nil, fmt.Errorf("parse state file %q: empty file", s.paths.StateFile())
	}

	var state domain.StoreState
	if err := json.Unmarshal(raw, &state); err != nil {
		return domain.StoreState{}, nil, fmt.Errorf("parse state file %q: %w", s.paths.StateFile(), err)
	}

	normalizeState(&state)
	if err := validateState(&state); err != nil {
		return domain.StoreState{}, nil, fmt.Errorf("invalid state file %q: %w", s.paths.StateFile(), err)
	}
	return state, raw, nil
}

type storeKnownFields struct {
	top     map[string]bool
	policy  map[string]bool
	account map[string]bool
}

var (
	knownFieldsOnce sync.Once
	cachedFields    storeKnownFields
)

func knownJSONFieldSets() storeKnownFields {
	knownFieldsOnce.Do(func() {
		cachedFields = storeKnownFields{
			top:     structJSONFields(reflect.TypeOf(domain.StoreState{})),
			policy:  structJSONFields(reflect.TypeOf(domain.SelectionPolicy{})),
			account: structJSONFields(reflect.TypeOf(domain.Account{})),
		}
	})
	return cachedFields
}

func structJSONFields(t reflect.Type) map[string]bool {
	fields := make(map[string]bool, t.NumField())
	for i := range t.NumField() {
		tag := t.Field(i).Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			name = t.Field(i).Name
		}
		fields[name] = true
	}
	return fields
}

func mergeUnknownObjectFields(dst, orig map[string]json.RawMessage, known map[string]bool) bool {
	changed := false
	for k, v := range orig {
		if !known[k] {
			dst[k] = v
			changed = true
		}
	}
	return changed
}

func mergeUnknownStateFields(marshaled, origRaw []byte) []byte {
	if len(origRaw) == 0 {
		return marshaled
	}
	var origTop, dstTop map[string]json.RawMessage
	if err := json.Unmarshal(origRaw, &origTop); err != nil {
		return marshaled
	}
	if err := json.Unmarshal(marshaled, &dstTop); err != nil {
		return marshaled
	}
	known := knownJSONFieldSets()
	changed := mergeUnknownObjectFields(dstTop, origTop, known.top)

	if origPolRaw, ok := origTop["policy"]; ok {
		if dstPolRaw, ok := dstTop["policy"]; ok {
			var origPol, dstPol map[string]json.RawMessage
			if json.Unmarshal(origPolRaw, &origPol) == nil && json.Unmarshal(dstPolRaw, &dstPol) == nil {
				if mergeUnknownObjectFields(dstPol, origPol, known.policy) {
					if mergedPol, err := json.Marshal(dstPol); err == nil {
						dstTop["policy"] = mergedPol
						changed = true
					}
				}
			}
		}
	}

	if origAccsRaw, ok := origTop["accounts"]; ok {
		if dstAccsRaw, ok := dstTop["accounts"]; ok {
			var origAccs, dstAccs map[string]json.RawMessage
			if json.Unmarshal(origAccsRaw, &origAccs) == nil && json.Unmarshal(dstAccsRaw, &dstAccs) == nil {
				accsChanged := false
				for key, origAccRaw := range origAccs {
					dstAccRaw, exists := dstAccs[key]
					if !exists {
						continue
					}
					var origAcc, dstAcc map[string]json.RawMessage
					if json.Unmarshal(origAccRaw, &origAcc) == nil && json.Unmarshal(dstAccRaw, &dstAcc) == nil {
						if mergeUnknownObjectFields(dstAcc, origAcc, known.account) {
							if mergedAcc, err := json.Marshal(dstAcc); err == nil {
								dstAccs[key] = mergedAcc
								accsChanged = true
							}
						}
					}
				}
				if accsChanged {
					if mergedAccs, err := json.Marshal(dstAccs); err == nil {
						dstTop["accounts"] = mergedAccs
						changed = true
					}
				}
			}
		}
	}

	if !changed {
		return marshaled
	}
	merged, err := json.MarshalIndent(dstTop, "", "  ")
	if err != nil {
		return marshaled
	}
	return append(merged, '\n')
}

func (s *FileStore) writeStateLocked(ctx context.Context, state domain.StoreState, origRaw []byte, syncDisk bool) error {
	if err := platform.EnsurePrivateDir(s.paths.DataDir()); err != nil {
		return fmt.Errorf("ensure data dir %q: %w", s.paths.DataDir(), err)
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	data = append(data, '\n')
	data = mergeUnknownStateFields(data, origRaw)
	if syncDisk {
		return platform.WriteFileAtomic(s.paths.StateFile(), data, true)
	}
	return platform.WriteFileAtomicNoSyncContext(ctx, s.paths.StateFile(), data, true)
}

func normalizeState(state *domain.StoreState) {
	if state.Accounts == nil {
		state.Accounts = make(map[domain.AccountKey]domain.Account)
	}
	state.Policy = backfillPolicy(state.Policy)
	state.Policy.ModelChain = domain.NormalizeModelChain(state.Policy.ModelChain)
	state.Policy.FallbackOrder = domain.FallbackOrder(strings.ToLower(strings.TrimSpace(string(state.Policy.FallbackOrder))))
	if state.Policy.TargetPool == legacyPoolGeminiArgon {
		state.Policy.TargetPool = domain.PoolGemini
	}
	if state.LastSwitch != nil && state.LastSwitch.Pool == legacyPoolGeminiArgon {
		lsCopy := *state.LastSwitch
		lsCopy.Pool = domain.PoolGemini
		state.LastSwitch = &lsCopy
	}
	for k, acc := range state.Accounts {
		if acc.Quota == nil || len(acc.Quota.Buckets) == 0 {
			continue
		}
		hasLegacy := false
		for _, b := range acc.Quota.Buckets {
			if b.Pool == legacyPoolGeminiArgon {
				hasLegacy = true
				break
			}
		}
		if !hasLegacy {
			continue
		}
		filtered := make([]domain.QuotaBucket, 0, len(acc.Quota.Buckets))
		for _, b := range acc.Quota.Buckets {
			if b.Pool != legacyPoolGeminiArgon {
				filtered = append(filtered, b)
			}
		}
		snapCopy := *acc.Quota
		snapCopy.Buckets = filtered
		acc.Quota = &snapCopy
		state.Accounts[k] = acc
	}
}

func backfillPolicy(p domain.SelectionPolicy) domain.SelectionPolicy {
	def := domain.DefaultSelectionPolicy()
	if p.Mode == "" && p.TargetPool == "" && len(p.ModelChain) == 0 && p.FallbackOrder == "" &&
		p.MinRemainingThreshold == 0 && p.CooldownDefault == 0 && p.RefreshSkew == 0 {
		return def
	}
	if p.Mode == "" {
		p.Mode = def.Mode
	}
	if p.CooldownDefault <= 0 {
		p.CooldownDefault = def.CooldownDefault
	}
	if p.RefreshSkew <= 0 {
		p.RefreshSkew = def.RefreshSkew
	}
	return p
}

func validateState(state *domain.StoreState) error {
	if state.SchemaVersion != domain.CurrentSchemaVersion {
		return fmt.Errorf("unsupported schema_version %d", state.SchemaVersion)
	}
	if !state.Policy.Mode.IsValid() {
		return fmt.Errorf("invalid selection mode %q", state.Policy.Mode)
	}
	if state.Policy.TargetPool != "" && !state.Policy.TargetPool.IsValid() {
		return fmt.Errorf("invalid target pool %q", state.Policy.TargetPool)
	}
	if !state.Policy.FallbackOrder.IsValid() {
		return fmt.Errorf("invalid fallback_order %q", state.Policy.FallbackOrder)
	}
	if math.IsNaN(state.Policy.MinRemainingThreshold) || state.Policy.MinRemainingThreshold < 0 || state.Policy.MinRemainingThreshold > 1 {
		return fmt.Errorf("invalid min_remaining_threshold %v", state.Policy.MinRemainingThreshold)
	}
	if state.ActiveKey != "" {
		if _, ok := state.Accounts[state.ActiveKey]; !ok {
			return fmt.Errorf("active_key %q missing from accounts", state.ActiveKey)
		}
	}
	for k, acc := range state.Accounts {
		if strings.TrimSpace(string(k)) == "" {
			return errors.New("accounts contains empty key")
		}
		if acc.Key != k {
			return fmt.Errorf("account key mismatch: map key %q != account.key %q", k, acc.Key)
		}
		if !acc.Health.Status.IsValid() {
			return fmt.Errorf("account %q has invalid health status %q", k, acc.Health.Status)
		}
		for p := range acc.PoolCooldowns {
			if !p.IsValid() {
				return fmt.Errorf("account %q has invalid pool_cooldowns key %q", k, p)
			}
		}
	}
	if state.NativeBackup != nil && state.NativeBackup.HadFile && strings.TrimSpace(state.NativeBackup.BackupPath) == "" {
		return errors.New("native_backup has had_file=true with empty backup_path")
	}
	return nil
}
