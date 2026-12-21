package hook

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/platform"
)

// LatestSignalPath returns the path to the most recent Stop-hook switch signal file.
func LatestSignalPath(paths platform.Paths) string {
	return filepath.Join(paths.SignalsDir(), "latest.json")
}

func sanitizeSignalSlug(raw, prefix string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	slug := strings.Trim(b.String(), "_")
	if slug == "" || len(slug) > 64 {
		sum := sha256.Sum256([]byte(raw))
		slug = fmt.Sprintf("%s-%x", prefix, sum[:8])
	}
	return slug
}

// SignalPath returns the signal file path scoped to conversationID inside SignalsDir.
func SignalPath(paths platform.Paths, conversationID string) string {
	clean := strings.TrimSpace(conversationID)
	if clean == "" {
		return LatestSignalPath(paths)
	}
	return filepath.Join(paths.SignalsDir(), sanitizeSignalSlug(clean, "conv")+".json")
}

// WriteSwitchSignal atomically persists sig to any active MULTI_ANTI_RUN_ID per-run signal file,
// latest.json, and any scoped conversationId file without fsync/dirsync.
func WriteSwitchSignal(paths platform.Paths, sig domain.HookSwitchSignal) error {
	if err := platform.EnsurePrivateDir(paths.SignalsDir()); err != nil {
		return fmt.Errorf("ensure signals dir %q: %w", paths.SignalsDir(), err)
	}
	runID := strings.TrimSpace(os.Getenv("MULTI_ANTI_RUN_ID"))
	if strings.TrimSpace(sig.RunID) == "" && runID != "" {
		sig.RunID = runID
	}
	data, err := json.MarshalIndent(sig, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal switch signal: %w", err)
	}
	data = append(data, '\n')

	if runPath := RunSignalPath(paths, runID); runPath != "" {
		if err := platform.WriteFileAtomicNoSync(runPath, data, true); err != nil {
			return err
		}
	}
	if err := platform.WriteFileAtomicNoSync(LatestSignalPath(paths), data, true); err != nil {
		return err
	}
	if cid := strings.TrimSpace(sig.ConversationID); cid != "" {
		if err := platform.WriteFileAtomicNoSync(SignalPath(paths, cid), data, true); err != nil {
			return err
		}
	}
	return nil
}

// ReadLatestSwitchSignal reads the latest Stop-hook switch signal if present.
func ReadLatestSwitchSignal(paths platform.Paths) (domain.HookSwitchSignal, bool, error) {
	return readSignalFile(LatestSignalPath(paths))
}

// ReadSwitchSignal reads the switch signal for conversationID, returning (zero, false, nil) when absent.
func ReadSwitchSignal(paths platform.Paths, conversationID string) (domain.HookSwitchSignal, bool, error) {
	return readSignalFile(SignalPath(paths, conversationID))
}

func readSignalFile(path string) (domain.HookSwitchSignal, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return domain.HookSwitchSignal{}, false, nil
		}
		return domain.HookSwitchSignal{}, false, fmt.Errorf("read switch signal %q: %w", path, err)
	}
	var sig domain.HookSwitchSignal
	if err := json.Unmarshal(raw, &sig); err != nil {
		return domain.HookSwitchSignal{}, false, fmt.Errorf("parse switch signal %q: %w", path, err)
	}
	return sig, true, nil
}

// RunSignalPath returns the per-run Stop-hook switch signal file path under SignalsDir.
func RunSignalPath(paths platform.Paths, runID string) string {
	clean := strings.TrimSpace(runID)
	if clean == "" {
		return ""
	}
	return filepath.Join(paths.SignalsDir(), "run-"+sanitizeSignalSlug(clean, "run")+".json")
}

// ReadRunSwitchSignal reads the switch signal scoped to runID, returning (zero, false, nil) when absent.
func ReadRunSwitchSignal(paths platform.Paths, runID string) (domain.HookSwitchSignal, bool, error) {
	p := RunSignalPath(paths, runID)
	if p == "" {
		return domain.HookSwitchSignal{}, false, nil
	}
	return readSignalFile(p)
}

// ClearRunSwitchSignal removes the switch signal file scoped to runID if present.
func ClearRunSwitchSignal(paths platform.Paths, runID string) error {
	p := RunSignalPath(paths, runID)
	if p == "" {
		return nil
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove run signal %q: %w", p, err)
	}
	return nil
}

// IsEffectiveSwitchSignal reports whether sig switches either account or model relative to fromKey/fromModel.
func IsEffectiveSwitchSignal(sig domain.HookSwitchSignal, fromKey domain.AccountKey, fromModel string) bool {
	if sig.ToKey == "" {
		return false
	}
	if sig.ToKey != fromKey {
		return true
	}
	toModel := strings.TrimSpace(sig.ToModel)
	return toModel != "" && !strings.EqualFold(toModel, strings.TrimSpace(fromModel))
}

// ClearSwitchSignals removes all pending signal JSON files from SignalsDir.
func ClearSwitchSignals(paths platform.Paths) error {
	entries, err := os.ReadDir(paths.SignalsDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read signals dir %q: %w", paths.SignalsDir(), err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		if err := os.Remove(filepath.Join(paths.SignalsDir(), entry.Name())); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove signal %q: %w", entry.Name(), err)
		}
	}
	return nil
}
