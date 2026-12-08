package oauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/platform"
)

const defaultAgyRefreshTimeout = 20 * time.Second

func (c *GoogleOAuthClient) refreshViaAgy(
	ctx context.Context,
	creds domain.AccountCredentials,
	now time.Time,
) (domain.AccountCredentials, bool, error) {
	resolvedAgy, err := exec.LookPath(strings.TrimSpace(c.cfg.AgyBinary))
	if err != nil {
		return creds, false, ErrMissingClientID
	}

	tmpHome, err := os.MkdirTemp("", "multi-anti-agy-refresh-*")
	if err != nil {
		return creds, false, fmt.Errorf("create isolated agy refresh home: %w", err)
	}
	defer os.RemoveAll(tmpHome)

	agyDir := filepath.Join(tmpHome, ".gemini", "antigravity-cli")
	dirs := []string{agyDir}
	if runtime.GOOS != "windows" {
		dirs = append(dirs,
			filepath.Join(tmpHome, ".config"),
			filepath.Join(tmpHome, ".local", "share"),
			filepath.Join(tmpHome, ".cache"),
		)
	}
	for _, d := range dirs {
		if err := platform.EnsurePrivateDir(d); err != nil {
			return creds, false, fmt.Errorf("prepare isolated agy refresh dir %q: %w", d, err)
		}
	}

	// agy skips token refresh or prompts for login if access_token is empty or expiry is missing/future.
	staged := creds
	if strings.TrimSpace(staged.AccessToken) == "" {
		staged.AccessToken = "expired"
	}
	staged.Expiry = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

	encoded, err := EncodeAgyTokenFile("", staged)
	if err != nil {
		return creds, false, fmt.Errorf("encode staged token for agy refresh: %w", err)
	}
	tokenPath := filepath.Join(agyDir, "antigravity-oauth-token")
	if err := os.WriteFile(tokenPath, encoded, 0o600); err != nil {
		return creds, false, fmt.Errorf("write staged token for agy refresh: %w", err)
	}

	refreshCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		refreshCtx, cancel = context.WithTimeout(ctx, defaultAgyRefreshTimeout)
		defer cancel()
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd := exec.CommandContext(refreshCtx, resolvedAgy, "models")
	cmd.Env = BuildIsolatedAgyEnv(os.Environ(), tmpHome)
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	cmd.WaitDelay = 2 * time.Second

	cmdErr := cmd.Run()

	if raw, readErr := os.ReadFile(tokenPath); readErr == nil {
		if _, decodedCreds, decErr := decodeRawAgyToken(raw); decErr == nil {
			newAT := strings.TrimSpace(decodedCreds.AccessToken)
			accepted := newAT != "" && newAT != "expired" &&
				(decodedCreds.Expiry.After(now) ||
					(cmdErr == nil && newAT != strings.TrimSpace(creds.AccessToken) && !decodedCreds.Expiry.Equal(staged.Expiry)))
			if accepted {
				updated := creds
				updated.AccessToken = newAT
				if rt := strings.TrimSpace(decodedCreds.RefreshToken); rt != "" {
					updated.RefreshToken = rt
				}
				if tt := strings.TrimSpace(decodedCreds.TokenType); tt != "" {
					updated.TokenType = tt
				} else if strings.TrimSpace(updated.TokenType) == "" {
					updated.TokenType = "Bearer"
				}
				if !decodedCreds.Expiry.IsZero() {
					updated.Expiry = decodedCreds.Expiry
				}
				if id := strings.TrimSpace(decodedCreds.IDToken); id != "" {
					updated.IDToken = id
				}
				return updated, true, nil
			}
		}
	}

	if ctx.Err() != nil {
		return creds, false, ctx.Err()
	}
	if errors.Is(refreshCtx.Err(), context.DeadlineExceeded) {
		return creds, false, fmt.Errorf("agy token refresh failed: timed out")
	}
	return creds, false, fmt.Errorf("agy token refresh failed: %s", sanitizeRefreshErr(cmdErr, stderrBuf.String(), stdoutBuf.String(), creds))
}

// BuildIsolatedAgyEnv returns base with managed multi-anti variables removed
// and HOME/XDG directories redirected to tmpHome so agy auth commands stay isolated.
func BuildIsolatedAgyEnv(base []string, tmpHome string) []string {
	removeKeys := map[string]bool{
		envKeyNorm("MULTI_ANTI_MANAGED"):      true,
		envKeyNorm("MULTI_ANTI_ACCOUNT"):      true,
		envKeyNorm("MULTI_ANTI_ISOLATED"):     true,
		envKeyNorm("MULTI_ANTI_RUN_ID"):       true,
		envKeyNorm("MULTI_ANTI_HOME"):         true,
		envKeyNorm("MULTI_ANTI_AGY_HOME"):     true,
		envKeyNorm("MULTI_ANTI_REFRESHED_AT"): true,
		envKeyNorm("MULTI_ANTI_NO_REFRESH"):   true,
		envKeyNorm("HOME"):                    true,
		envKeyNorm("USERPROFILE"):             true,
		envKeyNorm("SSH_TTY"):                 true,
	}
	overrides := []string{
		"HOME=" + tmpHome,
		"USERPROFILE=" + tmpHome,
		"SSH_TTY=multi-anti",
	}
	if runtime.GOOS != "windows" {
		removeKeys[envKeyNorm("XDG_CONFIG_HOME")] = true
		removeKeys[envKeyNorm("XDG_DATA_HOME")] = true
		removeKeys[envKeyNorm("XDG_CACHE_HOME")] = true
		overrides = append(overrides,
			"XDG_CONFIG_HOME="+filepath.Join(tmpHome, ".config"),
			"XDG_DATA_HOME="+filepath.Join(tmpHome, ".local", "share"),
			"XDG_CACHE_HOME="+filepath.Join(tmpHome, ".cache"),
		)
	}

	env := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if removeKeys[envKeyNorm(k)] {
			continue
		}
		env = append(env, kv)
	}
	return append(env, overrides...)
}

func envKeyNorm(k string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(k)
	}
	return k
}

func sanitizeRefreshErr(cmdErr error, stderr, stdout string, creds domain.AccountCredentials) string {
	snippet := strings.TrimSpace(stderr)
	if snippet == "" {
		snippet = strings.TrimSpace(stdout)
	}
	if snippet == "" && cmdErr != nil {
		snippet = cmdErr.Error()
	}
	snippet = redactCredsText(snippet, creds)
	snippet = strings.ReplaceAll(snippet, "\r", " ")
	snippet = strings.ReplaceAll(snippet, "\n", " ")
	snippet = strings.TrimSpace(snippet)
	if len(snippet) > 256 {
		snippet = snippet[:256]
	}
	if snippet == "" {
		return "unknown error"
	}
	return snippet
}

func redactCredsText(s string, creds domain.AccountCredentials) string {
	for _, secret := range []string{creds.AccessToken, creds.RefreshToken, creds.IDToken} {
		if trimmed := strings.TrimSpace(secret); trimmed != "" {
			s = strings.ReplaceAll(s, trimmed, "[REDACTED]")
		}
	}
	return s
}
