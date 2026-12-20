package cli

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/hook"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/platform"
)

func (a *App) cmdDoctor(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("doctor", a.stdout)
		return 0
	}

	fs := a.newFlagSet("doctor")
	jsonOut := fs.Bool("json", false, "")
	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return a.usageFail(err.Error())
	}
	if len(pos) > 0 {
		return a.usageFail(fmt.Sprintf("unexpected argument %q", pos[0]))
	}

	st, paths, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}
	now := a.currentTime()

	report := DoctorReportView{
		Healthy: true,
		Paths: DoctorPathsView{
			DataDir:      paths.DataDir(),
			HomeDir:      paths.HomeDir(),
			StateFile:    paths.StateFile(),
			NativeToken:  paths.NativeAgyTokenPath(),
			AgySettings:  paths.NativeAgySettingsPath(),
			NativePlugin: paths.NativePluginDir(),
		},
	}

	agyPath, agyVer, agyCheck := checkAgyBinary(ctx, a.agyBin)
	report.AgyBin = agyPath
	report.AgyVer = agyVer
	report.Checks = append(report.Checks, agyCheck)

	state, stateErr := st.Load(ctx)
	if stateErr != nil {
		report.Checks = append(report.Checks, DoctorCheckView{
			Name:    "state_store",
			Status:  DoctorFail,
			Summary: "failed to load state.json",
			Detail:  stateErr.Error(),
		})
	} else {
		stateDetail := "initialized in memory (not yet written)"
		if _, statErr := os.Stat(paths.StateFile()); statErr == nil {
			stateDetail = paths.StateFile()
		}
		report.Checks = append(report.Checks, DoctorCheckView{
			Name:    "state_store",
			Status:  DoctorOK,
			Summary: fmt.Sprintf("valid schema v%d", state.SchemaVersion),
			Detail:  stateDetail,
		})
		report.Checks = append(report.Checks, checkNativeBackup(state.NativeBackup))
		counts, accChecks := checkAccountsHealth(paths, state, now)
		report.Accounts = counts
		report.Checks = append(report.Checks, accChecks...)
	}

	pluginStatus, pluginErr := hook.InspectPlugin(paths)
	if pluginErr != nil {
		report.Checks = append(report.Checks, DoctorCheckView{
			Name:    "plugin",
			Status:  DoctorFail,
			Summary: "failed to inspect plugin installation",
			Detail:  pluginErr.Error(),
		})
	} else {
		report.Plugin = pluginStatus
		report.Checks = append(report.Checks, checkPluginInstall(ctx, agyPath, pluginStatus)...)
		report.Checks = append(report.Checks, checkStatusLineSetting(pluginStatus))
	}
	report.Checks = append(report.Checks, checkSSHTTYEnv(a.goos))
	report.Checks = append(report.Checks, checkOAuthClientConfig())

	for _, c := range report.Checks {
		if c.Status == DoctorFail {
			report.Healthy = false
			break
		}
	}

	if *jsonOut {
		if err := writeJSON(a.stdout, report); err != nil {
			return a.fail(err)
		}
		if !report.Healthy {
			return 1
		}
		return 0
	}

	renderDoctorReport(a.stdout, report)
	if !report.Healthy {
		return 1
	}
	return 0
}

func checkAgyBinary(ctx context.Context, bin string) (resolvedPath, version string, check DoctorCheckView) {
	resolved, err := exec.LookPath(bin)
	if err != nil {
		return "", "", DoctorCheckView{
			Name:    "agy_binary",
			Status:  DoctorFail,
			Summary: fmt.Sprintf("agy binary %q not found", bin),
			Detail:  err.Error(),
		}
	}

	verCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, verErr := exec.CommandContext(verCtx, resolved, "--version").CombinedOutput()
	verText := sanitizeSingleLine(string(out))
	if verErr != nil {
		return resolved, verText, DoctorCheckView{
			Name:    "agy_binary",
			Status:  DoctorWarn,
			Summary: fmt.Sprintf("found %s, but --version failed", resolved),
			Detail:  verErr.Error(),
		}
	}
	return resolved, verText, DoctorCheckView{
		Name:    "agy_binary",
		Status:  DoctorOK,
		Summary: fmt.Sprintf("%s (%s)", resolved, verText),
	}
}

func checkNativeBackup(rec *domain.NativeBackupRecord) DoctorCheckView {
	if rec == nil {
		return DoctorCheckView{
			Name:    "native_backup",
			Status:  DoctorInfo,
			Summary: "not captured yet (created before first switch or run)",
		}
	}
	if !rec.HadFile {
		return DoctorCheckView{
			Name:    "native_backup",
			Status:  DoctorOK,
			Summary: "original environment had no native token file",
		}
	}
	data, err := os.ReadFile(rec.BackupPath)
	if err != nil {
		return DoctorCheckView{
			Name:    "native_backup",
			Status:  DoctorFail,
			Summary: "recorded backup file unreadable",
			Detail:  err.Error(),
		}
	}
	sum := sha256.Sum256(data)
	got := fmt.Sprintf("%x", sum)
	if rec.SHA256 != "" && got != rec.SHA256 {
		return DoctorCheckView{
			Name:    "native_backup",
			Status:  DoctorFail,
			Summary: "native backup SHA256 mismatch",
			Detail:  rec.BackupPath,
		}
	}
	return DoctorCheckView{
		Name:    "native_backup",
		Status:  DoctorOK,
		Summary: "native backup verified",
		Detail:  rec.BackupPath,
	}
}

func checkAccountsHealth(paths platform.Paths, state domain.StoreState, now time.Time) (AccountsCountView, []DoctorCheckView) {
	counts := AccountsCountView{
		Total:     len(state.Accounts),
		ActiveKey: state.ActiveKey,
	}
	if counts.Total == 0 {
		return counts, []DoctorCheckView{{
			Name:    "accounts",
			Status:  DoctorWarn,
			Summary: "no managed accounts configured",
		}}
	}

	var missingRefresh []string
	var missingAll []string
	var needsReauth []string
	var needsVerification []string

	for _, k := range sortedAccountKeys(state.Accounts) {
		acc := state.Accounts[k]
		switch acc.Health.EffectiveStatus(now) {
		case domain.HealthReady:
			counts.Ready++
		case domain.HealthCooldown:
			counts.Cooldown++
		case domain.HealthNeedsReauth:
			counts.NeedsReauth++
			needsReauth = append(needsReauth, string(k))
		case domain.HealthNeedsVerification:
			counts.NeedsVerification++
			needsVerification = append(needsVerification, string(k))
		case domain.HealthDisabled:
			counts.Disabled++
		}
		hasAT := strings.TrimSpace(acc.Creds.AccessToken) != ""
		hasRT := strings.TrimSpace(acc.Creds.RefreshToken) != ""
		if !hasAT && !hasRT {
			missingAll = append(missingAll, string(k))
		} else if !hasRT {
			missingRefresh = append(missingRefresh, string(k))
		}
	}

	var checks []DoctorCheckView
	status := DoctorOK
	if counts.Ready == 0 {
		status = DoctorWarn
	}
	checks = append(checks, DoctorCheckView{
		Name:    "accounts",
		Status:  status,
		Summary: fmt.Sprintf("%d total (%d ready, %d cooldown, %d needs_reauth, %d needs_verification, %d disabled)", counts.Total, counts.Ready, counts.Cooldown, counts.NeedsReauth, counts.NeedsVerification, counts.Disabled),
	})

	if len(missingAll) > 0 {
		checks = append(checks, DoctorCheckView{
			Name:    "credentials",
			Status:  DoctorFail,
			Summary: "accounts missing both access and refresh tokens",
			Detail:  strings.Join(missingAll, ", "),
		})
	} else if len(missingRefresh) > 0 || len(needsReauth) > 0 || len(needsVerification) > 0 {
		var details []string
		if len(missingRefresh) > 0 {
			details = append(details, "missing refresh_token: "+strings.Join(missingRefresh, ", "))
		}
		if len(needsReauth) > 0 {
			details = append(details, "needs_reauth: "+strings.Join(needsReauth, ", "))
		}
		if len(needsVerification) > 0 {
			details = append(details, "needs_verification: "+strings.Join(needsVerification, ", "))
		}
		checks = append(checks, DoctorCheckView{
			Name:    "credentials",
			Status:  DoctorWarn,
			Summary: "some accounts require attention",
			Detail:  strings.Join(details, "; "),
		})
	} else {
		checks = append(checks, DoctorCheckView{
			Name:    "credentials",
			Status:  DoctorOK,
			Summary: "all accounts have refresh tokens",
		})
	}

	if state.ActiveKey != "" {
		if raw, err := os.ReadFile(paths.NativeAgyTokenPath()); err == nil {
			if id, _, decErr := oauth.DecodeAgyTokenFile(raw); decErr == nil && id.Key != state.ActiveKey {
				checks = append(checks, DoctorCheckView{
					Name:    "native_staging",
					Status:  DoctorWarn,
					Summary: fmt.Sprintf("native token holds %s while active_key is %s", id.Key, state.ActiveKey),
				})
			}
		}
	}
	return counts, checks
}

func checkPluginInstall(ctx context.Context, agyPath string, st hook.PluginStatus) []DoctorCheckView {
	if !st.Installed {
		return []DoctorCheckView{{
			Name:    "plugin_files",
			Status:  DoctorWarn,
			Summary: "plugin not installed",
			Detail:  strings.Join(st.MissingFiles, ", "),
		}}
	}

	var checks []DoctorCheckView
	if st.DisabledInConfig {
		checks = append(checks, DoctorCheckView{
			Name:    "plugin_files",
			Status:  DoctorWarn,
			Summary: "plugin installed but disabled in gemini config.json",
			Detail:  st.PluginDir,
		})
	} else {
		checks = append(checks, DoctorCheckView{
			Name:    "plugin_files",
			Status:  DoctorOK,
			Summary: "plugin installed",
			Detail:  st.PluginDir,
		})
	}

	if agyPath == "" {
		return checks
	}

	valCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, valErr := exec.CommandContext(valCtx, agyPath, "plugin", "validate", "--strict", "--json", st.PluginDir).CombinedOutput()
	if valErr != nil {
		checks = append(checks, DoctorCheckView{
			Name:    "plugin_validate",
			Status:  DoctorFail,
			Summary: "agy plugin validate --strict failed",
			Detail:  truncateText(sanitizeSingleLine(string(out)), 140),
		})
		return checks
	}

	var parsed struct {
		Findings []any `json:"findings"`
	}
	if err := json.Unmarshal(out, &parsed); err == nil && len(parsed.Findings) > 0 {
		checks = append(checks, DoctorCheckView{
			Name:    "plugin_validate",
			Status:  DoctorWarn,
			Summary: fmt.Sprintf("agy plugin validate reported %d finding(s)", len(parsed.Findings)),
		})
		return checks
	}

	checks = append(checks, DoctorCheckView{
		Name:    "plugin_validate",
		Status:  DoctorOK,
		Summary: "agy plugin validate --strict passed",
	})
	return checks
}

func checkStatusLineSetting(st hook.PluginStatus) DoctorCheckView {
	if st.StatusLineEnabled {
		return DoctorCheckView{
			Name:    "statusline",
			Status:  DoctorOK,
			Summary: "configured",
			Detail:  st.StatusLineCommand,
		}
	}
	if st.Installed {
		return DoctorCheckView{
			Name:    "statusline",
			Status:  DoctorWarn,
			Summary: "plugin installed without multi-anti statusLine in settings.json",
		}
	}
	return DoctorCheckView{
		Name:    "statusline",
		Status:  DoctorInfo,
		Summary: "not configured",
	}
}

func checkSSHTTYEnv(goos string) DoctorCheckView {
	if v := strings.TrimSpace(os.Getenv("SSH_TTY")); v != "" {
		return DoctorCheckView{
			Name:    "file_auth_env",
			Status:  DoctorOK,
			Summary: "SSH_TTY is set (direct agy reads staged token file)",
			Detail:  v,
		}
	}
	return DoctorCheckView{
		Name:    "file_auth_env",
		Status:  DoctorInfo,
		Summary: fmt.Sprintf("SSH_TTY is unset; use 'multi-anti run' or %s for direct agy", sshTTYSetHint(goos)),
	}
}

func checkOAuthClientConfig() DoctorCheckView {
	if strings.TrimSpace(os.Getenv("MULTI_ANTI_OAUTH_CLIENT_ID")) != "" {
		return DoctorCheckView{
			Name:    "oauth_client",
			Status:  DoctorOK,
			Summary: "configured via MULTI_ANTI_OAUTH_CLIENT_ID",
		}
	}
	if strings.TrimSpace(oauth.DefaultClientID) != "" {
		return DoctorCheckView{
			Name:    "oauth_client",
			Status:  DoctorOK,
			Summary: "configured via build defaults",
		}
	}
	return DoctorCheckView{
		Name:    "oauth_client",
		Status:  DoctorInfo,
		Summary: "not configured; login and token refresh use agy fallback (set MULTI_ANTI_OAUTH_CLIENT_ID for direct OAuth refresh)",
	}
}
