package launcher

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/hook"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/platform"
	"github.com/tuannt/multi-anti/internal/quota"
	"github.com/tuannt/multi-anti/internal/selector"
	"github.com/tuannt/multi-anti/internal/store"
)

const (
	headlessCaptureMaxBytes         = 64 * 1024
	defaultSignalPollInterval       = 200 * time.Millisecond
	defaultSignalGraceDelay         = 400 * time.Millisecond
	defaultRelaunchRefreshBudget    = 10 * time.Second
	interactiveExcludeResetDuration = time.Minute
)

// RunOptions configures launching and managing an agy child process.
type RunOptions struct {
	Binary            string
	Args              []string
	Account           domain.AccountKey
	Model             string
	TargetPool        domain.QuotaPool
	ModelChain        []string
	DisableModelChain bool
	FallbackOrder     domain.FallbackOrder
	Isolate           bool
	NoRefresh         bool
	AutoRelaunch      bool
	// MaxSwitches caps automatic switch-and-relaunch attempts after the initial run (0 disables relaunches).
	MaxSwitches        int
	SignalPollInterval time.Duration
	SignalGraceDelay   time.Duration
	Stdin              io.Reader
	Stdout             io.Writer
	Stderr             io.Writer
	ExtraEnv           []string
	Now                func() time.Time
}

// RunResult summarizes the child exit code and any account switches executed during Run.
type RunResult struct {
	ExitCode    int
	Switches    []domain.SwitchAuditEntry
	LastAccount domain.AccountKey
	Decision    domain.SwitchDecision
}

type pendingSwitch struct {
	fromKey   domain.AccountKey
	fromModel string
	reason    string
	trigger   string
	at        time.Time
}

// Run prepares an eligible account, executes agy (directly attached in interactive mode or
// output-teed in headless -p mode), syncs back refreshed tokens, and performs bounded automatic
// relaunches/retries on quota exhaustion.
func Run(
	ctx context.Context,
	st store.Store,
	oauthClient oauth.OAuthClient,
	fetcher quota.QuotaFetcher,
	sel selector.Selector,
	opts RunOptions,
) (RunResult, error) {
	if st == nil {
		return RunResult{ExitCode: 1}, errors.New("launcher run: nil store")
	}
	if sel == nil {
		sel = selector.NewDefaultSelector()
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	binary := strings.TrimSpace(opts.Binary)
	if binary == "" {
		binary = "agy"
	}

	paths := st.Paths()
	runID := newRunID()
	if latestSig, ok, _ := hook.ReadLatestSwitchSignal(paths); ok &&
		(strings.TrimSpace(latestSig.RunID) == "" || latestSig.RunID == runID) {
		_ = os.Remove(hook.LatestSignalPath(paths))
	}
	defer func() {
		_ = hook.ClearRunSwitchSignal(paths, runID)
	}()

	var (
		effectiveModelChain    []string
		effectiveFallbackOrder domain.FallbackOrder
	)
	switch {
	case opts.DisableModelChain:
	case len(opts.ModelChain) > 0:
		effectiveModelChain = domain.NormalizeModelChain(opts.ModelChain)
		effectiveFallbackOrder = opts.FallbackOrder
	case strings.TrimSpace(opts.Model) == "" && opts.TargetPool == "":
		if stState, loadErr := st.Load(store.WithNoSync(ctx)); loadErr == nil {
			effectiveModelChain = domain.NormalizeModelChain(stState.Policy.ModelChain)
			effectiveFallbackOrder = stState.Policy.FallbackOrder
		}
		if opts.FallbackOrder != "" {
			effectiveFallbackOrder = opts.FallbackOrder
		}
	}

	headless := isHeadlessArgs(opts.Args)
	args := slices.Clone(opts.Args)
	excluded := make(map[domain.AccountKey]bool)
	nextAccount := opts.Account
	nextModel := opts.Model
	var prevKey domain.AccountKey
	var prevModel string
	forceSwitch := false
	switchesUsed := 0
	var pending *pendingSwitch
	relaunchFromStop := false
	var relaunchPool domain.QuotaPool
	pendingStopIdx := -1
	var result RunResult

	for {
		now := nowFn().UTC()
		effectivePool := opts.TargetPool
		if relaunchFromStop && len(effectiveModelChain) == 0 && effectivePool == "" && strings.TrimSpace(opts.Model) == "" && relaunchPool != "" {
			effectivePool = relaunchPool
		}
		var refreshBudget time.Duration
		if relaunchFromStop {
			refreshBudget = defaultRelaunchRefreshBudget
		}
		prepared, err := PrepareLaunch(ctx, st, oauthClient, fetcher, sel, PrepareOptions{
			Account:              nextAccount,
			Model:                nextModel,
			TargetPool:           effectivePool,
			ModelChain:           effectiveModelChain,
			FallbackOrder:        effectiveFallbackOrder,
			CurrentKey:           prevKey,
			CurrentModel:         prevModel,
			ForceSwitch:          forceSwitch,
			Isolate:              opts.Isolate,
			NoRefresh:            opts.NoRefresh,
			FallbackOnIneligible: relaunchFromStop,
			RefreshBudget:        refreshBudget,
			Exclude:              excluded,
			Now:                  now,
		})
		if err != nil {
			result.ExitCode = 1
			if prepared.Decision.Outcome != "" {
				result.Decision = prepared.Decision
			}
			return result, err
		}
		prevKey = ""
		prevModel = ""
		forceSwitch = false

		if relaunchFromStop {
			if pendingStopIdx >= 0 && pendingStopIdx < len(result.Switches) {
				result.Switches[pendingStopIdx].ToKey = prepared.Account.Key
				if prepared.Model != "" {
					result.Switches[pendingStopIdx].ToModel = prepared.Model
				}
				if prepared.Decision.Pool != "" {
					result.Switches[pendingStopIdx].Pool = prepared.Decision.Pool
				}
				if prepared.Account.Key != nextAccount && prepared.Decision.Reason != "" {
					result.Switches[pendingStopIdx].Reason = prepared.Decision.Reason
				}
			}
			relaunchFromStop = false
			relaunchPool = ""
			pendingStopIdx = -1
		}

		activeModel := strings.TrimSpace(prepared.Model)
		if activeModel == "" {
			activeModel = strings.TrimSpace(nextModel)
		}
		if len(effectiveModelChain) > 0 && activeModel != "" {
			args = withModelArg(args, activeModel)
		}

		result.LastAccount = prepared.Account.Key
		result.Decision = prepared.Decision

		if pending != nil {
			entry := domain.SwitchAuditEntry{
				At:        pending.at,
				Outcome:   domain.OutcomeSwitched,
				FromKey:   pending.fromKey,
				ToKey:     prepared.Account.Key,
				FromModel: pending.fromModel,
				ToModel:   prepared.Model,
				Reason:    pending.reason,
				Pool:      prepared.Decision.Pool,
				Trigger:   pending.trigger,
			}
			result.Switches = append(result.Switches, entry)
			_, _ = st.Update(store.WithNoSync(ctx), func(s *domain.StoreState) error {
				s.LastSwitch = &entry
				return nil
			})
			pending = nil
		}

		renderedStatus, _ := hook.RefreshAndRenderStatusLine(ctx, st, sel, now)

		canRelaunch := (headless && opts.MaxSwitches > 0) || (!headless && opts.AutoRelaunch && opts.MaxSwitches > 0)
		autoRelaunchEnv := "MULTI_ANTI_AUTO_RELAUNCH=0"
		if canRelaunch {
			autoRelaunchEnv = "MULTI_ANTI_AUTO_RELAUNCH=1"
		}
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = mergeEnv(mergeEnv(prepared.Env, []string{
			"MULTI_ANTI_RUN_ID=" + runID,
			autoRelaunchEnv,
		}), opts.ExtraEnv)

		var stdoutBuf, stderrBuf *cappedTailBuffer
		if headless {
			stdout := opts.Stdout
			if stdout == nil {
				stdout = os.Stdout
			}
			stderr := opts.Stderr
			if stderr == nil {
				stderr = os.Stderr
			}
			stdoutBuf = newCappedTailBuffer(headlessCaptureMaxBytes)
			stderrBuf = newCappedTailBuffer(headlessCaptureMaxBytes)
			cmd.Stdin = opts.Stdin
			cmd.Stdout = io.MultiWriter(stdout, stdoutBuf)
			cmd.Stderr = io.MultiWriter(stderr, stderrBuf)
		} else {
			if opts.Stdin != nil {
				cmd.Stdin = opts.Stdin
			} else {
				cmd.Stdin = os.Stdin
			}
			if opts.Stdout != nil {
				cmd.Stdout = opts.Stdout
			} else {
				cmd.Stdout = os.Stdout
			}
			if opts.Stderr != nil {
				cmd.Stderr = opts.Stderr
			} else {
				cmd.Stderr = os.Stderr
			}
			if renderedStatus != "" {
				fmt.Fprintln(cmd.Stderr, renderedStatus)
			}
		}

		var (
			liveSig    domain.HookSwitchSignal
			hasLiveSig bool
			runErr     error
		)
		runStartedAt := nowFn().UTC()
		if !headless && opts.AutoRelaunch && opts.MaxSwitches > 0 {
			canRelaunchAt := func(t time.Time) bool {
				return switchesUsed < opts.MaxSwitches || t.Sub(runStartedAt) >= interactiveExcludeResetDuration
			}
			liveSig, hasLiveSig, runErr = runInteractiveWithSignalWatch(
				ctx,
				cmd,
				paths,
				runID,
				prepared.Account.Key,
				activeModel,
				opts.SignalPollInterval,
				opts.SignalGraceDelay,
				canRelaunchAt,
				nowFn,
				cmd.Stderr,
			)
		} else {
			runErr = cmd.Run()
		}
		syncSessionAuthAfterRun(store.WithNoSync(ctx), st, prepared, nowFn().UTC())

		if ctx.Err() != nil {
			result.ExitCode = 1
			return result, ctx.Err()
		}

		sig, hasSignal := resolveConsumedSwitchSignal(paths, runID, prepared.Account.Key, activeModel, liveSig, hasLiveSig)

		if runErr == nil {
			result.ExitCode = 0
		} else {
			var exitErr *exec.ExitError
			if !errors.As(runErr, &exitErr) {
				result.ExitCode = 1
				return result, runErr
			}
			result.ExitCode = exitErr.ExitCode()
		}

		if !headless {
			if opts.AutoRelaunch && hasSignal && hook.IsEffectiveSwitchSignal(sig, prepared.Account.Key, activeModel) {
				if nowFn().UTC().Sub(runStartedAt) >= interactiveExcludeResetDuration {
					if sig.ToKey != prepared.Account.Key {
						clear(excluded)
					}
					switchesUsed = 0
				}
				if switchesUsed < opts.MaxSwitches {
					nextAccount, nextModel, args, switchesUsed = recordStopHookSwitch(&result, excluded, prepared.Account.Key, activeModel, sig, args, opts.Isolate, false, switchesUsed)
					relaunchFromStop = true
					relaunchPool = sig.Pool
					pendingStopIdx = len(result.Switches) - 1
					continue
				}
			}
			return result, nil
		}

		if runErr == nil || switchesUsed >= opts.MaxSwitches {
			return result, nil
		}

		if hasSignal && hook.IsEffectiveSwitchSignal(sig, prepared.Account.Key, activeModel) {
			nextAccount, nextModel, args, switchesUsed = recordStopHookSwitch(&result, excluded, prepared.Account.Key, activeModel, sig, args, opts.Isolate, true, switchesUsed)
			relaunchFromStop = true
			relaunchPool = sig.Pool
			pendingStopIdx = len(result.Switches) - 1
			continue
		}

		switchAt := nowFn().UTC()
		stderrText := stderrBuf.String()
		matchedText := stderrText
		trigger, retryDur := selector.ClassifySwitchErrorAt(stderrText, switchAt)
		if trigger == "" {
			stdoutTail := stdoutBuf.String()
			const headlessStdoutTailBytes = 4 * 1024
			if len(stdoutTail) > headlessStdoutTailBytes {
				stdoutTail = stdoutTail[len(stdoutTail)-headlessStdoutTailBytes:]
			}
			matchedText = stdoutTail
			trigger, retryDur = selector.ClassifySwitchErrorAt(stdoutTail, switchAt)
		}
		if trigger == "" {
			return result, nil
		}

		reason := "headless quota exhausted"
		switch trigger {
		case domain.SwitchTriggerAuth:
			markHeadlessNeedsReauth(store.WithNoSync(ctx), st, prepared.Account.Key, switchAt)
			reason = "headless auth/token expired"
		case domain.SwitchTriggerVerification:
			markHeadlessNeedsVerification(store.WithNoSync(ctx), st, prepared.Account.Key, switchAt)
			reason = "headless verification required"
		default:
			markHeadlessCooldown(store.WithNoSync(ctx), st, prepared.Account.Key, opts.TargetPool, activeModel, retryDur, isHeadlessCapacityError(matchedText, switchAt), switchAt)
		}
		if trigger == domain.SwitchTriggerQuota && len(effectiveModelChain) > 0 {
			prevKey = prepared.Account.Key
			prevModel = activeModel
			forceSwitch = true
		} else {
			excluded[prepared.Account.Key] = true
		}
		nextAccount = ""
		nextModel = ""
		switchesUsed++
		pending = &pendingSwitch{
			fromKey:   prepared.Account.Key,
			fromModel: activeModel,
			reason:    reason,
			trigger:   "launcher_headless",
			at:        switchAt,
		}
	}
}

func markHeadlessNeedsReauth(ctx context.Context, st store.Store, key domain.AccountKey, now time.Time) {
	_, _ = st.Update(ctx, func(s *domain.StoreState) error {
		acc, ok := s.Accounts[key]
		if !ok {
			return nil
		}
		selector.MarkAccountNeedsReauth(&acc, "auth/token expired (headless)", now)
		s.Accounts[key] = acc
		return nil
	})
}

func markHeadlessNeedsVerification(ctx context.Context, st store.Store, key domain.AccountKey, now time.Time) {
	_, _ = st.Update(ctx, func(s *domain.StoreState) error {
		acc, ok := s.Accounts[key]
		if !ok {
			return nil
		}
		selector.MarkAccountNeedsVerification(&acc, "verification required (headless)", now)
		s.Accounts[key] = acc
		return nil
	})
}

func isHeadlessCapacityError(text string, now time.Time) bool {
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if trig, _ := selector.ClassifySwitchErrorAt(line, now); trig == domain.SwitchTriggerQuota {
			return selector.IsCapacityError(line)
		}
	}
	return selector.IsCapacityError(text)
}

func markHeadlessCooldown(
	ctx context.Context,
	st store.Store,
	key domain.AccountKey,
	targetPool domain.QuotaPool,
	model string,
	retryDur *time.Duration,
	isCap bool,
	now time.Time,
) {
	_, _ = st.Update(ctx, func(s *domain.StoreState) error {
		acc, ok := s.Accounts[key]
		if !ok {
			return nil
		}
		pool := targetPool
		if pool == "" {
			pool = acc.ResolveTargetPool(s.Policy.TargetPool, model)
		}
		resetAt := selector.ResolveQuotaCooldownDeadline(acc, pool, s.Policy.MinRemainingThreshold, retryDur, isCap, now)
		selector.MarkAccountPoolCooldown(&acc, pool, resetAt, "quota exhausted (headless)", s.Policy.CooldownDefault, now)
		if !isCap {
			_, poolUntil := acc.EffectiveHealthForPool(pool, now)
			selector.MarkPoolExhausted(&acc, pool, poolUntil)
		}
		s.Accounts[key] = acc
		return nil
	})
}

func isHeadlessArgs(args []string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "-p" || a == "--print" || a == "--prompt" ||
			strings.HasPrefix(a, "-p=") || strings.HasPrefix(a, "--print=") || strings.HasPrefix(a, "--prompt=") {
			return true
		}
	}
	return false
}

func newRunID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return fmt.Sprintf("%d-%s", os.Getpid(), hex.EncodeToString(b[:]))
	}
	return fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UTC().UnixNano())
}

func runInteractiveWithSignalWatch(
	ctx context.Context,
	cmd *exec.Cmd,
	paths platform.Paths,
	runID string,
	fromKey domain.AccountKey,
	fromModel string,
	pollInterval time.Duration,
	graceDelay time.Duration,
	canRelaunchAt func(time.Time) bool,
	nowFn func() time.Time,
	stderr io.Writer,
) (domain.HookSwitchSignal, bool, error) {
	if pollInterval <= 0 {
		pollInterval = defaultSignalPollInterval
	}
	if graceDelay <= 0 {
		graceDelay = defaultSignalGraceDelay
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if err := cmd.Start(); err != nil {
		return domain.HookSwitchSignal{}, false, err
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case err := <-waitCh:
			return domain.HookSwitchSignal{}, false, err
		case <-ctx.Done():
			terminateInteractiveChild(cmd, waitCh)
			return domain.HookSwitchSignal{}, false, ctx.Err()
		case <-ticker.C:
			if canRelaunchAt != nil && !canRelaunchAt(nowFn().UTC()) {
				continue
			}
			s, ok, _ := hook.ReadRunSwitchSignal(paths, runID)
			if !ok || !hook.IsEffectiveSwitchSignal(s, fromKey, fromModel) {
				continue
			}
			graceTimer := time.NewTimer(graceDelay)
			var childErr error
			exitedEarly := false
			select {
			case childErr = <-waitCh:
				graceTimer.Stop()
				exitedEarly = true
			case <-ctx.Done():
				graceTimer.Stop()
				terminateInteractiveChild(cmd, waitCh)
				return domain.HookSwitchSignal{}, false, ctx.Err()
			case <-graceTimer.C:
			}
			if refreshed, refOK, _ := hook.ReadRunSwitchSignal(paths, runID); refOK && hook.IsEffectiveSwitchSignal(refreshed, fromKey, fromModel) {
				s = refreshed
			}
			if exitedEarly {
				return s, true, childErr
			}
			terminateInteractiveChild(cmd, waitCh)
			if stderr != nil {
				triggerLabel := "Quota exhausted"
				switch resolveSignalTrigger(s) {
				case domain.SwitchTriggerAuth:
					triggerLabel = "Auth/token expired"
				case domain.SwitchTriggerVerification:
					triggerLabel = "Verification required"
				}
				switch {
				case s.ToKey == fromKey && strings.TrimSpace(s.ToModel) != "":
					fmt.Fprintf(stderr, "\n[multi-anti] %s on %s (%s); switching model to %s and continuing session...\n", triggerLabel, fromKey, fromModel, s.ToModel)
				case strings.TrimSpace(s.ToModel) != "":
					fmt.Fprintf(stderr, "\n[multi-anti] %s on %s; switching to %s (%s) and continuing session...\n", triggerLabel, fromKey, s.ToKey, s.ToModel)
				default:
					fmt.Fprintf(stderr, "\n[multi-anti] %s on %s; switching to %s and continuing session...\n", triggerLabel, fromKey, s.ToKey)
				}
			}
			return s, true, nil
		}
	}
}

func resolveSignalTrigger(sig domain.HookSwitchSignal) domain.SwitchTrigger {
	if sig.Trigger != "" {
		return sig.Trigger
	}
	reasonLower := strings.ToLower(strings.TrimSpace(sig.Reason))
	switch {
	case strings.HasPrefix(reasonLower, "auth expired"):
		return domain.SwitchTriggerAuth
	case strings.HasPrefix(reasonLower, "verification required"):
		return domain.SwitchTriggerVerification
	default:
		return domain.SwitchTriggerQuota
	}
}

func terminateInteractiveChild(cmd *exec.Cmd, waitCh <-chan error) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if runtime.GOOS == "windows" {
		_ = cmd.Process.Kill()
		<-waitCh
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-waitCh:
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		<-waitCh
	}
}

func resolveConsumedSwitchSignal(
	paths platform.Paths,
	runID string,
	launchedKey domain.AccountKey,
	launchedModel string,
	liveSig domain.HookSwitchSignal,
	hasLiveSig bool,
) (domain.HookSwitchSignal, bool) {
	sig := liveSig
	hasSignal := hasLiveSig
	consumedLatest := false
	if hasSignal {
		if runSig, ok, _ := hook.ReadRunSwitchSignal(paths, runID); ok && hook.IsEffectiveSwitchSignal(runSig, launchedKey, launchedModel) {
			sig = runSig
		}
	} else {
		if runSig, ok, _ := hook.ReadRunSwitchSignal(paths, runID); ok && hook.IsEffectiveSwitchSignal(runSig, launchedKey, launchedModel) {
			sig = runSig
			hasSignal = true
		} else if latestSig, ok, _ := hook.ReadLatestSwitchSignal(paths); ok &&
			(strings.TrimSpace(latestSig.RunID) == "" || latestSig.RunID == runID) &&
			(latestSig.FromKey == "" || latestSig.FromKey == launchedKey) {
			if hook.IsEffectiveSwitchSignal(latestSig, launchedKey, launchedModel) {
				sig = latestSig
				hasSignal = true
				consumedLatest = true
			} else if latestSig.ToKey == "" {
				_ = os.Remove(hook.LatestSignalPath(paths))
			}
		}
	}
	_ = hook.ClearRunSwitchSignal(paths, runID)
	if hasSignal {
		if consumedLatest {
			_ = os.Remove(hook.LatestSignalPath(paths))
		} else if curLatest, ok, _ := hook.ReadLatestSwitchSignal(paths); ok &&
			(strings.TrimSpace(curLatest.RunID) == "" || curLatest.RunID == runID) {
			_ = os.Remove(hook.LatestSignalPath(paths))
		}
		if cid := strings.TrimSpace(sig.ConversationID); cid != "" {
			_ = os.Remove(hook.SignalPath(paths, cid))
		}
		if prevCID := strings.TrimSpace(liveSig.ConversationID); prevCID != "" && prevCID != strings.TrimSpace(sig.ConversationID) {
			_ = os.Remove(hook.SignalPath(paths, prevCID))
		}
	}
	return sig, hasSignal
}

func recordStopHookSwitch(
	result *RunResult,
	excluded map[domain.AccountKey]bool,
	fromKey domain.AccountKey,
	fromModel string,
	sig domain.HookSwitchSignal,
	args []string,
	isolate bool,
	headless bool,
	switchesUsed int,
) (domain.AccountKey, string, []string, int) {
	if sig.ToKey != fromKey {
		excluded[fromKey] = true
	}
	result.Switches = append(result.Switches, domain.SwitchAuditEntry{
		At:        sig.At,
		Outcome:   domain.OutcomeSwitched,
		FromKey:   fromKey,
		ToKey:     sig.ToKey,
		FromModel: fromModel,
		ToModel:   sig.ToModel,
		Pool:      sig.Pool,
		Reason:    sig.Reason,
		Trigger:   "hook_stop",
	})
	if !isolate {
		if headless {
			args = withConversationArg(args, sig.ConversationID)
		} else {
			args = withInteractiveResumeArgs(args, sig.ConversationID, sig.RootConfirmed)
		}
	}
	return sig.ToKey, sig.ToModel, args, switchesUsed + 1
}

func withModelArg(args []string, model string) []string {
	cleanModel := strings.TrimSpace(model)
	if cleanModel == "" {
		return slices.Clone(args)
	}
	splitIdx := slices.Index(args, "--")
	pre := args
	var post []string
	if splitIdx >= 0 {
		pre = args[:splitIdx]
		post = args[splitIdx:]
	}
	filtered := make([]string, 0, len(pre))
	for i := 0; i < len(pre); i++ {
		a := pre[i]
		if a == "--model" {
			if i+1 < len(pre) {
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--model=") {
			continue
		}
		filtered = append(filtered, a)
	}
	out := make([]string, 0, 2+len(filtered)+len(post))
	out = append(out, "--model", cleanModel)
	out = append(out, filtered...)
	out = append(out, post...)
	return out
}

type parsedResumeFlag struct {
	matched    bool
	convID     string
	isContinue bool
	isConvFlag bool
	eqPrefix   string
	nextIndex  int
}

func parseResumeFlag(args []string, i int) parsedResumeFlag {
	a := args[i]
	switch {
	case a == "--conversation" || a == "--resume" || a == "-r":
		if i+1 < len(args) {
			return parsedResumeFlag{matched: true, isConvFlag: true, convID: strings.TrimSpace(args[i+1]), nextIndex: i + 1}
		}
		return parsedResumeFlag{matched: true, isConvFlag: true, nextIndex: i}
	case a == "-c" || a == "--continue":
		return parsedResumeFlag{matched: true, isContinue: true, nextIndex: i}
	}
	for _, pref := range []string{"--conversation=", "--resume=", "-r="} {
		if strings.HasPrefix(a, pref) {
			return parsedResumeFlag{
				matched:    true,
				isConvFlag: true,
				convID:     strings.TrimSpace(strings.TrimPrefix(a, pref)),
				eqPrefix:   pref,
				nextIndex:  i,
			}
		}
	}
	return parsedResumeFlag{nextIndex: i}
}

func withInteractiveResumeArgs(args []string, cid string, rootConfirmed bool) []string {
	splitIdx := slices.Index(args, "--")
	pre := args
	var post []string
	if splitIdx >= 0 {
		pre = args[:splitIdx]
		post = args[splitIdx:]
	}

	var existingCID string
	filtered := make([]string, 0, len(pre))

	for i := 0; i < len(pre); i++ {
		if rf := parseResumeFlag(pre, i); rf.matched {
			if !rf.isContinue && existingCID == "" && rf.convID != "" {
				existingCID = rf.convID
			}
			i = rf.nextIndex
			continue
		}
		a := pre[i]
		switch {
		case a == "-i" || a == "--prompt-interactive":
			if i+1 < len(pre) {
				i++
			}
		case strings.HasPrefix(a, "-i=") || strings.HasPrefix(a, "--prompt-interactive="):
		default:
			filtered = append(filtered, a)
		}
	}

	cleanCID := strings.TrimSpace(cid)
	targetCID := cleanCID
	if existingCID != "" && (cleanCID == "" || !rootConfirmed) {
		targetCID = existingCID
	}
	var resume []string
	if targetCID != "" {
		resume = []string{"--conversation", targetCID, "-i", "continue"}
	} else {
		resume = []string{"--continue", "-i", "continue"}
	}

	out := make([]string, 0, len(resume)+len(filtered)+len(post))
	out = append(out, resume...)
	out = append(out, filtered...)
	out = append(out, post...)
	return out
}

func withConversationArg(args []string, cid string) []string {
	cleanID := strings.TrimSpace(cid)
	out := slices.Clone(args)
	if cleanID == "" {
		return out
	}

	hasAnyResumeFlag := false
	for i := 0; i < len(out); i++ {
		if out[i] == "--" {
			break
		}
		rf := parseResumeFlag(out, i)
		if !rf.matched {
			continue
		}
		hasAnyResumeFlag = true
		if rf.isConvFlag {
			if rf.eqPrefix != "" {
				out[i] = rf.eqPrefix + cleanID
				return out
			}
			if rf.nextIndex > i {
				out[rf.nextIndex] = cleanID
				return out
			}
		}
		i = rf.nextIndex
	}

	if hasAnyResumeFlag {
		return out
	}

	// Prepend before positional arguments so agy's stdlib flag parser sees --conversation.
	return append([]string{"--conversation", cleanID}, out...)
}

type cappedTailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newCappedTailBuffer(maxBytes int) *cappedTailBuffer {
	return &cappedTailBuffer{max: maxBytes}
}

func (b *cappedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.max <= 0 {
		return len(p), nil
	}
	if len(p) >= b.max {
		b.buf = append(b.buf[:0], p[len(p)-b.max:]...)
		return len(p), nil
	}
	excess := len(b.buf) + len(p) - b.max
	if excess > 0 {
		copy(b.buf, b.buf[excess:])
		b.buf = b.buf[:len(b.buf)-excess]
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *cappedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
