package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/launcher"
)

type runCLIFlags struct {
	account           string
	model             string
	pool              domain.QuotaPool
	hasPool           bool
	modelChain        []string
	disableModelChain bool
	fallbackOrder     domain.FallbackOrder
	isolate           bool
	noRefresh         bool
	autoRelaunch      bool
	maxSwitches       int
	hasMaxSwitches    bool
	agyBin            string
	showHelp          bool
	agyArgs           []string
	barePreArgs       []string
}

func (a *App) cmdRun(ctx context.Context, args []string) int {
	parsed, err := parseRunArgs(args)
	if err != nil {
		return a.usageFail(err.Error())
	}
	if parsed.showHelp {
		a.printSubcommandHelp("run", a.stdout)
		return 0
	}

	st, _, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}

	loadedState, loadErr := st.Load(ctx)
	haveState := loadErr == nil
	if strings.TrimSpace(parsed.account) == "" && len(parsed.barePreArgs) > 0 {
		first := parsed.barePreArgs[0]
		if isMistakenAccountPositional(first, loadedState, haveState) {
			return a.usageFail(fmt.Sprintf("unexpected argument %q; use 'multi-anti run --account %s' to select an account (or '--' to pass arguments to agy)", first, first))
		}
	}
	if !parsed.hasMaxSwitches && haveState {
		activeChain := parsed.modelChain
		if len(activeChain) == 0 && !parsed.disableModelChain && strings.TrimSpace(parsed.model) == "" && !parsed.hasPool {
			activeChain = domain.NormalizeModelChain(loadedState.Policy.ModelChain)
		}
		wantMax := len(loadedState.Accounts) * max(1, len(activeChain))
		if wantMax > parsed.maxSwitches {
			parsed.maxSwitches = wantMax
		}
	}

	accountKey := domain.AccountKey(strings.TrimSpace(parsed.account))
	if accountKey != "" && haveState {
		if resolved, resErr := resolveAccountKey(loadedState, parsed.account); resErr == nil {
			accountKey = resolved
		}
	}

	var runPool domain.QuotaPool
	if parsed.hasPool {
		runPool = parsed.pool
	}

	agyBin := a.agyBin
	if strings.TrimSpace(parsed.agyBin) != "" {
		agyBin = strings.TrimSpace(parsed.agyBin)
	}

	res, runErr := launcher.Run(ctx, st, a.oauthForAgy(agyBin), a.fetcher, a.selector, launcher.RunOptions{
		Binary:            agyBin,
		Args:              parsed.agyArgs,
		Account:           accountKey,
		Model:             parsed.model,
		TargetPool:        runPool,
		ModelChain:        parsed.modelChain,
		DisableModelChain: parsed.disableModelChain,
		FallbackOrder:     parsed.fallbackOrder,
		Isolate:           parsed.isolate,
		NoRefresh:         parsed.noRefresh,
		AutoRelaunch:      parsed.autoRelaunch,
		MaxSwitches:       parsed.maxSwitches,
		Stdin:             a.stdin,
		Stdout:            a.stdout,
		Stderr:            a.stderr,
		Now:               a.now,
	})
	if runErr != nil {
		fmt.Fprintf(a.stderr, "error: %v\n", runErr)
		if res.ExitCode != 0 {
			return res.ExitCode
		}
		return 1
	}
	return res.ExitCode
}

func parseRunArgs(args []string) (runCLIFlags, error) {
	out := runCLIFlags{
		autoRelaunch: true,
		maxSwitches:  defaultMaxSwitches,
	}

	splitIdx := slices.Index(args, "--")
	pre := args
	var post []string
	if splitIdx >= 0 {
		pre = args[:splitIdx]
		post = args[splitIdx+1:]
	}

	prevWasAgyValueFlag := false
	for i := 0; i < len(pre); i++ {
		arg := pre[i]
		wasValue := prevWasAgyValueFlag
		prevWasAgyValueFlag = false
		switch {
		case arg == "-h" || arg == "--help":
			out.showHelp = true
			return out, nil
		case arg == "--isolate":
			out.isolate = true
		case strings.HasPrefix(arg, "--isolate="):
			v, err := parseBoolFlagValue("--isolate", strings.TrimPrefix(arg, "--isolate="))
			if err != nil {
				return out, err
			}
			out.isolate = v
		case arg == "--no-refresh":
			out.noRefresh = true
		case strings.HasPrefix(arg, "--no-refresh="):
			v, err := parseBoolFlagValue("--no-refresh", strings.TrimPrefix(arg, "--no-refresh="))
			if err != nil {
				return out, err
			}
			out.noRefresh = v
		case arg == "--auto-relaunch":
			out.autoRelaunch = true
		case strings.HasPrefix(arg, "--auto-relaunch="):
			v, err := parseBoolFlagValue("--auto-relaunch", strings.TrimPrefix(arg, "--auto-relaunch="))
			if err != nil {
				return out, err
			}
			out.autoRelaunch = v
		case arg == "--no-auto-relaunch":
			out.autoRelaunch = false
		case strings.HasPrefix(arg, "--no-auto-relaunch="):
			v, err := parseBoolFlagValue("--no-auto-relaunch", strings.TrimPrefix(arg, "--no-auto-relaunch="))
			if err != nil {
				return out, err
			}
			out.autoRelaunch = !v
		case arg == "--account":
			if i+1 >= len(pre) {
				return out, errors.New("--account requires a value")
			}
			i++
			out.account = pre[i]
		case strings.HasPrefix(arg, "--account="):
			out.account = strings.TrimPrefix(arg, "--account=")
		case arg == "--agy-bin":
			if i+1 >= len(pre) {
				return out, errors.New("--agy-bin requires a value")
			}
			i++
			out.agyBin = pre[i]
		case strings.HasPrefix(arg, "--agy-bin="):
			out.agyBin = strings.TrimPrefix(arg, "--agy-bin=")
		case arg == "--max-switches":
			if i+1 >= len(pre) {
				return out, errors.New("--max-switches requires a value")
			}
			i++
			n, err := parseNonNegInt("--max-switches", pre[i])
			if err != nil {
				return out, err
			}
			out.maxSwitches = n
			out.hasMaxSwitches = true
		case strings.HasPrefix(arg, "--max-switches="):
			n, err := parseNonNegInt("--max-switches", strings.TrimPrefix(arg, "--max-switches="))
			if err != nil {
				return out, err
			}
			out.maxSwitches = n
			out.hasMaxSwitches = true
		case arg == "--pool":
			if i+1 >= len(pre) {
				return out, errors.New("--pool requires a value")
			}
			i++
			p, err := parseTargetPoolFlag(pre[i], false)
			if err != nil {
				return out, err
			}
			out.pool = p
			out.hasPool = true
		case strings.HasPrefix(arg, "--pool="):
			p, err := parseTargetPoolFlag(strings.TrimPrefix(arg, "--pool="), false)
			if err != nil {
				return out, err
			}
			out.pool = p
			out.hasPool = true
		case arg == "--model-chain":
			if i+1 >= len(pre) {
				return out, errors.New("--model-chain requires a value")
			}
			i++
			out.modelChain, out.disableModelChain = parseModelChainFlag(pre[i])
		case strings.HasPrefix(arg, "--model-chain="):
			out.modelChain, out.disableModelChain = parseModelChainFlag(strings.TrimPrefix(arg, "--model-chain="))
		case arg == "--fallback-order":
			if i+1 >= len(pre) {
				return out, errors.New("--fallback-order requires a value")
			}
			i++
			order, err := parseFallbackOrderFlag(pre[i])
			if err != nil {
				return out, err
			}
			out.fallbackOrder = order
		case strings.HasPrefix(arg, "--fallback-order="):
			order, err := parseFallbackOrderFlag(strings.TrimPrefix(arg, "--fallback-order="))
			if err != nil {
				return out, err
			}
			out.fallbackOrder = order
		case arg == "--model":
			if i+1 >= len(pre) {
				return out, errors.New("--model requires a value")
			}
			i++
			out.model = pre[i]
			out.agyArgs = append(out.agyArgs, arg, pre[i])
		case strings.HasPrefix(arg, "--model="):
			out.model = strings.TrimPrefix(arg, "--model=")
			out.agyArgs = append(out.agyArgs, arg)
		default:
			out.agyArgs = append(out.agyArgs, arg)
			if !wasValue {
				if isAgyValueFlag(arg) {
					prevWasAgyValueFlag = true
				} else if !strings.HasPrefix(arg, "-") {
					out.barePreArgs = append(out.barePreArgs, arg)
				}
			}
		}
	}

	out.agyArgs = append(out.agyArgs, post...)
	if strings.TrimSpace(out.model) == "" {
		out.model = peekModelFlag(post)
	}
	if !out.disableModelChain && len(out.modelChain) > 0 && (strings.TrimSpace(out.model) != "" || out.hasPool) {
		return out, errors.New("cannot combine --model-chain with --model or --pool")
	}
	return out, nil
}

func isMistakenAccountPositional(arg string, state domain.StoreState, haveState bool) bool {
	if isKnownAgySubcommand(arg) {
		return false
	}
	if looksLikeEmail(arg) {
		return true
	}
	if !haveState {
		return false
	}
	_, err := resolveAccountKey(state, arg)
	return err == nil
}

func isAgyValueFlag(arg string) bool {
	switch arg {
	case "-p", "--print", "--prompt", "--print-timeout",
		"-i", "--prompt-interactive",
		"-r", "--resume", "--conversation",
		"--add-dir", "--agent", "--effort",
		"--input-format", "--json-schema", "--log-file",
		"--mode", "--output-format", "--project", "--settings":
		return true
	default:
		return false
	}
}

func isKnownAgySubcommand(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "acp", "agent", "agents", "changelog", "help", "install",
		"mcp", "mic-serve", "models", "plugin", "plugins",
		"remote-control", "update", "chat", "auth", "login",
		"logout", "version", "completion", "doctor", "config":
		return true
	default:
		return false
	}
}

func looksLikeEmail(s string) bool {
	local, dom, ok := strings.Cut(s, "@")
	if !ok || local == "" || dom == "" || strings.Contains(dom, "@") {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n/\\") {
		return false
	}
	dot := strings.IndexByte(dom, '.')
	return dot > 0 && dot < len(dom)-1
}

func peekModelFlag(args []string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		if args[i] == "--model" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], "--model=") {
			return strings.TrimPrefix(args[i], "--model=")
		}
	}
	return ""
}
