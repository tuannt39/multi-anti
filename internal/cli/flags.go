package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/tuannt/multi-anti/internal/domain"
)

func resolveAccountKey(state domain.StoreState, raw string) (domain.AccountKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("account identifier cannot be empty")
	}
	if _, ok := state.Accounts[domain.AccountKey(trimmed)]; ok {
		return domain.AccountKey(trimmed), nil
	}
	if norm, err := domain.NormalizeAccountKey(trimmed, ""); err == nil {
		if _, ok := state.Accounts[norm]; ok {
			return norm, nil
		}
	}
	if normID, err := domain.NormalizeAccountKey("", trimmed); err == nil {
		if _, ok := state.Accounts[normID]; ok {
			return normID, nil
		}
	}

	var aliasMatches []domain.AccountKey
	for _, k := range sortedAccountKeys(state.Accounts) {
		acc := state.Accounts[k]
		if strings.EqualFold(strings.TrimSpace(acc.DisplayName), trimmed) ||
			(acc.AccountID != "" && strings.EqualFold(acc.AccountID, trimmed)) {
			aliasMatches = append(aliasMatches, k)
		}
	}
	if len(aliasMatches) == 1 {
		return aliasMatches[0], nil
	}
	if len(aliasMatches) > 1 {
		strs := make([]string, len(aliasMatches))
		for i, k := range aliasMatches {
			strs[i] = string(k)
		}
		return "", fmt.Errorf("ambiguous account %q matches: %s", raw, strings.Join(strs, ", "))
	}
	return "", fmt.Errorf("account %q not found", raw)
}

func parseTargetPoolFlag(raw string, allowAll bool) (domain.QuotaPool, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", nil
	}
	if trimmed == "all" {
		if allowAll {
			return "", nil
		}
		return "", errors.New("invalid --pool \"all\" (expected gemini or 3p)")
	}
	p := domain.QuotaPool(trimmed)
	switch p {
	case domain.PoolGemini, domain.Pool3P:
		return p, nil
	default:
		if allowAll {
			return "", fmt.Errorf("invalid --pool %q (expected gemini, 3p, or all)", raw)
		}
		return "", fmt.Errorf("invalid --pool %q (expected gemini or 3p)", raw)
	}
}

func parseModelChainFlag(raw string) (chain []string, disabled bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return nil, true
	}
	chain = domain.NormalizeModelChain(strings.Split(trimmed, ","))
	if len(chain) == 0 {
		return nil, true
	}
	return chain, false
}

func parseFallbackOrderFlag(raw string) (domain.FallbackOrder, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return "", nil
	}
	order := domain.FallbackOrder(trimmed)
	if !order.IsValid() {
		return "", fmt.Errorf("invalid --fallback-order %q (expected model_then_account or account_then_model)", raw)
	}
	return order, nil
}

func parseInterspersedFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	var flagArgs []string
	var positionals []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}

		if _, err := strconv.Atoi(arg); err == nil {
			positionals = append(positionals, arg)
			continue
		}

		name := strings.TrimPrefix(arg, "--")
		if name == arg {
			name = strings.TrimPrefix(arg, "-")
		}
		name, _, hasEq := strings.Cut(name, "=")

		f := fs.Lookup(name)
		if f == nil {
			flagArgs = append(flagArgs, arg)
			continue
		}
		flagArgs = append(flagArgs, arg)
		if !hasEq && !isBoolFlag(f) && i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}

	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	return append(positionals, fs.Args()...), nil
}

func isBoolFlag(f *flag.Flag) bool {
	type boolFlagger interface {
		IsBoolFlag() bool
	}
	bf, ok := f.Value.(boolFlagger)
	return ok && bf.IsBoolFlag()
}

func flagVisited(fs *flag.FlagSet, name string) bool {
	visited := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			visited = true
		}
	})
	return visited
}

func preprocessWatchFlag(args []string, def time.Duration) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			out = append(out, args[i:]...)
			break
		}
		if arg == "--watch" || arg == "-watch" {
			if i+1 < len(args) {
				if _, err := time.ParseDuration(args[i+1]); err == nil {
					out = append(out, "--watch="+args[i+1])
					i++
					continue
				}
			}
			out = append(out, "--watch="+def.String())
			continue
		}
		out = append(out, arg)
	}
	return out
}

func hasHelpFlag(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "-h" || arg == "--help" {
			return true
		}
	}
	return false
}

func parseBoolFlagValue(flagName, val string) (bool, error) {
	b, err := strconv.ParseBool(val)
	if err != nil {
		return false, fmt.Errorf("invalid boolean value %q for %s", val, flagName)
	}
	return b, nil
}

func parseNonNegInt(flagName, val string) (int, error) {
	n, err := strconv.Atoi(val)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer, got %q", flagName, val)
	}
	return n, nil
}

func resolveBinaryCommand() string {
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return "multi-anti"
	}
	lowerBase := strings.ToLower(filepath.Base(exe))
	if strings.HasSuffix(lowerBase, ".test") || strings.HasSuffix(lowerBase, ".test.exe") {
		return "multi-anti"
	}
	return exe
}

func ptrAccountView(v AccountView) *AccountView {
	return &v
}

func isNullJSON(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

func (a *App) printRootHelp(w io.Writer) {
	fmt.Fprint(w, `multi-anti - Multi-account OAuth quota manager and auto-switcher for Antigravity CLI (agy)

Usage:
  multi-anti <command> [options]

Account Management:
  login                    Authenticate and add/update an account via OAuth PKCE
  import [path]            Import native agy token or multi-account JSON export
  accounts, list, ls       List managed accounts, health, and primary quota
  switch [email-or-key]    Stage a specific account or switch to the next ready account
  next                     Switch to the next ready account
  enable <email-or-key>    Mark an account ready
  disable <email-or-key>   Disable an account from selection
  priority <key> <int>     Set account tie-break priority (higher wins)
  remove, rm <key>         Delete an account, its isolated profile, and matching staged token

Quota & Execution:
  quota, usage, status     Fetch and rank CloudCode quota across accounts
  run, agy [flags] [--]    Launch agy with selected account and automatic failover
  policy                   View or update account selection policy

Integration & Diagnostics:
  plugin <install|uninstall|status>  Manage the agy plugin bundle and statusLine
  statusline [install|uninstall]     Render or install the agy statusLine command
  hook <session-start|stop>          Execute an agy plugin lifecycle hook
  doctor                             Inspect agy binary, state, backup, and plugin health
  restore, restore-native            Restore pre-multi-anti native token and statusLine
  version, -v, --version             Show multi-anti version
  help [command]                     Show help

Run 'multi-anti help <command>' for command-specific flags.
`)
}

func (a *App) printSubcommandHelp(cmd string, w io.Writer) bool {
	var text string
	switch cmd {
	case "login":
		text = "Usage: multi-anti login [--no-browser] [--timeout 3m] [--priority N] [--alias <name>] [--no-refresh] [--agy-bin <path>] [--json]\n"
	case "import":
		text = "Usage: multi-anti import [path] [--native] [--priority N] [--alias <name>] [--no-refresh] [--json]\n"
	case "accounts", "list", "ls":
		text = "Usage: multi-anti accounts [--json]\nAliases: list, ls\n"
	case "quota", "usage", "status":
		text = "Usage: multi-anti quota [--no-refresh|--cached] [--refresh] [--watch[=30s]] [--models] [--pool <gemini|3p|all>] [--json]\nAliases: usage, status\n"
	case "switch":
		text = "Usage: multi-anti switch [email-or-key] [--model <m>] [--pool <gemini|3p|all>] [--no-refresh] [--force] [--json]\n"
	case "next":
		text = "Usage: multi-anti next [--model <m>] [--pool <gemini|3p|all>] [--no-refresh] [--json]\n"
	case "run", "agy":
		text = `Usage: multi-anti run [multi-anti flags] [agy args...] [-- <agy args...>]
Aliases: agy

multi-anti flags (before '--'):
  --account <email-or-key>           Explicitly select an account
  --model <model>                    Select account pool for model AND forward --model to agy
  --pool <gemini|3p>                 Override target quota pool for selection
  --model-chain <m1,m2,...|none>     Ordered model failover chain (overrides policy; 'none' disables)
  --fallback-order <order>           Failover order: model_then_account or account_then_model
  --isolate                          Run agy in a per-account HOME directory
  --no-refresh                       Skip pre-launch quota refresh
  --auto-relaunch                    Relaunch and continue interactive agy on Stop switch signal (default true)
  --no-auto-relaunch                 Disable automatic interactive relaunch on quota switch
  --max-switches <N>                 Max auto-switch retries (default max(3, accounts * chain))
  --agy-bin <path>                   Override agy executable path
`
	case "policy":
		text = "Usage: multi-anti policy [--mode highest_remaining|fill_first|round_robin|priority] [--threshold <0..1>] [--cooldown <dur>] [--refresh-skew <dur>] [--pool <gemini|3p|all>] [--model-chain <m1,m2,...|none>] [--fallback-order <model_then_account|account_then_model>] [--json]\n"
	case "enable":
		text = "Usage: multi-anti enable <email-or-key>\n"
	case "disable":
		text = "Usage: multi-anti disable <email-or-key>\n"
	case "priority":
		text = "Usage: multi-anti priority <email-or-key> <int>\n"
	case "remove", "rm":
		text = "Usage: multi-anti remove <email-or-key>\nAliases: rm\n"
	case "plugin":
		text = "Usage: multi-anti plugin <install|uninstall|status> [--bin <path>] [--no-statusline] [--json]\n"
	case "statusline":
		text = "Usage: multi-anti statusline [install|uninstall|render] [--bin <path>]\n"
	case "hook":
		text = "Usage: multi-anti hook <session-start|stop>\n"
	case "doctor":
		text = "Usage: multi-anti doctor [--json]\n"
	case "restore", "restore-native":
		text = "Usage: multi-anti restore\nAliases: restore-native\n"
	case "version":
		text = "Usage: multi-anti version\n"
	default:
		return false
	}
	fmt.Fprint(w, text)
	return true
}
