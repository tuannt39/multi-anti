package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/tuannt/multi-anti/internal/hook"
	"github.com/tuannt/multi-anti/internal/store"
)

func (a *App) cmdPlugin(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("plugin", a.stdout)
		return 0
	}

	fs := a.newFlagSet("plugin")
	binFlag := fs.String("bin", "", "")
	noStatusLine := fs.Bool("no-statusline", false, "")
	jsonOut := fs.Bool("json", false, "")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return a.usageFail(err.Error())
	}
	if len(pos) != 1 {
		return a.usageFail("plugin requires one of: install, uninstall, status")
	}

	paths, err := a.ensurePaths()
	if err != nil {
		return a.fail(err)
	}
	binCmd := strings.TrimSpace(*binFlag)
	if binCmd == "" {
		binCmd = a.binCmd
	}

	sub := pos[0]
	switch sub {
	case "install":
		if err := hook.InstallPlugin(ctx, paths, hook.InstallOptions{BinaryCommand: binCmd}); err != nil {
			return a.fail(err)
		}
		if !*noStatusLine {
			if err := hook.InstallStatusLine(paths, binCmd); err != nil {
				return a.fail(err)
			}
			if st, _, stErr := a.ensureStore(); stErr == nil {
				_ = hook.RefreshStatusLineCache(ctx, st, a.selector, a.currentTime())
			}
		}
	case "uninstall":
		if err := hook.UninstallPlugin(paths); err != nil {
			return a.fail(err)
		}
		if err := hook.UninstallStatusLine(paths); err != nil {
			return a.fail(err)
		}
	case "status":
	default:
		return a.usageFail(fmt.Sprintf("unknown plugin action %q (expected install, uninstall, or status)", sub))
	}

	status, err := hook.InspectPlugin(paths)
	if err != nil {
		return a.fail(err)
	}
	if *jsonOut {
		if err := writeJSON(a.stdout, status); err != nil {
			return a.fail(err)
		}
		return 0
	}
	switch sub {
	case "install":
		fmt.Fprintf(a.stdout, "Installed multi-anti plugin at %s\n", status.PluginDir)
	case "uninstall":
		fmt.Fprintf(a.stdout, "Uninstalled multi-anti plugin from %s\n", status.PluginDir)
	default:
		renderPluginStatus(a.stdout, status)
	}
	return 0
}

func (a *App) cmdStatusLine(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("statusline", a.stdout)
		return 0
	}

	fs := a.newFlagSet("statusline")
	binFlag := fs.String("bin", "", "")
	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return a.usageFail(err.Error())
	}
	if len(pos) > 1 {
		return a.usageFail(fmt.Sprintf("unexpected argument %q", pos[1]))
	}

	action := "render"
	if len(pos) == 1 {
		action = pos[0]
	}

	switch action {
	case "install":
		paths, err := a.ensurePaths()
		if err != nil {
			return a.fail(err)
		}
		binCmd := strings.TrimSpace(*binFlag)
		if binCmd == "" {
			binCmd = a.binCmd
		}
		if err := hook.InstallStatusLine(paths, binCmd); err != nil {
			return a.fail(err)
		}
		if st, _, stErr := a.ensureStore(); stErr == nil {
			_ = hook.RefreshStatusLineCache(ctx, st, a.selector, a.currentTime())
		}
		fmt.Fprintln(a.stdout, "Configured agy statusLine for multi-anti")
		return 0
	case "uninstall":
		paths, err := a.ensurePaths()
		if err != nil {
			return a.fail(err)
		}
		if err := hook.UninstallStatusLine(paths); err != nil {
			return a.fail(err)
		}
		fmt.Fprintln(a.stdout, "Removed multi-anti statusLine from agy settings")
		return 0
	case "render":
		var st store.Store
		if resolvedStore, _, storeErr := a.ensureStore(); storeErr == nil {
			st = resolvedStore
		}
		stdinBytes, _ := io.ReadAll(io.LimitReader(a.stdin, maxHookStdinBytes))
		h := hook.NewHandler(hook.HandlerConfig{
			Store:    st,
			Selector: a.selector,
			OAuth:    a.oauth,
			Now:      a.now,
		})
		line, handleErr := h.HandleStatusLine(ctx, stdinBytes)
		if handleErr != nil {
			line = "[multi-anti: unconfigured]"
		}
		if strings.TrimSpace(line) != "" {
			fmt.Fprintln(a.stdout, line)
		}
		return 0
	default:
		return a.usageFail(fmt.Sprintf("unknown statusline action %q (expected install, uninstall, or render)", action))
	}
}

func (a *App) cmdHook(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("hook", a.stdout)
		return 0
	}
	if len(args) != 1 {
		return a.usageFail("hook requires one of: session-start, stop")
	}

	st, _, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}
	stdinBytes, err := io.ReadAll(io.LimitReader(a.stdin, maxHookStdinBytes))
	if err != nil {
		return a.fail(fmt.Errorf("read hook stdin: %w", err))
	}

	h := hook.NewHandler(hook.HandlerConfig{
		Store:    st,
		Selector: a.selector,
		OAuth:    a.oauth,
		Fetcher:  a.fetcher,
		Now:      a.now,
	})

	var out []byte
	switch args[0] {
	case "session-start":
		out, err = h.HandleSessionStart(ctx, stdinBytes)
	case "stop":
		out, err = h.HandleStop(ctx, stdinBytes)
	default:
		return a.usageFail(fmt.Sprintf("unknown hook event %q (expected session-start or stop)", args[0]))
	}
	if err != nil {
		return a.fail(err)
	}
	if len(out) > 0 {
		if _, wErr := a.stdout.Write(out); wErr != nil {
			return a.fail(wErr)
		}
		if out[len(out)-1] != '\n' {
			_, _ = fmt.Fprintln(a.stdout)
		}
	}
	return 0
}
