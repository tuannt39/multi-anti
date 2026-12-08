package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/tuannt/multi-anti/internal/hook"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/platform"
	"github.com/tuannt/multi-anti/internal/quota"
	"github.com/tuannt/multi-anti/internal/selector"
	"github.com/tuannt/multi-anti/internal/store"
)

const (
	defaultWatchInterval = 30 * time.Second
	defaultLoginTimeout  = 3 * time.Minute
	defaultMaxSwitches   = 3
	maxHookStdinBytes    = 4 * 1024 * 1024
)

// Config configures the multi-anti CLI runtime and injectable dependencies.
type Config struct {
	Version       string
	BinaryCommand string
	AgyBinary     string
	Paths         *platform.Paths
	Store         store.Store
	OAuth         oauth.OAuthClient
	Fetcher       quota.QuotaFetcher
	Selector      selector.Selector
	OpenBrowserFn func(url string) error
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
	Now           func() time.Time
}

// App dispatches multi-anti CLI commands with configured dependencies.
type App struct {
	version       string
	binCmd        string
	agyBin        string
	customOAuth   bool
	paths         *platform.Paths
	store         store.Store
	oauth         oauth.OAuthClient
	fetcher       quota.QuotaFetcher
	selector      selector.Selector
	openBrowserFn func(url string) error
	stdin         io.Reader
	stdout        io.Writer
	stderr        io.Writer
	now           func() time.Time
	goos          string
	hasPaths      bool
	pathsData     platform.Paths
}

// NewApp constructs an App with defaults applied for omitted Config fields.
func NewApp(cfg Config) *App {
	version := strings.TrimSpace(cfg.Version)
	if version == "" {
		version = "dev"
	}
	agyBin := strings.TrimSpace(cfg.AgyBinary)
	if agyBin == "" {
		agyBin = "agy"
	}
	binCmd := strings.TrimSpace(cfg.BinaryCommand)
	if binCmd == "" {
		binCmd = resolveBinaryCommand()
	}

	customOAuth := cfg.OAuth != nil
	oauthClient := cfg.OAuth
	if oauthClient == nil {
		oauthClient = oauth.NewGoogleOAuthClient(oauth.Config{
			AgyBinary: agyBin,
		})
	}
	fetcher := cfg.Fetcher
	if fetcher == nil {
		fetcher = quota.NewCloudCodeFetcher(quota.FetcherConfig{})
	}
	sel := cfg.Selector
	if sel == nil {
		sel = selector.NewDefaultSelector()
	}

	stdin := cfg.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := cfg.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	openBrowserFn := cfg.OpenBrowserFn
	if openBrowserFn == nil {
		openBrowserFn = oauth.OpenBrowser
	}

	app := &App{
		version:       version,
		binCmd:        binCmd,
		agyBin:        agyBin,
		customOAuth:   customOAuth,
		paths:         cfg.Paths,
		store:         cfg.Store,
		oauth:         oauthClient,
		fetcher:       fetcher,
		selector:      sel,
		openBrowserFn: openBrowserFn,
		stdin:         stdin,
		stdout:        stdout,
		stderr:        stderr,
		now:           nowFn,
		goos:          runtime.GOOS,
	}
	if cfg.Store != nil {
		app.pathsData = cfg.Store.Paths()
		app.hasPaths = true
	} else if cfg.Paths != nil {
		app.pathsData = *cfg.Paths
		app.hasPaths = true
		app.store = store.NewFileStore(app.pathsData)
	}
	return app
}

// Run executes the CLI with args (excluding argv[0]) and returns the process exit code.
func Run(ctx context.Context, args []string, cfg Config) int {
	return NewApp(cfg).Run(ctx, args)
}

// Run executes the CLI command specified by args and returns the exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.printRootHelp(a.stdout)
		return 0
	}

	cmd := strings.TrimSpace(args[0])
	rest := args[1:]

	var code int
	refreshCache := false
	switch cmd {
	case "help", "-h", "--help":
		return a.cmdHelp(rest)
	case "version", "-v", "--version":
		return a.cmdVersion(rest)
	case "login":
		code, refreshCache = a.cmdLogin(ctx, rest), true
	case "import":
		code, refreshCache = a.cmdImport(ctx, rest), true
	case "accounts", "list", "ls":
		code, refreshCache = a.cmdAccounts(ctx, rest), true
	case "quota", "usage", "status":
		code, refreshCache = a.cmdQuota(ctx, rest), true
	case "switch":
		code, refreshCache = a.cmdSwitch(ctx, rest, false), true
	case "next":
		code, refreshCache = a.cmdSwitch(ctx, rest, true), true
	case "run", "agy":
		code, refreshCache = a.cmdRun(ctx, rest), true
	case "policy":
		code, refreshCache = a.cmdPolicy(ctx, rest), true
	case "enable":
		code, refreshCache = a.cmdSetHealth(ctx, "enable", rest), true
	case "disable":
		code, refreshCache = a.cmdSetHealth(ctx, "disable", rest), true
	case "priority":
		code, refreshCache = a.cmdPriority(ctx, rest), true
	case "remove", "rm":
		code, refreshCache = a.cmdRemove(ctx, rest), true
	case "plugin":
		return a.cmdPlugin(ctx, rest)
	case "statusline":
		return a.cmdStatusLine(ctx, rest)
	case "hook":
		return a.cmdHook(ctx, rest)
	case "doctor":
		return a.cmdDoctor(ctx, rest)
	case "restore", "restore-native":
		return a.cmdRestore(ctx, rest)
	default:
		fmt.Fprintf(a.stderr, "unknown command %q\nRun 'multi-anti help' for usage.\n", cmd)
		return 2
	}
	if refreshCache && code == 0 && !hasHelpFlag(rest) && a.store != nil {
		_ = hook.RefreshStatusLineCache(ctx, a.store, a.selector, a.currentTime())
	}
	return code
}

func (a *App) currentTime() time.Time {
	return a.now().UTC()
}

func (a *App) observeTime() (time.Time, *time.Location) {
	raw := a.now()
	loc := raw.Location()
	if loc == nil {
		loc = time.UTC
	}
	return raw.UTC(), loc
}

func (a *App) oauthForAgy(agyBin string) oauth.OAuthClient {
	trimmed := strings.TrimSpace(agyBin)
	if a.customOAuth || trimmed == "" || trimmed == a.agyBin {
		return a.oauth
	}
	return oauth.NewGoogleOAuthClient(oauth.Config{
		AgyBinary: trimmed,
	})
}

func (a *App) ensurePaths() (platform.Paths, error) {
	if a.hasPaths {
		return a.pathsData, nil
	}
	p, err := platform.ResolvePaths()
	if err != nil {
		return platform.Paths{}, err
	}
	a.pathsData = p
	a.hasPaths = true
	return p, nil
}

func (a *App) ensureStore() (store.Store, platform.Paths, error) {
	paths, err := a.ensurePaths()
	if err != nil {
		return nil, platform.Paths{}, err
	}
	if a.store == nil {
		a.store = store.NewFileStore(paths)
	}
	return a.store, a.store.Paths(), nil
}

func (a *App) fail(err error) int {
	fmt.Fprintf(a.stderr, "error: %v\n", err)
	return 1
}

func (a *App) usageFail(msg string) int {
	fmt.Fprintf(a.stderr, "error: %s\n", msg)
	return 2
}

func (a *App) newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func (a *App) cmdVersion(args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("version", a.stdout)
		return 0
	}
	if len(args) > 0 {
		return a.usageFail(fmt.Sprintf("unexpected argument %q", args[0]))
	}
	fmt.Fprintf(a.stdout, "multi-anti %s\n", a.version)
	return 0
}

func (a *App) cmdHelp(args []string) int {
	if len(args) == 0 {
		a.printRootHelp(a.stdout)
		return 0
	}
	if !a.printSubcommandHelp(args[0], a.stdout) {
		fmt.Fprintf(a.stderr, "unknown command %q\n", args[0])
		a.printRootHelp(a.stderr)
		return 2
	}
	return 0
}
