package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/tuannt/multi-anti/internal/domain"
	"github.com/tuannt/multi-anti/internal/oauth"
	"github.com/tuannt/multi-anti/internal/platform"
	"github.com/tuannt/multi-anti/internal/quota"
)

const agyAuthURLPrefix = "https://accounts.google.com/"

func (a *App) cmdLogin(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("login", a.stdout)
		return 0
	}

	fs := a.newFlagSet("login")
	noBrowser := fs.Bool("no-browser", false, "")
	timeout := fs.Duration("timeout", defaultLoginTimeout, "")
	priority := fs.Int("priority", 0, "")
	alias := fs.String("alias", "", "")
	noRefresh := fs.Bool("no-refresh", false, "")
	agyBinFlag := fs.String("agy-bin", "", "")
	jsonOut := fs.Bool("json", false, "")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return a.usageFail(err.Error())
	}
	if len(pos) > 0 {
		return a.usageFail(fmt.Sprintf("unexpected argument %q", pos[0]))
	}
	if *timeout <= 0 {
		return a.usageFail("--timeout must be positive")
	}

	st, _, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}

	effectiveAgyBin := a.agyBin
	if strings.TrimSpace(*agyBinFlag) != "" {
		effectiveAgyBin = strings.TrimSpace(*agyBinFlag)
	}

	identity, creds, err := a.oauth.Login(ctx, oauth.LoginOptions{
		NoBrowser:    *noBrowser,
		ManualInput:  a.stdin,
		PromptOutput: a.stderr,
		Timeout:      *timeout,
	})
	if errors.Is(err, oauth.ErrMissingClientID) {
		identity, creds, err = a.loginViaAgy(ctx, effectiveAgyBin, *noBrowser, *timeout)
	}
	if err != nil {
		return a.fail(err)
	}

	key := identity.Key
	if strings.TrimSpace(string(key)) == "" {
		key, err = domain.NormalizeAccountKey(identity.Email, identity.AccountID)
		if err != nil {
			return a.fail(err)
		}
		identity.Key = key
	}

	now, displayLoc := a.observeTime()
	hasPriority := flagVisited(fs, "priority")
	hasAlias := flagVisited(fs, "alias")

	state, err := st.Update(ctx, func(s *domain.StoreState) error {
		upsertAccount(s, identity, creds, upsertOptions{
			Priority:    *priority,
			HasPriority: hasPriority,
			Alias:       *alias,
			HasAlias:    hasAlias,
			Now:         now,
		})
		return nil
	})
	if err != nil {
		return a.fail(err)
	}

	var warnings []string
	if !*noRefresh && a.fetcher != nil {
		results, refErr := quota.RefreshAndFetchAll(ctx, st, a.oauth, a.fetcher, []domain.AccountKey{key}, quota.FetchOptions{Now: now})
		if refErr != nil {
			warnings = append(warnings, fmt.Sprintf("quota refresh failed: %v", refErr))
		} else {
			for _, r := range results {
				if r.Err != nil {
					warnings = append(warnings, fmt.Sprintf("%s: quota refresh failed: %v", r.Key, r.Err))
				}
			}
		}
		if latest, loadErr := st.Load(ctx); loadErr == nil {
			state = latest
		}
	}

	acc := state.Accounts[key]
	if *jsonOut {
		view := ImportResultView{
			ActiveKey: state.ActiveKey,
			Imported:  []AccountView{buildAccountView(acc, state.ActiveKey, state.Policy.TargetPool, true, state.Policy.MinRemainingThreshold, now, displayLoc)},
			Warnings:  warnings,
		}
		if err := writeJSON(a.stdout, view); err != nil {
			return a.fail(err)
		}
		return 0
	}

	for _, w := range warnings {
		fmt.Fprintf(a.stderr, "warning: %s\n", w)
	}
	activeNote := ""
	if state.ActiveKey == key {
		activeNote = " (active)"
	}
	fmt.Fprintf(a.stdout, "Logged in %s%s\n", formatAccountLabel(acc), activeNote)
	return 0
}

func (a *App) loginViaAgy(ctx context.Context, agyBin string, noBrowser bool, timeout time.Duration) (domain.AccountIdentity, domain.AccountCredentials, error) {
	resolvedAgy, err := exec.LookPath(agyBin)
	if err != nil {
		return domain.AccountIdentity{}, domain.AccountCredentials{}, fmt.Errorf("resolve agy binary %q: %w", agyBin, err)
	}

	tmpHome, err := os.MkdirTemp("", "multi-anti-agy-login-*")
	if err != nil {
		return domain.AccountIdentity{}, domain.AccountCredentials{}, fmt.Errorf("create isolated login home: %w", err)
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
			return domain.AccountIdentity{}, domain.AccountCredentials{}, fmt.Errorf("prepare isolated agy dir %q: %w", d, err)
		}
	}

	if timeout <= 0 {
		timeout = defaultLoginTimeout
	}
	loginCtx, cancelTimeout := context.WithTimeout(ctx, timeout)
	defer cancelTimeout()
	agyCtx, cancelAgy := context.WithCancel(loginCtx)
	defer cancelAgy()

	cmd := exec.CommandContext(agyCtx, resolvedAgy, "-p", "OK")
	cmd.Env = oauth.BuildIsolatedAgyEnv(os.Environ(), tmpHome)
	cmd.Stdin = a.stdin
	cmd.WaitDelay = 2 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return domain.AccountIdentity{}, domain.AccountCredentials{}, fmt.Errorf("create agy stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_ = stdoutPipe.Close()
		return domain.AccountIdentity{}, domain.AccountCredentials{}, fmt.Errorf("create agy stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return domain.AccountIdentity{}, domain.AccountCredentials{}, fmt.Errorf("start agy login: %w", err)
	}

	forwarder := &agyOutputForwarder{
		stderr:        a.stderr,
		openBrowserFn: a.openBrowserFn,
		noBrowser:     noBrowser,
	}

	var pipeWG sync.WaitGroup
	pipeWG.Add(2)
	go func() {
		defer pipeWG.Done()
		forwarder.streamPipe(stdoutPipe)
	}()
	go func() {
		defer pipeWG.Done()
		forwarder.streamPipe(stderrPipe)
	}()

	waitDone := make(chan error, 1)
	go func() {
		// Drain pipe readers before Wait so Wait never closes pipes out from under active reads.
		pipeWG.Wait()
		waitDone <- cmd.Wait()
	}()

	finishAgyProcess := func() {
		cancelAgy()
		timer := time.NewTimer(cmd.WaitDelay + time.Second)
		defer timer.Stop()
		select {
		case <-waitDone:
		case <-timer.C:
			_ = stdoutPipe.Close()
			_ = stderrPipe.Close()
			<-waitDone
		}
		pipeWG.Wait()
	}

	tokenPath := filepath.Join(agyDir, "antigravity-oauth-token")
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if id, creds, ok := readValidAgyLoginToken(tokenPath); ok {
				forwarder.Mute()
				finishAgyProcess()
				return id, creds, nil
			}
		case waitErr := <-waitDone:
			pipeWG.Wait()
			if id, creds, ok := readValidAgyLoginToken(tokenPath); ok {
				return id, creds, nil
			}
			if waitErr != nil {
				return domain.AccountIdentity{}, domain.AccountCredentials{}, fmt.Errorf("agy login failed: %w", waitErr)
			}
			return domain.AccountIdentity{}, domain.AccountCredentials{}, fmt.Errorf("agy login failed: agy exited without writing %s", tokenPath)
		case <-loginCtx.Done():
			finishAgyProcess()
			if id, creds, ok := readValidAgyLoginToken(tokenPath); ok && ctx.Err() == nil {
				return id, creds, nil
			}
			if err := ctx.Err(); err != nil {
				return domain.AccountIdentity{}, domain.AccountCredentials{}, fmt.Errorf("agy login failed: %w", err)
			}
			return domain.AccountIdentity{}, domain.AccountCredentials{}, fmt.Errorf("agy login failed: %w", loginCtx.Err())
		}
	}
}

type agyOutputForwarder struct {
	mu            sync.Mutex
	stderr        io.Writer
	openBrowserFn func(url string) error
	noBrowser     bool
	browserOpened bool
	muted         bool
}

func (f *agyOutputForwarder) Mute() {
	f.mu.Lock()
	f.muted = true
	f.mu.Unlock()
}

func (f *agyOutputForwarder) claimBrowserOpen() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.browserOpened || f.muted {
		return false
	}
	f.browserOpened = true
	return true
}

func (f *agyOutputForwarder) streamPipe(r io.Reader) {
	const maxScanBuf = 16 * 1024
	buf := make([]byte, 4096)
	var scanBuf string
	extractURL := !f.noBrowser && f.openBrowserFn != nil

	processChunk := func(atEOF bool) {
		if !extractURL {
			return
		}
		idx := strings.Index(scanBuf, agyAuthURLPrefix)
		if idx < 0 {
			if !atEOF && len(scanBuf) > len(agyAuthURLPrefix)-1 {
				scanBuf = scanBuf[len(scanBuf)-(len(agyAuthURLPrefix)-1):]
			} else if atEOF {
				scanBuf = ""
			}
			return
		}

		rest := scanBuf[idx:]
		end := strings.IndexFunc(rest, unicode.IsSpace)
		if end < 0 {
			if !atEOF {
				if len(rest) > maxScanBuf {
					rest = rest[:maxScanBuf]
				}
				scanBuf = rest
				return
			}
			end = len(rest)
		}

		urlStr := rest[:end]
		extractURL = false
		scanBuf = ""
		if f.claimBrowserOpen() {
			if openErr := f.openBrowserFn(urlStr); openErr != nil {
				f.mu.Lock()
				if !f.muted {
					fmt.Fprintf(f.stderr, "Browser launch failed (%v); open the URL above manually.\n", openErr)
				}
				f.mu.Unlock()
			}
		}
	}

	for {
		n, readErr := r.Read(buf)
		if n > 0 {
			f.mu.Lock()
			if !f.muted {
				_, _ = f.stderr.Write(buf[:n])
			}
			f.mu.Unlock()
			if extractURL {
				scanBuf += string(buf[:n])
				processChunk(false)
			}
		}
		if readErr != nil {
			if extractURL && scanBuf != "" {
				processChunk(true)
			}
			return
		}
	}
}

func readValidAgyLoginToken(tokenPath string) (domain.AccountIdentity, domain.AccountCredentials, bool) {
	data, err := os.ReadFile(tokenPath)
	if err != nil {
		return domain.AccountIdentity{}, domain.AccountCredentials{}, false
	}
	id, creds, err := oauth.DecodeAgyTokenFile(data)
	if err != nil {
		return domain.AccountIdentity{}, domain.AccountCredentials{}, false
	}
	if strings.TrimSpace(string(id.Key)) == "" {
		return domain.AccountIdentity{}, domain.AccountCredentials{}, false
	}
	if strings.TrimSpace(creds.AccessToken) == "" && strings.TrimSpace(creds.RefreshToken) == "" {
		return domain.AccountIdentity{}, domain.AccountCredentials{}, false
	}
	return id, creds, true
}

type importedCredentialRecord struct {
	identity    domain.AccountIdentity
	creds       domain.AccountCredentials
	priority    int
	hasPriority bool
	alias       string
	hasAlias    bool
}

func (a *App) cmdImport(ctx context.Context, args []string) int {
	if hasHelpFlag(args) {
		a.printSubcommandHelp("import", a.stdout)
		return 0
	}

	fs := a.newFlagSet("import")
	native := fs.Bool("native", false, "")
	priority := fs.Int("priority", 0, "")
	alias := fs.String("alias", "", "")
	noRefresh := fs.Bool("no-refresh", false, "")
	jsonOut := fs.Bool("json", false, "")

	pos, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return a.usageFail(err.Error())
	}
	if len(pos) > 1 {
		return a.usageFail(fmt.Sprintf("unexpected argument %q", pos[1]))
	}
	if *native && len(pos) == 1 {
		return a.usageFail("cannot specify both [path] and --native")
	}

	st, paths, err := a.ensureStore()
	if err != nil {
		return a.fail(err)
	}

	targetPath := paths.NativeAgyTokenPath()
	if len(pos) == 1 {
		targetPath = pos[0]
	}

	records, err := a.readImportRecords(ctx, targetPath, *native)
	if err != nil {
		return a.fail(err)
	}

	now, displayLoc := a.observeTime()
	flagHasPriority := flagVisited(fs, "priority")
	flagHasAlias := flagVisited(fs, "alias")

	importedKeys := make([]domain.AccountKey, 0, len(records))
	state, err := st.Update(ctx, func(s *domain.StoreState) error {
		for _, rec := range records {
			effPriority := rec.priority
			effHasPriority := rec.hasPriority
			if flagHasPriority {
				effPriority = *priority
				effHasPriority = true
			}
			effAlias := rec.alias
			effHasAlias := rec.hasAlias
			if flagHasAlias {
				effAlias = *alias
				effHasAlias = true
			}
			upsertAccount(s, rec.identity, rec.creds, upsertOptions{
				Priority:    effPriority,
				HasPriority: effHasPriority,
				Alias:       effAlias,
				HasAlias:    effHasAlias,
				Now:         now,
			})
			importedKeys = append(importedKeys, rec.identity.Key)
		}
		return nil
	})
	if err != nil {
		return a.fail(err)
	}

	var warnings []string
	if !*noRefresh && a.fetcher != nil && len(importedKeys) > 0 {
		results, refErr := quota.RefreshAndFetchAll(ctx, st, a.oauth, a.fetcher, importedKeys, quota.FetchOptions{Now: now})
		if refErr != nil {
			warnings = append(warnings, fmt.Sprintf("quota refresh failed: %v", refErr))
		} else {
			for _, r := range results {
				if r.Err != nil {
					warnings = append(warnings, fmt.Sprintf("%s: quota refresh failed: %v", r.Key, r.Err))
				}
			}
		}
		if latest, loadErr := st.Load(ctx); loadErr == nil {
			state = latest
		}
	}

	if *jsonOut {
		views := make([]AccountView, 0, len(importedKeys))
		for _, k := range importedKeys {
			if acc, ok := state.Accounts[k]; ok {
				views = append(views, buildAccountView(acc, state.ActiveKey, state.Policy.TargetPool, true, state.Policy.MinRemainingThreshold, now, displayLoc))
			}
		}
		view := ImportResultView{
			ActiveKey: state.ActiveKey,
			Imported:  views,
			Warnings:  warnings,
		}
		if err := writeJSON(a.stdout, view); err != nil {
			return a.fail(err)
		}
		return 0
	}

	for _, w := range warnings {
		fmt.Fprintf(a.stderr, "warning: %s\n", w)
	}
	for _, k := range importedKeys {
		acc := state.Accounts[k]
		activeNote := ""
		if state.ActiveKey == k {
			activeNote = " (active)"
		}
		fmt.Fprintf(a.stdout, "Imported %s%s\n", formatAccountLabel(acc), activeNote)
	}
	return 0
}

func (a *App) readImportRecords(ctx context.Context, path string, forceNative bool) ([]importedCredentialRecord, error) {
	if !forceNative {
		if raw, err := os.ReadFile(path); err == nil {
			if multi, ok, parseErr := tryParseMultiAccountImport(raw); ok {
				if parseErr != nil {
					return nil, parseErr
				}
				return multi, nil
			}
		}
	}

	identity, creds, err := a.oauth.ImportNativeToken(ctx, path)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(creds.AccessToken) == "" && strings.TrimSpace(creds.RefreshToken) == "" {
		return nil, oauth.ErrMissingToken
	}
	key := identity.Key
	if strings.TrimSpace(string(key)) == "" {
		key, err = domain.NormalizeAccountKey(identity.Email, identity.AccountID)
		if err != nil {
			return nil, err
		}
		identity.Key = key
	}
	return []importedCredentialRecord{{identity: identity, creds: creds}}, nil
}

func tryParseMultiAccountImport(raw []byte) ([]importedCredentialRecord, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false, nil
	}

	var items []json.RawMessage
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, true, fmt.Errorf("parse multi-account JSON array: %w", err)
		}
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, false, nil
		}
		rawAccounts, hasAccounts := obj["accounts"]
		if !hasAccounts || isNullJSON(rawAccounts) {
			return nil, false, nil
		}
		if _, hasTok := obj["token"]; hasTok {
			return nil, false, nil
		}
		if _, hasRT := obj["refresh_token"]; hasRT {
			return nil, false, nil
		}
		if _, hasAT := obj["access_token"]; hasAT {
			return nil, false, nil
		}
		accTrim := bytes.TrimSpace(rawAccounts)
		if len(accTrim) == 0 {
			return nil, true, errors.New("multi-account JSON has empty accounts field")
		}
		switch accTrim[0] {
		case '[':
			if err := json.Unmarshal(accTrim, &items); err != nil {
				return nil, true, fmt.Errorf("parse accounts array: %w", err)
			}
		case '{':
			var accMap map[string]json.RawMessage
			if err := json.Unmarshal(accTrim, &accMap); err != nil {
				return nil, true, fmt.Errorf("parse accounts object: %w", err)
			}
			keys := make([]string, 0, len(accMap))
			for k := range accMap {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				items = append(items, accMap[k])
			}
		default:
			return nil, true, errors.New("multi-account JSON accounts must be an array or object")
		}
	default:
		return nil, false, nil
	}

	if len(items) == 0 {
		return nil, true, errors.New("multi-account JSON contains no accounts")
	}

	records := make([]importedCredentialRecord, 0, len(items))
	for i, item := range items {
		rec, err := decodeImportEntry(item)
		if err != nil {
			return nil, true, fmt.Errorf("import entry %d: %w", i, err)
		}
		records = append(records, rec)
	}
	return records, true, nil
}

func decodeImportEntry(raw json.RawMessage) (importedCredentialRecord, error) {
	var meta struct {
		Email       string          `json:"email"`
		AccountID   string          `json:"account_id"`
		DisplayName string          `json:"display_name"`
		Alias       string          `json:"alias"`
		Priority    *int            `json:"priority"`
		Creds       json.RawMessage `json:"creds"`
	}
	_ = json.Unmarshal(raw, &meta)

	decodePayload := raw
	if len(bytes.TrimSpace(meta.Creds)) > 0 && !isNullJSON(meta.Creds) {
		var merged map[string]json.RawMessage
		if err := json.Unmarshal(meta.Creds, &merged); err == nil && merged != nil {
			if meta.Email != "" && merged["email"] == nil {
				if b, err := json.Marshal(meta.Email); err == nil {
					merged["email"] = b
				}
			}
			if meta.AccountID != "" && merged["account_id"] == nil {
				if b, err := json.Marshal(meta.AccountID); err == nil {
					merged["account_id"] = b
				}
			}
			if meta.DisplayName != "" && merged["display_name"] == nil {
				if b, err := json.Marshal(meta.DisplayName); err == nil {
					merged["display_name"] = b
				}
			}
			if b, err := json.Marshal(merged); err == nil {
				decodePayload = b
			}
		}
	}

	identity, creds, err := oauth.DecodeAgyTokenFile(decodePayload)
	if err != nil {
		return importedCredentialRecord{}, err
	}
	alias := strings.TrimSpace(meta.Alias)
	hasAlias := alias != ""
	if !hasAlias && strings.TrimSpace(meta.DisplayName) != "" {
		alias = strings.TrimSpace(meta.DisplayName)
		hasAlias = true
	}

	rec := importedCredentialRecord{
		identity: identity,
		creds:    creds,
		alias:    alias,
		hasAlias: hasAlias,
	}
	if meta.Priority != nil {
		rec.priority = *meta.Priority
		rec.hasPriority = true
	}
	return rec, nil
}

type upsertOptions struct {
	Priority    int
	HasPriority bool
	Alias       string
	HasAlias    bool
	Now         time.Time
}

func upsertAccount(s *domain.StoreState, id domain.AccountIdentity, creds domain.AccountCredentials, opts upsertOptions) {
	if s.Accounts == nil {
		s.Accounts = make(map[domain.AccountKey]domain.Account)
	}
	acc, exists := s.Accounts[id.Key]
	if !exists {
		acc = domain.Account{
			Key:     id.Key,
			AddedAt: opts.Now,
		}
	} else if acc.AddedAt.IsZero() {
		acc.AddedAt = opts.Now
	}

	if e := strings.TrimSpace(id.Email); e != "" {
		acc.Email = e
	}
	if aid := strings.TrimSpace(id.AccountID); aid != "" {
		acc.AccountID = aid
	}
	if opts.HasAlias {
		acc.DisplayName = strings.TrimSpace(opts.Alias)
	} else if acc.DisplayName == "" && strings.TrimSpace(id.DisplayName) != "" {
		acc.DisplayName = strings.TrimSpace(id.DisplayName)
	}
	if opts.HasPriority {
		acc.Priority = opts.Priority
	}

	acc.Creds = creds
	acc.PoolCooldowns = nil
	acc.Health = domain.AccountHealth{
		Status:    domain.HealthReady,
		UpdatedAt: opts.Now,
	}
	s.Accounts[id.Key] = acc
	if s.ActiveKey == "" {
		s.ActiveKey = id.Key
	}
}
