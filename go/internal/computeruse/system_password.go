package computeruse

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// SystemPasswordKeychainEnv enables computer_fill_system_password using the
	// named macOS Login Keychain generic-password service. Read by the MCP host
	// before loading the agent workspace .env so browser agents cannot set it.
	SystemPasswordKeychainEnv = "UI_HARNESS_SYSTEM_PASSWORD_KEYCHAIN"

	// SystemPasswordAccountEnv overrides the Keychain account name (default: current OS user).
	SystemPasswordAccountEnv = "UI_HARNESS_SYSTEM_PASSWORD_ACCOUNT"

	// SystemPasswordAllowAppsEnv adds comma-separated bundle IDs to the default
	// macOS system/auth prompt allowlist.
	SystemPasswordAllowAppsEnv = "UI_HARNESS_SYSTEM_PASSWORD_ALLOW_APPS"
)

// DefaultSystemPasswordBundles are macOS system authentication and password
// prompt apps allowed to receive the host Keychain password.
var DefaultSystemPasswordBundles = []string{
	"com.apple.Passwords",
	"com.apple.SecurityAgent",
	"com.apple.CoreAuthUI",
	"com.apple.CoreServicesUIAgent",
	"com.apple.LocalAuthentication",
	"com.apple.LocalAuthentication.UIAgent",
	"com.apple.systempreferences",
	"com.apple.keychainaccess",
	"com.google.Chrome",
}

// SystemPasswordConfig configures server-side Keychain password injection.
type SystemPasswordConfig struct {
	KeychainService string
	KeychainAccount string
	AllowedBundles  []string
	// FetchSecret overrides macOS Keychain lookup in tests.
	FetchSecret func(ctx context.Context) (string, error)
}

// SystemPasswordConfigFromEnv reads opt-in Keychain settings from the process
// environment. Call before paths.LoadEnv() so agent-editable .env files cannot
// enable or redirect password injection.
func SystemPasswordConfigFromEnv() SystemPasswordConfig {
	service := strings.TrimSpace(os.Getenv(SystemPasswordKeychainEnv))
	if service == "" {
		return SystemPasswordConfig{}
	}
	account := strings.TrimSpace(os.Getenv(SystemPasswordAccountEnv))
	if account == "" {
		account = strings.TrimSpace(os.Getenv("USER"))
		if account == "" {
			if u, err := user.Current(); err == nil {
				account = u.Username
			}
		}
	}
	bundles := append([]string(nil), DefaultSystemPasswordBundles...)
	if extra := strings.TrimSpace(os.Getenv(SystemPasswordAllowAppsEnv)); extra != "" {
		for item := range strings.SplitSeq(extra, ",") {
			if b := strings.TrimSpace(item); b != "" && !slices.Contains(bundles, b) {
				bundles = append(bundles, b)
			}
		}
	}
	return SystemPasswordConfig{
		KeychainService: service,
		KeychainAccount: account,
		AllowedBundles:  bundles,
	}
}

// Enabled reports whether server-side system password filling is configured.
func (c SystemPasswordConfig) Enabled() bool {
	return c.KeychainService != "" || c.FetchSecret != nil
}

type systemPasswordInput struct {
	App          string `json:"app,omitempty" jsonschema:"Target app bundle ID or name (e.g. com.apple.Passwords, com.apple.CoreAuthUI, com.apple.SecurityAgent). Provide either app or pid."`
	PID          int32  `json:"pid,omitempty" jsonschema:"Target process ID from computer_list_windows. Provide either app or pid."`
	ElementIndex *int32 `json:"element_index,omitempty" jsonschema:"Optional accessibility element index of the password field from computer_get_app_state; clicked before pasting."`
	Submit       string `json:"submit,omitempty" jsonschema:"How to submit after pasting: 'return' (default for system prompts), 'ax_confirm' (default for Apple Passwords with element_index), or 'none'."`
}

type systemPasswordOutput struct {
	OK        bool   `json:"ok"`
	BundleID  string `json:"bundle_id"`
	Submitted string `json:"submitted"`
}

// RegisterSystemPasswordTool registers computer_fill_system_password on server
// when cfg is enabled. The password is read directly from macOS Keychain into
// host memory and pasted with sensitive=true; it never passes through the model.
func (b *Backend) RegisterSystemPasswordTool(server *mcp.Server, gate Gate, cfg SystemPasswordConfig) {
	registerSystemPasswordTool(server, b.session, gate, cfg)
}

func registerSystemPasswordTool(server *mcp.Server, session *mcp.ClientSession, gate Gate, cfg SystemPasswordConfig) {
	if !cfg.Enabled() {
		return
	}
	allowed := cfg.AllowedBundles
	if len(allowed) == 0 {
		allowed = DefaultSystemPasswordBundles
	}
	fetch := cfg.FetchSecret
	if fetch == nil {
		fetch = func(ctx context.Context) (string, error) {
			return readKeychainPassword(ctx, cfg.KeychainService, cfg.KeychainAccount)
		}
	}

	mcp.AddTool(server, &mcp.Tool{
		Name: "computer_fill_system_password",
		Description: "Fill a verified macOS system authentication or Apple Passwords unlock prompt using the operator's host-local macOS Keychain secret without exposing the password to the model. " +
			"Use this whenever macOS (CoreAuthUI, SecurityAgent, CoreServicesUIAgent, System Settings), Apple Passwords, or a Chrome native passkey/Keychain sheet prompts for the Mac login password. " +
			"Pass app or pid (and element_index if a specific password field needs focus). Uses concealed transient paste and restores the clipboard immediately.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in systemPasswordInput) (*mcp.CallToolResult, systemPasswordOutput, error) {
		if in.App == "" && in.PID <= 0 {
			return nil, systemPasswordOutput{}, errors.New("provide either app or a positive pid")
		}
		if in.App != "" && in.PID > 0 {
			return nil, systemPasswordOutput{}, errors.New("provide either app or pid, not both")
		}
		submit := strings.ToLower(strings.TrimSpace(in.Submit))
		if submit != "" && submit != "return" && submit != "ax_confirm" && submit != "none" {
			return nil, systemPasswordOutput{}, fmt.Errorf("submit must be return, ax_confirm, or none: %q", in.Submit)
		}

		// Acquire screen lease and mark account_changed before touching the password.
		if gate != nil {
			done, err := gate(ctx, "computer_fill_system_password", false, json.RawMessage(`{"sensitive":true}`))
			if err != nil {
				return nil, systemPasswordOutput{}, err
			}
			defer done()
		}

		bundleID, err := resolveTargetBundle(ctx, session, in.App, in.PID)
		if err != nil {
			return nil, systemPasswordOutput{}, err
		}
		if !isAllowedBundle(allowed, bundleID) {
			return nil, systemPasswordOutput{}, fmt.Errorf("refusing to fill system password into non-allowlisted app %q", bundleID)
		}

		// Chrome hosts untrusted web pages; require a verified native AXSecureTextField
		// before ever pasting the Mac login password into Chrome.
		effectiveIndex := in.ElementIndex
		if strings.EqualFold(bundleID, "com.google.Chrome") {
			verifiedIdx, err := verifyChromeSecureField(ctx, session, in.App, in.PID, in.ElementIndex)
			if err != nil {
				return nil, systemPasswordOutput{}, fmt.Errorf("Chrome safety check failed: %w", err)
			}
			effectiveIndex = &verifiedIdx
		}

		secret, err := fetch(ctx)
		if err != nil {
			return nil, systemPasswordOutput{}, err
		}
		if secret == "" {
			return nil, systemPasswordOutput{}, errors.New("Keychain returned an empty password")
		}

		if effectiveIndex != nil {
			clickArgs := targetArgs(in.App, in.PID)
			clickArgs["element_index"] = *effectiveIndex
			if err := callHelper(ctx, session, "click", clickArgs); err != nil {
				return nil, systemPasswordOutput{}, fmt.Errorf("focus password field: %w", err)
			}
		}

		pasteArgs := targetArgs(in.App, in.PID)
		pasteArgs["format"] = "text"
		pasteArgs["sensitive"] = true
		pasteArgs["text"] = secret
		if err := callHelper(ctx, session, "paste", pasteArgs); err != nil {
			// Never include secret in error text.
			return nil, systemPasswordOutput{}, fmt.Errorf("concealed paste failed: %w", err)
		}

		if submit == "" {
			if strings.EqualFold(bundleID, "com.apple.Passwords") {
				submit = "ax_confirm"
			} else {
				submit = "return"
			}
		}

		switch submit {
		case "ax_confirm":
			// Apple Passwords exposes AXConfirm on the password field only after pasting.
			confirmIdx := effectiveIndex
			stateArgs := targetArgs(in.App, in.PID)
			stateArgs["disableDiff"] = true
			stateArgs["max_depth"] = 20
			var state struct {
				Text string `json:"text"`
			}
			if err := callHelperJSON(ctx, session, "get_app_state", stateArgs, &state); err == nil {
				if idx, ok := findSecureFieldIndex(state.Text, confirmIdx); ok {
					confirmIdx = &idx
				}
			}
			var confirmErr error
			if confirmIdx != nil {
				actArgs := targetArgs(in.App, in.PID)
				actArgs["element_index"] = *confirmIdx
				actArgs["action"] = "AXConfirm"
				confirmErr = callHelper(ctx, session, "perform_secondary_action", actArgs)
			} else {
				confirmErr = errors.New("no AXSecureTextField found for AXConfirm")
			}
			if confirmErr != nil {
				// Fall back to Return if the prompt doesn't advertise AXConfirm.
				keyArgs := targetArgs(in.App, in.PID)
				keyArgs["key"] = "Return"
				if kerr := callHelper(ctx, session, "press_key", keyArgs); kerr != nil {
					return nil, systemPasswordOutput{}, fmt.Errorf("submit password (AXConfirm: %v; Return: %w)", confirmErr, kerr)
				}
				submit = "return"
			}
		case "return":
			keyArgs := targetArgs(in.App, in.PID)
			keyArgs["key"] = "Return"
			if err := callHelper(ctx, session, "press_key", keyArgs); err != nil {
				return nil, systemPasswordOutput{}, fmt.Errorf("submit password with Return: %w", err)
			}
		case "none":
		}

		return nil, systemPasswordOutput{OK: true, BundleID: bundleID, Submitted: submit}, nil
	})
}

func readKeychainPassword(ctx context.Context, service, account string) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", errors.New("macOS Keychain lookup requires macOS")
	}
	if service == "" {
		return "", errors.New("keychain service name is empty")
	}
	args := []string{"find-generic-password", "-w", "-s", service}
	if account != "" {
		args = append(args, "-a", account)
	}
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, "/usr/bin/security", args...) //nolint:gosec // Fixed macOS security binary and host-configured service name.
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("read macOS Keychain item %q: %s", service, msg)
	}
	return strings.TrimRight(stdout.String(), "\r\n"), nil
}

func targetArgs(app string, pid int32) map[string]any {
	if pid > 0 {
		return map[string]any{"pid": pid}
	}
	return map[string]any{"app": app}
}

func callHelper(ctx context.Context, session *mcp.ClientSession, name string, args map[string]any) error {
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return err
	}
	if res.IsError {
		return errors.New(firstText(res))
	}
	return nil
}

func callHelperJSON(ctx context.Context, session *mcp.ClientSession, name string, args map[string]any, dst any) error {
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return err
	}
	if res.IsError {
		return errors.New(firstText(res))
	}
	if res.StructuredContent != nil {
		raw, err := json.Marshal(res.StructuredContent)
		if err == nil {
			if err := json.Unmarshal(raw, dst); err == nil {
				return nil
			}
		}
	}
	txt := firstText(res)
	if txt == "" {
		return fmt.Errorf("%s returned empty output", name)
	}
	return json.Unmarshal([]byte(txt), dst)
}

func firstText(res *mcp.CallToolResult) string {
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			return tc.Text
		}
	}
	return ""
}

func resolveTargetBundle(ctx context.Context, session *mcp.ClientSession, app string, pid int32) (string, error) {
	var winList struct {
		Windows []struct {
			PID      int32  `json:"pid"`
			App      string `json:"app"`
			BundleID string `json:"bundle_id"`
		} `json:"windows"`
	}
	if err := callHelperJSON(ctx, session, "list_windows", map[string]any{
		"include_auxiliary": true,
		"offset":            0,
		"page_size":         100,
	}, &winList); err == nil {
		for _, w := range winList.Windows {
			if pid > 0 && w.PID == pid && w.BundleID != "" {
				return w.BundleID, nil
			}
			if app != "" && (strings.EqualFold(w.BundleID, app) || strings.EqualFold(w.App, app)) && w.BundleID != "" {
				return w.BundleID, nil
			}
		}
	}

	var appList struct {
		Apps []struct {
			ID          string `json:"id"`
			DisplayName string `json:"displayName"`
			PID         int32  `json:"pid"`
		} `json:"apps"`
	}
	if err := callHelperJSON(ctx, session, "list_apps", map[string]any{
		"offset":    0,
		"page_size": 100,
	}, &appList); err == nil {
		for _, a := range appList.Apps {
			if pid > 0 && a.PID == pid && a.ID != "" {
				return a.ID, nil
			}
			if app != "" && (strings.EqualFold(a.ID, app) || strings.EqualFold(a.DisplayName, app)) && a.ID != "" {
				return a.ID, nil
			}
		}
	}

	if app != "" && strings.Contains(app, ".") {
		return app, nil
	}
	if pid > 0 {
		return "", fmt.Errorf("could not resolve bundle_id for pid %d", pid)
	}
	return "", fmt.Errorf("could not resolve bundle_id for app %q", app)
}

func isAllowedBundle(allowed []string, bundleID string) bool {
	for _, a := range allowed {
		if strings.EqualFold(a, bundleID) {
			return true
		}
	}
	return false
}

var secureFieldLineRe = regexp.MustCompile(`^\s*(\d+)\s+.*AXSecureTextField`)

func findSecureFieldIndex(stateText string, preferred *int32) (int32, bool) {
	var first, focused int32
	hasFirst, hasFocused := false, false
	for line := range strings.SplitSeq(stateText, "\n") {
		m := secureFieldLineRe.FindStringSubmatch(line)
		if len(m) != 2 {
			continue
		}
		n, err := strconv.ParseInt(m[1], 10, 32)
		if err != nil {
			continue
		}
		idx := int32(n)
		if preferred != nil && idx == *preferred {
			return idx, true
		}
		if !hasFirst {
			first, hasFirst = idx, true
		}
		if strings.Contains(line, "(focused)") && !hasFocused {
			focused, hasFocused = idx, true
		}
	}
	if preferred != nil {
		return 0, false
	}
	if hasFocused {
		return focused, true
	}
	if hasFirst {
		return first, true
	}
	return 0, false
}

func verifyChromeSecureField(ctx context.Context, session *mcp.ClientSession, app string, pid int32, elementIndex *int32) (int32, error) {
	args := targetArgs(app, pid)
	args["disableDiff"] = true
	args["max_depth"] = 20
	var state struct {
		Text string `json:"text"`
	}
	if err := callHelperJSON(ctx, session, "get_app_state", args, &state); err != nil {
		return 0, fmt.Errorf("read app state: %w", err)
	}
	idx, ok := findSecureFieldIndex(state.Text, elementIndex)
	if !ok {
		if elementIndex != nil {
			return 0, fmt.Errorf("element_index %d is not an AXSecureTextField in the max_depth=20 accessibility tree (omit element_index to auto-select)", *elementIndex)
		}
		return 0, errors.New("no native AXSecureTextField found in Chrome")
	}
	return idx, nil
}
