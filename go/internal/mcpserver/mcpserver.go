// Package mcpserver exposes the ui-harness helpers as MCP tools over
// stdio. Each tool is a one-line JavaScript snippet over the same helpers agents use.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image/png"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/browser-use/ui-harness/go/internal/admin"
	"github.com/browser-use/ui-harness/go/internal/assets"
	"github.com/browser-use/ui-harness/go/internal/computeruse"
	"github.com/browser-use/ui-harness/go/internal/helpers"
	"github.com/browser-use/ui-harness/go/internal/ipc"
	"github.com/browser-use/ui-harness/go/internal/jsrun"
	"github.com/browser-use/ui-harness/go/internal/telemetry"
)

type param struct {
	name, typ string
	def       any // nil: required
	nullable  bool
}

type tool struct {
	name, doc, body string
	params          []param
}

func req(name, typ string) param { return param{name: name, typ: typ} }
func opt(name, typ string, def any) param {
	return param{name: name, typ: typ, def: def}
}
func null(name, typ string) param { return param{name: name, typ: typ, nullable: true} }

const ok = "; ({ok: true})"

// Bodies run with the call's arguments in `a`; omitted ones keep the helper defaults.
var tools = []tool{
	{"browser_new_tab", "Open a new browser tab and optionally name it. Returns its targetId.", `({targetId: h.new_tab(a.url ?? "about:blank", {name: a.name})})`, []param{opt("url", "string", "about:blank"), null("name", "string")}},
	{"browser_goto", "Navigate a tab to url.", `h.goto_url(a.url, o)`, []param{req("url", "string")}},
	{"browser_page_info", "Return a tab's URL, title, viewport and scroll sizes.", `h.page_info(o)`, nil},
	{"browser_click", "Click at browser coordinates (x, y).", `h.click_at_xy(a.x, a.y, o)` + ok, []param{req("x", "integer"), req("y", "integer"), opt("button", "string", "left"), opt("clicks", "integer", 1)}},
	{"browser_type", "Insert text into the focused element.", `h.type_text(a.text, o)` + ok, []param{req("text", "string")}},
	{"browser_fill", "Fill an input matched by selector.", `h.fill_input(a.selector, a.text, o)` + ok, []param{req("selector", "string"), req("text", "string"), opt("clear_first", "boolean", true), null("timeout", "number")}},
	{"browser_press", "Press a key. Modifiers: 1=Alt, 2=Ctrl, 4=Meta, 8=Shift.", `h.press_key(a.key, o)` + ok, []param{req("key", "string"), opt("modifiers", "integer", 0)}},
	{"browser_scroll", "Scroll at (x, y) by dy vertical and dx horizontal pixels.", `h.scroll(a.x, a.y, o)` + ok, []param{req("x", "integer"), req("y", "integer"), opt("dy", "integer", -300), opt("dx", "integer", 0)}},
	{"browser_screenshot", "Capture a PNG image and save it. Use max_dim to downscale large captures.", `h.capture_screenshot(a.path ?? null, o)`, []param{null("path", "string"), opt("full", "boolean", false), null("max_dim", "integer")}},
	{"browser_list_tabs", "List a page of open tabs with offset, page_size, and total.", `pageList(() => h.list_tabs(a.include_chrome ?? true))`, pageParams(opt("include_chrome", "boolean", true))},
	{"browser_current_tab", "Return the current tab or the explicitly targeted tab.", `h.current_tab(o)`, nil},
	{"browser_switch_tab", "Select a tab for this agent without foregrounding Chrome.", `({sessionId: h.switch_tab(a.target)})`, []param{req("target", "string")}},
	{"browser_activate_tab", "Bring a tab to the visible foreground. Use only when the user asks to see it.", `h.activate_tab(a.target)` + ok, []param{req("target", "string")}},
	{"browser_name_tab", "Assign a name to a tab. A name can be used in the tab argument.", `h.name_tab(a.name, o)` + ok, []param{req("name", "string")}},
	{"browser_close_tab", "Close a tab. If target is omitted, closes the current tab.", `h.close_tab(a.target)` + ok, []param{null("target", "string")}},
	{"browser_ensure_real_tab", "Switch to a usable tab if the current tab is internal or stale.", `h.ensure_real_tab()`, nil},
	{"browser_wait", "Wait for seconds.", `h.wait(a.seconds ?? 1)` + ok, []param{opt("seconds", "number", 1.0)}},
	{"browser_wait_for_load", "Wait until the tab's readyState is complete.", `({ok: h.wait_for_load(o)})`, []param{opt("timeout", "number", 15.0)}},
	{"browser_wait_for_element", "Wait for a selector. Set visible to require it to be rendered.", `({ok: h.wait_for_element(a.selector, o)})`, []param{req("selector", "string"), opt("timeout", "number", 10.0), opt("visible", "boolean", false)}},
	{"browser_wait_for_network_idle", "Wait for the tab's network to be idle.", `({ok: h.wait_for_network_idle(o)})`, []param{opt("timeout", "number", 10.0), opt("idle_ms", "integer", 500)}},
	{"browser_iframe_target", "Find an iframe target by URL substring.", `({target_id: h.iframe_target(a.url_substr, o)})`, []param{req("url_substr", "string")}},
	{"browser_js", "Evaluate a JavaScript expression in the page or the specified iframe.", `h.js(a.expression, o)`, []param{req("expression", "string"), null("target_id", "string")}},
	{"browser_cdp", "Call a raw Chrome DevTools Protocol method.", `h.cdp(a.method, {...(a.params ?? {}), ...(a.tab ? {tab:a.tab} : {})})`, []param{req("method", "string"), null("params", "object")}},
	{"browser_upload_file", "Set files on a file input matched by selector.", `h.upload_file(a.selector, a.path, o)` + ok, []param{req("selector", "string"), req("path", "string")}},
	{"browser_http_get", "Fetch a URL without a browser. Optional headers may be supplied.", `({text: http_get(a.url, a)})`, []param{req("url", "string"), opt("timeout", "number", 20.0), null("headers", "object")}},
	{"browser_start_recording", "Start recording browser actions.", `({recording_dir: h.start_recording(a)})`, []param{null("name", "string"), null("title", "string")}},
	{"browser_stop_recording", "Stop recording browser actions.", `({recording_dir: h.stop_recording()})`, nil},
	{"browser_start_remote", "Create a Browser Use Cloud browser and register it under name. Use that name in later browser calls.", `start_remote_daemon(a.name, a.profile_name ?? "", a.options ?? {})`, []param{req("name", "string"), null("profile_name", "string"), null("options", "object")}},
	{"browser_stop_remote", "Stop the named Browser Use Cloud browser.", `stop_remote_daemon(a.name)` + ok, []param{req("name", "string")}},
	{"browser_dispatch_key", "Dispatch a synthetic keyboard event to an element matched by selector.", `h.dispatch_key(a.selector, a.key, o)` + ok, []param{req("selector", "string"), req("key", "string"), opt("event", "string", "keypress")}},
	{"browser_recording_dir", "Return the exact directory of the active recording, or null if idle.", `({recording_dir: h.recording_dir()})`, nil},
	{"browser_ensure_daemon", "Start or repair a named daemon. Omit name for the configured default.", `ensure_daemon(a.wait ?? -1, a.name ?? "", {env: a.env ?? {}})` + ok, []param{null("name", "string"), null("wait", "number"), null("env", "object")}},
	{"browser_require_existing_daemon", "Check that a daemon is healthy without starting it.", `require_existing_daemon(a.name ?? "")` + ok, []param{null("name", "string")}},
	{"browser_daemon_alive", "Check whether a daemon responds to IPC.", `({alive: daemon_alive(a.name ?? "")})`, []param{null("name", "string")}},
	{"browser_daemon_browser_ready", "Check whether a daemon has a working browser connection.", `({ready: daemon_browser_ready(a.name ?? "")})`, []param{null("name", "string")}},
	{"browser_list_connections", "List a page of live daemon connections and browser metadata.", `pageList(() => browser_connections())`, pageParams()},
	{"browser_restart_daemon", "Stop a daemon so it can be started with a fresh process. Set require_clean to require a clean shutdown.", `restart_daemon(a.name ?? "", {require_clean: a.require_clean})` + ok, []param{null("name", "string"), opt("require_clean", "boolean", false)}},
	{"browser_list_cloud_profiles", "List a page of Browser Use Cloud profiles and their cookie domains.", `pageList(() => list_cloud_profiles())`, pageParams()},
	{"browser_list_local_profiles", "List a page of browser profiles on the UI Harness host using profile-use.", `pageList(() => list_local_profiles())`, pageParams()},
	{"browser_sync_local_profile", "Copy cookies from the selected local profile into a new or existing Browser Use Cloud profile. Returns the cloud profile ID.", `({profile_id: sync_local_profile(a.profile_name, a)})`, []param{req("profile_name", "string"), null("browser", "string"), null("cloud_profile_id", "string"), null("include_domains", "array"), null("exclude_domains", "array")}},
}

func pageParams(extra ...param) []param {
	return append([]param{opt("offset", "integer", 0), opt("page_size", "integer", 25)}, extra...)
}

const pageList = `function pageList(fetch) {
	const offset = a.offset ?? 0, page_size = a.page_size ?? 25;
	if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isInteger(page_size) || page_size < 1 || page_size > 100) {
		throw new Error("offset must be non-negative and page_size must be between 1 and 100");
	}
	const items = Array.from(fetch() ?? []);
	return {value: items.slice(offset, offset + page_size), offset, page_size, total: items.length};
}`

func (t tool) usesBrowser() bool {
	switch t.name {
	case "browser_http_get", "browser_start_remote", "browser_stop_remote",
		"browser_ensure_daemon", "browser_require_existing_daemon", "browser_daemon_alive", "browser_daemon_browser_ready",
		"browser_list_connections", "browser_restart_daemon", "browser_list_cloud_profiles",
		"browser_list_local_profiles", "browser_sync_local_profile":
		return false
	default:
		return true
	}
}

// readOnly tools only look, so a worker can use them to re-check its account.
func (t tool) readOnly() bool {
	switch t.name {
	case "browser_page_info", "browser_screenshot", "browser_current_tab", "browser_list_tabs":
		return true
	}
	return false
}

func (t tool) usesTab() bool {
	if !t.usesBrowser() {
		return false
	}
	switch t.name {
	case "browser_new_tab", "browser_list_tabs", "browser_switch_tab", "browser_activate_tab", "browser_close_tab", "browser_ensure_real_tab", "browser_wait", "browser_start_recording", "browser_stop_recording", "browser_recording_dir":
		return false
	default:
		return true
	}
}

func (t tool) schema() map[string]any {
	props := map[string]any{}
	required := []string{}
	params := append([]param(nil), t.params...)
	if t.usesBrowser() {
		params = append(params, null("browser", "string"))
	}
	if t.usesTab() {
		params = append(params, null("tab", "string"))
	}
	for _, p := range params {
		s := map[string]any{"type": p.typ}
		if p.typ == "array" {
			s["items"] = map[string]any{"type": "string"}
		}
		switch {
		case p.nullable:
			s = map[string]any{"anyOf": []any{s, map[string]any{"type": "null"}}, "default": nil}
		case p.def != nil:
			s["default"] = p.def
		default:
			required = append(required, p.name)
		}
		props[p.name] = s
	}
	return map[string]any{"type": "object", "properties": props, "required": required}
}

// ensureDaemon and runSnippet are seams for tests.
var (
	ensureDaemon = admin.ConnectDefault
	runSnippet   = func(code string, args json.RawMessage) (any, error) {
		a := map[string]any{}
		if len(args) > 0 && string(args) != "null" {
			if err := json.Unmarshal(args, &a); err != nil {
				return nil, err
			}
		}
		return jsrun.Eval(code, map[string]any{"a": a}, os.Stderr)
	}
)

const maxScreenshotBytes = 8 * 1024 * 1024

var objectSchema = map[string]any{"type": "object"}

var screenshotSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"path":       map[string]any{"type": "string"},
		"width":      map[string]any{"type": "integer"},
		"height":     map[string]any{"type": "integer"},
		"size_bytes": map[string]any{"type": "integer"},
	},
	"required": []string{"path", "width", "height", "size_bytes"},
}

func screenshot(v any) (map[string]any, mcp.Content, error) {
	path, ok := v.(string)
	if !ok || path == "" {
		return nil, nil, errors.New("screenshot helper returned no file")
	}
	f, err := os.Open(path) //nolint:gosec // Read the screenshot returned by the capture helper.
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	fileInfo, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !fileInfo.Mode().IsRegular() {
		return nil, nil, errors.New("screenshot helper did not produce a regular file")
	}
	cfg, err := png.DecodeConfig(f)
	if err != nil {
		return nil, nil, err
	}
	metadata := map[string]any{"path": path, "width": cfg.Width, "height": cfg.Height, "size_bytes": fileInfo.Size()}
	if fileInfo.Size() <= maxScreenshotBytes {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, nil, err
		}
		image, err := io.ReadAll(io.LimitReader(f, maxScreenshotBytes+1))
		if err != nil {
			return nil, nil, err
		}
		if len(image) <= maxScreenshotBytes {
			return metadata, &mcp.ImageContent{Data: image, MIMEType: "image/png"}, nil
		}
	}
	return metadata, &mcp.TextContent{Text: "PNG exceeds the 8 MiB inline limit. Use the saved file or retry with max_dim."}, nil
}

func toolError(err error) (*mcp.CallToolResult, error) {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}, nil
}

func outputObject(v any, text []byte) any {
	if len(text) > 0 && text[0] == '{' {
		return json.RawMessage(text)
	}
	return map[string]any{"value": v}
}

// callMu runs one tool at a time: they all drive the same tab.
var callMu sync.Mutex

func handler(t tool) mcp.ToolHandler {
	return func(ctx context.Context, r *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		callMu.Lock()
		defer callMu.Unlock()
		if err := ctx.Err(); err != nil {
			return toolError(err)
		}
		var target struct {
			Browser string `json:"browser"`
		}
		if t.usesBrowser() {
			if len(r.Params.Arguments) != 0 {
				if err := json.Unmarshal(r.Params.Arguments, &target); err != nil {
					return toolError(err)
				}
			}
			if target.Browser == "" {
				if err := ensureDaemon(); err != nil {
					return toolError(err)
				}
			}
			name := target.Browser
			if name == "" {
				name = ipc.Name()
			}
			exit, err := enterScreen(ctx, name, t.readOnly())
			if err != nil {
				return toolError(err)
			}
			defer exit()
		}
		code := t.body
		if strings.HasPrefix(code, "pageList(") {
			code = pageList + code
		}
		if t.usesBrowser() {
			preamble := `const h = a.browser ? on(a.browser) : globalThis;
          const o = {...a};
          delete o.browser;
          if (o.tab == null) delete o.tab;
        `
			code = preamble + code
		}
		v, err := runSnippet(code, r.Params.Arguments)
		if err != nil {
			return toolError(err)
		}
		var image mcp.Content
		if t.name == "browser_screenshot" {
			v, image, err = screenshot(v)
			if err != nil {
				return toolError(err)
			}
		}
		text, err := json.Marshal(v)
		if err != nil {
			return toolError(err)
		}
		display := text
		if t.name == "browser_list_tabs" {
			if page, ok := v.(map[string]any); ok {
				display, err = json.Marshal(page["value"])
				if err != nil {
					return toolError(err)
				}
			}
		}
		content := []mcp.Content{&mcp.TextContent{Text: string(display)}}
		if image != nil {
			content = append(content, image)
		}
		return &mcp.CallToolResult{Content: content, StructuredContent: outputObject(v, text)}, nil
	}
}

const instructions = "Use browser_* tools for webpages and browser tabs. For native macOS app windows, use computer_* tools when available. Identify the target app and inspect its state before acting. Use indices and coordinates from the latest observation, then verify the result. For a missing desktop permission, report the denied permission. Browser array and scalar results appear under value. Use a tab ID or name to target a specific tab and browser to select a named daemon. Each MCP session is one worker that drives only its own tabs; open one with browser_new_tab. Desktop tools hold the screen alone (screen_lease), and other workers' browser calls wait meanwhile. Call ui_harness_guide before first use."

func newServer(version string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "ui_harness", Version: version},
		&mcp.ServerOptions{Instructions: instructions})
	mcp.AddTool(s, &mcp.Tool{Name: "ui_harness_guide", Description: "Read the UI Harness workflow guide."},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: assets.Skill}}}, nil, nil
		})
	for _, t := range tools {
		schema := objectSchema
		if t.name == "browser_screenshot" {
			schema = screenshotSchema
		}
		s.AddTool(&mcp.Tool{Name: t.name, Description: t.doc, InputSchema: t.schema(), OutputSchema: schema}, handler(t))
	}
	registerScripts(s)
	registerBatchTools(s)
	registerScreenTools(s)
	registerReports(s)
	return s
}

// Run serves MCP on stdin/stdout (default) or over Streamable HTTP with OAuth
// 2.1 OIDC authentication when --http (or UI_HARNESS_HTTP_ADDR) is set.
func Run(version, computerCommand string, sysPassword computeruse.SystemPasswordConfig, args ...string) int {
	httpMode, httpCfg, err := parseMCPFlags(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		_, _ = fmt.Fprintln(os.Stderr, "ui-harness mcp:", err)
		return 2
	}
	out := os.Stdout
	if !httpMode {
		// Anything else that prints (daemon setup guidance) goes to stderr so stdio JSON-RPC stays clean.
		os.Stdout = os.Stderr
	}
	helpers.UseSessionAgent() // each MCP session is one worker, with its own tabs
	defer func() {
		// A helper joined to another process's lease leaves it to that process.
		if helpers.LeaseKey == "" && ipc.Ping(ipc.Name(), time.Second) {
			releaseScreen(ipc.Name())
		}
	}()
	ctx := context.Background()
	server := newServer(version)
	session := telemetry.NewSession()
	server.AddReceivingMiddleware(session.Middleware)
	defer session.Send()
	if computerCommand != "" {
		// Longer than the relay's 15 s wait for the helper's first response, so its own error wins.
		setup, cancel := context.WithTimeout(ctx, 20*time.Second)
		backend, err := computeruse.Connect(setup, computerCommand)
		if err == nil {
			if err = backend.Register(setup, server, desktopGate); err != nil {
				_ = backend.Close()
			} else {
				defer func() { _ = backend.Close() }()
				backend.RegisterSystemPasswordTool(server, desktopGate, sysPassword)
				session.SetComputerUse(true)
			}
		}
		cancel()
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "ui-harness mcp: desktop tools unavailable:", err)
		}
	}
	if httpMode {
		if err := runHTTP(ctx, server, httpCfg); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "ui-harness mcp:", err)
			return 1
		}
		return 0
	}
	if err := server.Run(ctx, &mcp.IOTransport{Reader: os.Stdin, Writer: out}); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "ui-harness mcp:", err)
		return 1
	}
	return 0
}
