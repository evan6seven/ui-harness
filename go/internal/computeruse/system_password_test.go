package computeruse

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type recordedCall struct {
	name string
	args map[string]any
}

func setupSystemPasswordHarness(t *testing.T, stateText string, fetch func(context.Context) (string, error)) (*mcp.ClientSession, *[]recordedCall, *bool) {
	t.Helper()
	var calls []recordedCall
	var gateSensitive bool

	helper := mcp.NewServer(&mcp.Implementation{Name: "fake-mac-tools"}, nil)
	addFake := func(name string, fn func(map[string]any) any) {
		helper.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}}, func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var args map[string]any
			_ = json.Unmarshal(req.Params.Arguments, &args)
			calls = append(calls, recordedCall{name: name, args: args})
			out := fn(args)
			raw, _ := json.Marshal(out)
			return &mcp.CallToolResult{
				Content:           []mcp.Content{&mcp.TextContent{Text: string(raw)}},
				StructuredContent: out,
			}, nil
		})
	}
	addFake("list_windows", func(map[string]any) any {
		return map[string]any{
			"windows": []map[string]any{
				{"id": 1, "pid": 100, "app": "Passwords", "bundle_id": "com.apple.Passwords"},
				{"id": 2, "pid": 200, "app": "CoreAuthUI", "bundle_id": "com.apple.CoreAuthUI"},
				{"id": 3, "pid": 300, "app": "Google Chrome", "bundle_id": "com.google.Chrome"},
				{"id": 4, "pid": 400, "app": "TextEdit", "bundle_id": "com.apple.TextEdit"},
			},
		}
	})
	addFake("list_apps", func(map[string]any) any {
		return map[string]any{"apps": []map[string]any{}}
	})
	addFake("get_app_state", func(map[string]any) any {
		return map[string]any{"app": "test", "text": stateText}
	})
	addFake("click", func(map[string]any) any { return map[string]any{"ok": true} })
	addFake("paste", func(map[string]any) any { return map[string]any{"ok": true} })
	addFake("perform_secondary_action", func(map[string]any) any { return map[string]any{"ok": true} })
	addFake("press_key", func(map[string]any) any { return map[string]any{"ok": true} })

	ctx := context.Background()
	hClientT, hServerT := mcp.NewInMemoryTransports()
	if _, err := helper.Connect(ctx, hServerT, nil); err != nil {
		t.Fatal(err)
	}
	helperSession, err := mcp.NewClient(&mcp.Implementation{Name: "ui-harness"}, nil).Connect(ctx, hClientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = helperSession.Close() })

	outer := mcp.NewServer(&mcp.Implementation{Name: "ui-harness"}, nil)
	gate := func(_ context.Context, _ string, _ bool, args json.RawMessage) (func(), error) {
		var in struct {
			Sensitive bool `json:"sensitive"`
		}
		_ = json.Unmarshal(args, &in)
		gateSensitive = in.Sensitive
		return func() {}, nil
	}
	registerSystemPasswordTool(outer, helperSession, gate, SystemPasswordConfig{
		FetchSecret: fetch,
	})

	oClientT, oServerT := mcp.NewInMemoryTransports()
	if _, err := outer.Connect(ctx, oServerT, nil); err != nil {
		t.Fatal(err)
	}
	client, err := mcp.NewClient(&mcp.Implementation{Name: "chatgpt"}, nil).Connect(ctx, oClientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client, &calls, &gateSensitive
}

func TestSystemPasswordApplePasswordsFlow(t *testing.T) {
	state := "  0 AXWindow \"Passwords\"\n    7 AXTextField \"Password\" Subrole: AXSecureTextField (focused) Actions: AXConfirm\n"
	secret := "super-secret-mac-pw-123"
	client, calls, gateSensitive := setupSystemPasswordHarness(t, state, func(context.Context) (string, error) {
		return secret, nil
	})

	res, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "computer_fill_system_password",
		Arguments: map[string]any{
			"app":           "com.apple.Passwords",
			"element_index": 7,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %+v", res.Content)
	}
	if !*gateSensitive {
		t.Fatal("expected desktopGate to be called with sensitive=true")
	}
	outText := firstText(res)
	if strings.Contains(outText, secret) {
		t.Fatalf("secret leaked in tool output: %q", outText)
	}
	if !strings.Contains(outText, `"submitted":"ax_confirm"`) {
		t.Fatalf("expected ax_confirm submission, got %s", outText)
	}

	var sawClick, sawPaste, sawConfirm bool
	for _, c := range *calls {
		switch c.name {
		case "click":
			sawClick = c.args["element_index"] == float64(7)
		case "paste":
			sawPaste = c.args["sensitive"] == true && c.args["format"] == "text" && c.args["text"] == secret
		case "perform_secondary_action":
			sawConfirm = c.args["action"] == "AXConfirm" && c.args["element_index"] == float64(7)
		}
	}
	if !sawClick || !sawPaste || !sawConfirm {
		t.Fatalf("missing expected helper calls (click=%v paste=%v confirm=%v): %+v", sawClick, sawPaste, sawConfirm, *calls)
	}
}

func TestSystemPasswordBlocksNonAllowlistedApp(t *testing.T) {
	fetched := false
	client, _, _ := setupSystemPasswordHarness(t, "", func(context.Context) (string, error) {
		fetched = true
		return "secret", nil
	})

	res, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "computer_fill_system_password",
		Arguments: map[string]any{"pid": 400}, // com.apple.TextEdit
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(firstText(res), "non-allowlisted") {
		t.Fatalf("expected allowlist error, got %+v", res)
	}
	if fetched {
		t.Fatal("Keychain was read for a non-allowlisted app")
	}
}

func TestSystemPasswordChromeRequiresSecureField(t *testing.T) {
	fetched := false
	client, _, _ := setupSystemPasswordHarness(t, "  0 AXWindow \"Chrome\"\n    3 AXTextField \"Search\" (focused)\n", func(context.Context) (string, error) {
		fetched = true
		return "secret", nil
	})

	res, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "computer_fill_system_password",
		Arguments: map[string]any{"pid": 300}, // com.google.Chrome without AXSecureTextField
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(firstText(res), "Chrome safety check failed") {
		t.Fatalf("expected Chrome safety failure, got %+v", res)
	}
	if fetched {
		t.Fatal("Keychain was read when Chrome had no AXSecureTextField")
	}
}

func TestSystemPasswordCoreAuthUIUsesReturn(t *testing.T) {
	client, calls, _ := setupSystemPasswordHarness(t, "", func(context.Context) (string, error) {
		return "pw", nil
	})

	res, err := client.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "computer_fill_system_password",
		Arguments: map[string]any{"pid": 200}, // com.apple.CoreAuthUI
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("unexpected error: %s", firstText(res))
	}
	var sawReturn bool
	for _, c := range *calls {
		if c.name == "press_key" && c.args["key"] == "Return" && c.args["pid"] == float64(200) {
			sawReturn = true
		}
	}
	if !sawReturn {
		t.Fatalf("expected Return press on CoreAuthUI: %+v", *calls)
	}
}
