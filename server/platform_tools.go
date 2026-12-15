package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Platform operation tools (for the built-in Auto agent): create/edit skills,
// custom tools, MCP. All are host tools, seeded into the tools table, bound to auto by default, and injected via hostTools. They reuse the existing db/filesystem logic.

func (s *Server) platformTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolMCPStatus(),
		s.toolAskOperator(),
		s.toolCreateSkill(),
		s.toolUpdateSkillFile(),
		s.toolCreateCustomTool(),
		s.toolUpdateCustomTool(),
		s.toolCreateMCP(),
		s.toolUpdateMCP(),
		s.toolDeleteAssetsByHost(),
		s.toolEnsureToolkit(),
		s.toolSudoConfig(),
		s.toolAndroidDevice(),
		s.toolAndroidFrida(),
		s.toolAndroidEmulator(),
		s.toolMonitorFinding(),
	}
}

// platformToolKeys are the tool keys the Auto agent gets bound by default.
var platformToolKeys = []string{
	"create_skill", "update_skill_file",
	"create_custom_tool", "update_custom_tool",
	"create_mcp", "update_mcp",
	"delete_assets_by_host",
	"ensure_toolkit",
	"monitor_finding",
	"sudo_config",
	"android_device",
	"android_frida",
	"android_emulator",
}

// ---- assets ----

// toolDeleteAssetsByHost hard-deletes every asset tied to one host (exact match).
// Platform-level (not a per-task tool): operates on the global, cross-task asset library.
func (s *Server) toolDeleteAssetsByHost() actool.CoreTool {
	return wrTool("delete_assets_by_host",
		"Delete assets by exact host: removes the host's domains/subdomains plus the services (service) and endpoints (endpoint) under them.\n"+
			"host must match exactly (lowercased, whitespace-trimmed); no fuzzy or wildcard matching.\n"+
			"Passing a root domain (e.g. example.com) also deletes its subdomains and their services/endpoints; passing a subdomain (e.g. a.example.com) or an IP deletes only that host itself and its services/endpoints.\n"+
			"⚠️ Hard delete, applies to the global asset library (shared across tasks), irreversible.",
		objSchema(map[string]any{
			"host": strParam("The host to delete: domain/subdomain/IP. Exact match, e.g. example.com, a.example.com, or 1.2.3.4"),
		}, "host"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			as := s.assetStore()
			if as == nil {
				return actool.Errorf("asset library not initialized"), nil
			}
			var a struct {
				Host string `json:"host"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host must not be empty"), nil
			}
			counts, err := as.DeleteByHost(a.Host)
			if err != nil {
				return actool.Errorf("delete failed: " + err.Error()), nil
			}
			var total int64
			for _, n := range counts {
				total += n
			}
			return jsonResult(map[string]any{
				"host":            a.Host,
				"deleted":         total,
				"deleted_by_type": counts,
			})
		})
}

// ---- skills ----

func (s *Server) toolCreateSkill() actool.CoreTool {
	return wrTool("create_skill",
		"Create a new skill (writes SKILL.md, agentskills.io spec). name is lowercase letters/digits/hyphens.",
		objSchema(map[string]any{
			"name":         strParam("skill name (starts with a lowercase letter; letters/digits/hyphens)"),
			"description":  strParam("skill description (required; what it does / when to use it)"),
			"instructions": strParam("Markdown body instructions (optional)"),
		}, "name", "description"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Name, Description, Instructions string }
			_ = json.Unmarshal(in, &a)
			if !validSkillName(a.Name) {
				return actool.Errorf("invalid skill name (must start with a lowercase letter, only letters/digits/hyphens, max 64)"), nil
			}
			if strings.TrimSpace(a.Description) == "" {
				return actool.Errorf("description is required"), nil
			}
			dirCP, err := resolveSkillDir(s.skillDir, a.Name)
			if err != nil {
				return actool.Errorf("invalid skill path"), nil
			}
			if dirCP.exists {
				return actool.Errorf("skill already exists: " + a.Name), nil
			}
			path := filepath.Join(s.skillDir, a.Name)
			if err := os.MkdirAll(path, 0o755); err != nil {
				return actool.Errorf(safeFSErr(err)), nil
			}
			var b strings.Builder
			b.WriteString("---\n")
			fmt.Fprintf(&b, "name: %s\n", a.Name)
			fmt.Fprintf(&b, "description: %s\n", a.Description)
			b.WriteString("---\n")
			if strings.TrimSpace(a.Instructions) != "" {
				b.WriteString(a.Instructions)
			} else {
				fmt.Fprintf(&b, "## %s\n\n1. \n2. \n3. \n", a.Name)
			}
			if err := os.WriteFile(filepath.Join(path, "SKILL.md"), []byte(b.String()), 0o644); err != nil {
				_ = os.RemoveAll(path)
				return actool.Errorf(safeFSErr(err)), nil
			}
			return actool.Text("skill created: " + a.Name), nil
		})
}

func (s *Server) toolUpdateSkillFile() actool.CoreTool {
	return wrTool("update_skill_file",
		"Write/overwrite one file inside a skill (SKILL.md by default). Used to modify skill content or add scripts/references.",
		objSchema(map[string]any{
			"name":    strParam("skill name"),
			"file":    strParam("relative path (optional, SKILL.md by default, e.g. scripts/run.py)"),
			"content": strParam("full file content"),
		}, "name", "content"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Name, File, Content string }
			_ = json.Unmarshal(in, &a)
			if !validSkillName(a.Name) {
				return actool.Errorf("invalid skill name"), nil
			}
			rel := strings.TrimSpace(a.File)
			if rel == "" {
				rel = "SKILL.md"
			}
			clean, msg := skillRelPath(rel)
			if msg != "" {
				return actool.Errorf("illegal path: " + msg), nil
			}
			skillExists, cp, err := resolveSkillFile(s.skillDir, a.Name, clean)
			if err != nil {
				return actool.Errorf("illegal path: invalid path"), nil
			}
			if !skillExists {
				return actool.Errorf("skill does not exist: " + a.Name), nil
			}
			if cp.realPath == cp.realRoot {
				return actool.Errorf("illegal path: invalid path"), nil
			}
			if err := os.MkdirAll(filepath.Dir(cp.realPath), 0o755); err != nil {
				return actool.Errorf(safeFSErr(err)), nil
			}
			if err := os.WriteFile(cp.realPath, []byte(a.Content), 0o644); err != nil {
				return actool.Errorf(safeFSErr(err)), nil
			}
			return actool.Text("skill file written: " + a.Name + "/" + clean), nil
		})
}

// ---- custom tools ----

type customToolToolInput struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Kind        string          `json:"kind"`
	Exec        json.RawMessage `json:"exec"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Deferred    bool            `json:"deferred"`
	Enabled     *bool           `json:"enabled"`
}

func customToolSchema(keyDesc string) map[string]any {
	return objSchema(map[string]any{
		"key":         strParam(keyDesc),
		"description": strParam("description shown to the model"),
		"kind":        strParam("shell | command | script (Python only) | http. shell = a bash environment declaration (merely tells the model this tool can be called directly in bash, no exec/schema needed); the other three require exec"),
		"exec":        map[string]any{"type": "object", "description": "execution spec (not needed for the shell kind): command→{command}; script→{code}; http→{method,url,headers,body,proxy,use_recording_proxy}"},
		"schema":      map[string]any{"type": "object", "description": "parameter JSON-Schema (optional for shell/command/script; required for http and must contain properties)"},
		"agents":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "agent keys to bind (optional)"},
		"deferred":    map[string]any{"type": "boolean", "description": "whether to defer (no effect for the shell kind; enable only for rarely used command/script/http tools)"},
		"enabled":     map[string]any{"type": "boolean", "description": "whether enabled (default true)"},
	}, "key", "kind")
}

func toDBTool(a customToolToolInput) *db.Tool {
	enabled := true
	if a.Enabled != nil {
		enabled = *a.Enabled
	}
	return &db.Tool{
		Key: a.Key, Description: a.Description, Schema: a.Schema, Agents: a.Agents,
		Enabled: enabled, Kind: a.Kind, Exec: a.Exec, Deferred: a.Deferred,
	}
}

func (s *Server) toolCreateCustomTool() actool.CoreTool {
	return wrTool("create_custom_tool", "[Important] When installing tools the platform does not have, call this tool to put the installed tool into the platform so the platform can call it! Creates a custom tool (shell/command/script/http). shell = a bash environment declaration, needing only key+description+agents, no exec/schema.",
		customToolSchema("tool key (starts with a lowercase letter; letters/digits/underscores)"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a customToolToolInput
			_ = json.Unmarshal(in, &a)
			a.Key = strings.TrimSpace(a.Key)
			if !reToolKey.MatchString(a.Key) {
				return actool.Errorf("key must start with a lowercase letter and contain only lowercase letters/digits/underscores"), nil
			}
			if a.Kind != "shell" && a.Kind != "command" && a.Kind != "script" && a.Kind != "http" {
				return actool.Errorf("kind must be shell / command / script / http"), nil
			}
			if a.Kind == "http" && !hasSchemaProps(a.Schema) {
				return actool.Errorf("http tools must provide a parameter JSON Schema (cannot be empty)"), nil
			}
			if exist, _ := s.m.pg.GetTool(a.Key); exist != nil {
				return actool.Errorf("this key already exists: " + a.Key), nil
			}
			var err error
			if a.Exec, err = unmaskToolExec("", nil, a.Kind, a.Exec); err != nil { // nothing stored: a placeholder is refused
				return actool.Errorf(err.Error()), nil
			}
			if err := s.m.pg.CreateCustomTool(toDBTool(a)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("custom tool created: " + a.Key), nil
		})
}

func (s *Server) toolUpdateCustomTool() actool.CoreTool {
	return wrTool("update_custom_tool", "Update an existing custom tool (by key).",
		customToolSchema("the key of the custom tool to modify"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a customToolToolInput
			_ = json.Unmarshal(in, &a)
			existing, _ := s.m.pg.GetTool(a.Key)
			if existing == nil || existing.System {
				return actool.Errorf("only custom tools can be modified: " + a.Key), nil
			}
			if a.Kind != "shell" && a.Kind != "command" && a.Kind != "script" && a.Kind != "http" {
				return actool.Errorf("kind must be shell / command / script / http"), nil
			}
			if a.Kind == "http" && !hasSchemaProps(a.Schema) {
				return actool.Errorf("http tools must provide a parameter JSON Schema (cannot be empty)"), nil
			}
			var err error
			if a.Exec, err = unmaskToolExec(existing.Kind, existing.Exec, a.Kind, a.Exec); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := s.m.pg.UpdateCustomTool(toDBTool(a)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("custom tool updated: " + a.Key), nil
		})
}

// ---- MCP health ----

// toolMCPStatus reports each MCP server's last connect outcome so a worker can
// notice a missing server (and say so) instead of silently degrading when the
// catalog is cached but the server is unreachable.
func (s *Server) toolMCPStatus() actool.CoreTool {
	return wrTool("mcp_status",
		"Report the health of every configured MCP server: name, transport, enabled, cached tool count, and the outcome of the last connect attempt (time, ok/error). Use this when tools you expect are missing or before relying on a skill-gated server.",
		map[string]any{"type": "object", "properties": map[string]any{}},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			servers, err := s.m.pg.ListMCP()
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "%d MCP server(s):\n", len(servers))
			for _, m := range servers {
				status := "never connected"
				switch {
				case m.LastConnectOK != nil && *m.LastConnectOK:
					status = "connected ok"
				case m.LastConnectOK != nil && !*m.LastConnectOK:
					status = "DOWN: " + strings.TrimSpace(coalesceStr(m.LastConnectErr, "connect failed"))
				}
				fmt.Fprintf(&b, "- %s [%s, %s, %d cached tools]: %s", m.Name, m.Transport, enabledWord(m.Enabled), len(m.Tools), status)
				if m.LastConnectAt != nil {
					fmt.Fprintf(&b, " (last attempt %s)", m.LastConnectAt.UTC().Format(time.RFC3339))
				}
				b.WriteByte('\n')
			}
			b.WriteString("If a server you need is DOWN, tell the operator in your final report instead of working around it.")
			return actool.Text(b.String()), nil
		})
}

func coalesceStr(p *string, fallback string) string {
	if p == nil {
		return fallback
	}
	return *p
}

func enabledWord(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

// ---- MCP ----

type mcpToolInput struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Transport string          `json:"transport"`
	Command   string          `json:"command"`
	Args      json.RawMessage `json:"args"`
	Env       json.RawMessage `json:"env"`
	URL       string          `json:"url"`
	Enabled   *bool           `json:"enabled"`
	Insecure  *bool           `json:"insecure"`
}

func mcpSchema(withID bool) map[string]any {
	props := map[string]any{
		"name":      strParam("MCP server name"),
		"transport": strParam("stdio | http / sse"),
		"command":   strParam("launch command for stdio (e.g. npx)"),
		"args":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "array of command arguments"},
		"env":       map[string]any{"type": "object", "description": "environment variables {KEY:VALUE}"},
		"url":       strParam("URL for http/sse"),
		"enabled":   map[string]any{"type": "boolean", "description": "whether enabled (default true)"},
		"insecure":  map[string]any{"type": "boolean", "description": "http: skip TLS certificate verification (set true for self-signed certificates, default false)"},
	}
	required := []string{"name", "transport"}
	if withID {
		props["id"] = map[string]any{"type": "integer", "description": "id of the MCP server to modify"}
		required = []string{"id", "name", "transport"}
	}
	return objSchema(props, required...)
}

func (a mcpToolInput) toDB() *db.MCPServer {
	enabled := true
	if a.Enabled != nil {
		enabled = *a.Enabled
	}
	insecure := false
	if a.Insecure != nil {
		insecure = *a.Insecure
	}
	return &db.MCPServer{
		ID: a.ID, Name: a.Name, Transport: a.Transport, Command: a.Command,
		Args: a.Args, Env: a.Env, URL: a.URL, Enabled: enabled, Insecure: insecure,
	}
}

func (s *Server) toolCreateMCP() actool.CoreTool {
	return wrTool("create_mcp", "Create an MCP server (stdio/http/sse). Its tools must be authorized per agent visibility after creation.",
		mcpSchema(false),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a mcpToolInput
			_ = json.Unmarshal(in, &a)
			a.ID = 0
			if strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.Transport) == "" {
				return actool.Errorf("name / transport are required"), nil
			}
			id, err := s.m.pg.SaveMCP(a.toDB())
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("mcp created: id=%d name=%s", id, a.Name)), nil
		})
}

func (s *Server) toolUpdateMCP() actool.CoreTool {
	return wrTool("update_mcp", "Update an existing MCP server (by id).",
		mcpSchema(true),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a mcpToolInput
			_ = json.Unmarshal(in, &a)
			if a.ID == 0 {
				return actool.Errorf("id is required"), nil
			}
			if _, err := s.m.pg.SaveMCP(a.toDB()); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("mcp updated: id=%d", a.ID)), nil
		})
}

func (s *Server) toolEnsureToolkit() actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"install": map[string]any{
				"type":        "boolean",
				"description": "When true, installs missing red-team, pentesting, and wordlist tools via apt/brew/go; when false (default), only inspects installed vs missing tools.",
			},
			"tools": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Optional subset of tool names to check/install (e.g. [\"katana\", \"seclists\"]). Omit to check all tools.",
			},
		},
	}
	return wrTool("ensure_toolkit",
		"Check installed vs missing red-team/pentest CLI tools and wordlists, and optionally install missing ones.",
		schema,
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Install bool     `json:"install"`
				Tools   []string `json:"tools"`
			}
			_ = json.Unmarshal(in, &req)
			var rep map[string]any
			if req.Install {
				rep, _ = EnsureToolkitWithSudo(req.Tools, s.savedSudoPassword())
			} else {
				rep = ToolkitStatusReport()
			}
			b, _ := json.MarshalIndent(rep, "", "  ")
			return actool.Text(string(b)), nil
		})
}

func (s *Server) toolSudoConfig() actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"status", "set", "test", "clear"},
				"description": "status (check if configured & valid), set (validate and save encrypted sudo password), test (verify saved or provided password), clear (remove saved password).",
			},
			"password": map[string]any{
				"type":        "string",
				"description": "Sudo password when action is 'set' (or optional override for 'test'). Never echoed back.",
			},
		},
	}
	return wrTool("sudo_config",
		"Check, test, configure (save encrypted), or clear the Linux/WSL sudo password in System Settings so all agents and tools can run privileged commands.",
		schema,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Action   string `json:"action"`
				Password string `json:"password"`
			}
			_ = json.Unmarshal(in, &req)
			action := strings.ToLower(strings.TrimSpace(req.Action))
			if action == "" {
				action = "status"
			}
			switch action {
			case "set":
				if req.Password == "" {
					return actool.Errorf("password is required for action 'set'"), nil
				}
				ok, user, errMsg := validateSudoPassword(ctx, req.Password)
				if !ok {
					return actool.Errorf(fmt.Sprintf("sudo password validation failed: %s", errMsg)), nil
				}
				if err := s.m.pg.SetSetting(settingSudoPassword, req.Password); err != nil {
					return actool.Errorf(fmt.Sprintf("failed to save sudo password: %v", err)), nil
				}
				s.syncSudoFromDB()
				out, _ := json.Marshal(map[string]any{
					"configured": true,
					"valid":      true,
					"user":       user,
					"message":    "Sudo password validated, encrypted at rest, and enabled for all agents and tools.",
				})
				return actool.Text(string(out)), nil
			case "clear":
				if err := s.m.pg.SetSetting(settingSudoPassword, ""); err != nil {
					return actool.Errorf(fmt.Sprintf("failed to clear sudo password: %v", err)), nil
				}
				s.syncSudoFromDB()
				return actool.Text(`{"configured":false,"valid":false,"message":"Saved sudo password cleared."}`), nil
			case "test", "status":
				pw := req.Password
				saved := strings.TrimSpace(s.savedSudoPassword()) != ""
				if pw == "" {
					pw = s.savedSudoPassword()
				}
				ok, user, errMsg := validateSudoPassword(ctx, pw)
				out, _ := json.Marshal(map[string]any{
					"configured": saved,
					"valid":      ok,
					"user":       user,
					"error":      errMsg,
				})
				return actool.Text(string(out)), nil
			default:
				return actool.Errorf(fmt.Sprintf("unknown action %q (expected status|set|test|clear)", action)), nil
			}
		})
}

func (s *Server) toolAndroidDevice() actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"devices", "pair", "connect", "packages", "install", "uninstall", "launch", "stop", "clear", "ui_tree", "tap", "swipe", "text", "keyevent", "screenshot", "logcat", "shell", "proxy_on", "proxy_off"},
				"description": "Android ADB operation: devices, pair/connect, packages, install/uninstall/launch/stop/clear, ui_tree/tap/swipe/text/keyevent (human-like UI control), screenshot, logcat, shell, proxy_on/proxy_off (MITM 127.0.0.1:8788).",
			},
			"serial":       map[string]any{"type": "string", "description": "Target device serial (from action=devices; auto-picks if only one device is connected)."},
			"host_port":    map[string]any{"type": "string", "description": "IP:PORT for pair or connect."},
			"code":         map[string]any{"type": "string", "description": "Wireless debugging pairing code."},
			"apk_path":     map[string]any{"type": "string", "description": "Path to .apk or split .apks/.xapk inside workspace for action=install."},
			"package_name": map[string]any{"type": "string", "description": "Android package name (e.g. com.example.app)."},
			"x":            map[string]any{"type": "integer"},
			"y":            map[string]any{"type": "integer"},
			"x2":           map[string]any{"type": "integer"},
			"y2":           map[string]any{"type": "integer"},
			"duration_ms":  map[string]any{"type": "integer"},
			"text":         map[string]any{"type": "string", "description": "Text to type for action=text."},
			"keycode":      map[string]any{"type": "string", "description": "Android keycode for action=keyevent (e.g. 4=BACK, 3=HOME, 66=ENTER)."},
			"command":      map[string]any{"type": "string", "description": "Shell command for action=shell."},
			"lines":        map[string]any{"type": "integer", "description": "Number of logcat lines (default 150)."},
		},
		"required": []string{"action"},
	}
	return wrTool("android_device",
		"Interact with a connected Android phone or emulator via ADB: list/pair/connect devices, install/launch/reinstall APKs, inspect UI tree, tap/swipe/type like a human user, capture screenshots, read logcat, run adb shell, and toggle MITM proxy.",
		schema,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Action      string `json:"action"`
				Serial      string `json:"serial"`
				HostPort    string `json:"host_port"`
				Code        string `json:"code"`
				APKPath     string `json:"apk_path"`
				PackageName string `json:"package_name"`
				X           int    `json:"x"`
				Y           int    `json:"y"`
				X2          int    `json:"x2"`
				Y2          int    `json:"y2"`
				DurationMs  int    `json:"duration_ms"`
				Text        string `json:"text"`
				Keycode     string `json:"keycode"`
				Command     string `json:"command"`
				Lines       int    `json:"lines"`
			}
			_ = json.Unmarshal(in, &req)
			action := strings.ToLower(strings.TrimSpace(req.Action))
			switch action {
			case "devices":
				devs, err := listAndroidDevices(ctx)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				b, _ := json.MarshalIndent(map[string]any{"devices": devs}, "", "  ")
				return actool.Text(string(b)), nil
			case "pair":
				out, err := runADB(ctx, 15*time.Second, "pair", strings.TrimSpace(req.HostPort), strings.TrimSpace(req.Code))
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text(strings.TrimSpace(out)), nil
			case "connect":
				out, err := runADB(ctx, 12*time.Second, "connect", strings.TrimSpace(req.HostPort))
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text(strings.TrimSpace(out)), nil
			}
			serial := strings.TrimSpace(req.Serial)
			if serial == "" {
				devs, _ := listAndroidDevices(ctx)
				for _, d := range devs {
					if d.State == "device" {
						serial = d.Serial
						break
					}
				}
			}
			if !validSerialRE.MatchString(serial) {
				return actool.Errorf("no connected Android device found (or invalid serial); connect a device first via adb/Wireless Debugging"), nil
			}
			switch action {
			case "packages":
				out, err := runADB(ctx, 10*time.Second, "-s", serial, "shell", "pm", "list", "packages", "-3")
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text(out), nil
			case "install":
				abs, err := s.resolveAPKPath(req.APKPath)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out, err := installAPKOnDevice(ctx, serial, abs)
				if err != nil || strings.Contains(out, "Failure") {
					msg := strings.TrimSpace(out)
					if msg == "" && err != nil {
						msg = err.Error()
					}
					if strings.Contains(msg, "INSTALL_FAILED_NO_MATCHING_ABIS") {
						msg += "\nHint: This APK contains ARM/arm64-v8a native libraries only while the active emulator is pure AOSP x86_64 without ARM binary translation. Use android_emulator(action='setup', avd='medium_gapi_11') then android_emulator(action='start', avd='medium_gapi_11') (rooted Android 11 with ARM64->x86_64 native bridge + Frida) or connect a physical ARM64 phone."
					}
					return actool.Errorf(msg), nil
				}
				return actool.Text(strings.TrimSpace(out)), nil
			case "uninstall":
				out, err := runADB(ctx, 30*time.Second, "-s", serial, "uninstall", strings.TrimSpace(req.PackageName))
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text(strings.TrimSpace(out)), nil
			case "launch":
				out, err := runADB(ctx, 15*time.Second, "-s", serial, "shell", "monkey", "-p", strings.TrimSpace(req.PackageName), "-c", "android.intent.category.LAUNCHER", "1")
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text(strings.TrimSpace(out)), nil
			case "stop":
				out, err := runADB(ctx, 10*time.Second, "-s", serial, "shell", "am", "force-stop", strings.TrimSpace(req.PackageName))
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text("stopped " + req.PackageName), nil
			case "clear":
				out, err := runADB(ctx, 15*time.Second, "-s", serial, "shell", "pm", "clear", strings.TrimSpace(req.PackageName))
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text(strings.TrimSpace(out)), nil
			case "ui_tree":
				nodes, err := fetchUITreeNodes(ctx, serial)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				b, _ := json.MarshalIndent(map[string]any{"nodes": nodes}, "", "  ")
				return actool.Text(string(b)), nil
			case "tap":
				out, err := runADB(ctx, 8*time.Second, "-s", serial, "shell", "input", "tap", fmt.Sprint(req.X), fmt.Sprint(req.Y))
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text(fmt.Sprintf("tapped (%d, %d)", req.X, req.Y)), nil
			case "swipe":
				dur := req.DurationMs
				if dur <= 0 {
					dur = 250
				}
				out, err := runADB(ctx, 8*time.Second, "-s", serial, "shell", "input", "swipe", fmt.Sprint(req.X), fmt.Sprint(req.Y), fmt.Sprint(req.X2), fmt.Sprint(req.Y2), fmt.Sprint(dur))
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text("swiped"), nil
			case "text":
				safe := strings.ReplaceAll(req.Text, `\`, `\\`)
				safe = strings.ReplaceAll(safe, `"`, `\"`)
				safe = strings.ReplaceAll(safe, `'`, `\'`)
				safe = strings.ReplaceAll(safe, ` `, `%s`)
				out, err := runADB(ctx, 8*time.Second, "-s", serial, "shell", "input", "text", safe)
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text("typed text"), nil
			case "keyevent":
				out, err := runADB(ctx, 8*time.Second, "-s", serial, "shell", "input", "keyevent", strings.TrimSpace(req.Keycode))
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text("sent keyevent " + req.Keycode), nil
			case "screenshot":
				pngBytes, err := runADBBytes(ctx, 8*time.Second, "-s", serial, "exec-out", "screencap", "-p")
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				tmpDir := filepath.Join(s.m.dir, "tmp")
				_ = os.MkdirAll(tmpDir, 0o755)
				fname := fmt.Sprintf("device-%d.png", time.Now().UnixNano())
				full := filepath.Join(tmpDir, fname)
				if err := os.WriteFile(full, pngBytes, 0o644); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text(fmt.Sprintf("Screenshot saved: %s (%d bytes)", full, len(pngBytes))), nil
			case "logcat":
				lines := req.Lines
				if lines <= 0 || lines > 500 {
					lines = 150
				}
				out, err := runADB(ctx, 8*time.Second, "-s", serial, "logcat", "-d", "-t", fmt.Sprint(lines))
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text(out), nil
			case "shell":
				out, err := runADB(ctx, 20*time.Second, "-s", serial, "shell", req.Command)
				if err != nil && strings.TrimSpace(out) == "" {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text(out), nil
			case "proxy_on":
				_, _ = runADB(ctx, 8*time.Second, "-s", serial, "reverse", "tcp:8788", "tcp:8788")
				out, err := runADB(ctx, 8*time.Second, "-s", serial, "shell", "settings", "put", "global", "http_proxy", "127.0.0.1:8788")
				if err != nil {
					return actool.Errorf(strings.TrimSpace(out)), nil
				}
				return actool.Text("Device MITM proxy enabled (127.0.0.1:8788 -> SOM-SCAN traffic proxy)"), nil
			case "proxy_off":
				_, _ = runADB(ctx, 8*time.Second, "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0")
				_, _ = runADB(ctx, 8*time.Second, "-s", serial, "reverse", "--remove-all")
				return actool.Text("Device MITM proxy disabled"), nil
			default:
				return actool.Errorf("unsupported action: " + action), nil
			}
		})
}

func (s *Server) toolAndroidFrida() actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"setup", "ps", "run"},
				"description": "setup (deploy & start matching frida-server on device), ps (list apps/processes), run (execute built-in or custom Frida script).",
			},
			"serial":        map[string]any{"type": "string", "description": "Target Android device serial (auto-picks if omitted)."},
			"package_name":  map[string]any{"type": "string", "description": "Target app package name for action=run."},
			"script_name":   map[string]any{"type": "string", "enum": []string{"ssl_bypass", "root_bypass", "crypto_trace", "storage_log_hook"}, "description": "Built-in Frida hook script."},
			"custom_script": map[string]any{"type": "string", "description": "Custom Frida JS code (overrides script_name)."},
			"spawn":         map[string]any{"type": "boolean", "description": "Spawn app fresh (-f) instead of attaching to running process."},
			"timeout_sec":   map[string]any{"type": "integer", "description": "Capture duration in seconds (default 8, max 30)."},
		},
		"required": []string{"action"},
	}
	return wrTool("android_frida",
		"Runtime Android instrumentation with Frida: auto-deploy frida-server matching device ABI, list processes, and run SSL pinning bypass, root bypass, crypto tracing, storage hooks, or custom Frida scripts.",
		schema,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Action       string `json:"action"`
				Serial       string `json:"serial"`
				PackageName  string `json:"package_name"`
				ScriptName   string `json:"script_name"`
				CustomScript string `json:"custom_script"`
				Spawn        bool   `json:"spawn"`
				TimeoutSec   int    `json:"timeout_sec"`
			}
			_ = json.Unmarshal(in, &req)
			serial := strings.TrimSpace(req.Serial)
			if serial == "" {
				devs, _ := listAndroidDevices(ctx)
				for _, d := range devs {
					if d.State == "device" {
						serial = d.Serial
						break
					}
				}
			}
			if !validSerialRE.MatchString(serial) {
				return actool.Errorf("no connected Android device found"), nil
			}
			switch strings.ToLower(strings.TrimSpace(req.Action)) {
			case "setup":
				msg, err := setupFridaServer(ctx, serial)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text(msg), nil
			case "ps":
				bin := resolveFridaBinary("frida-ps")
				if bin == "" {
					return actool.Errorf("frida-ps not installed"), nil
				}
				out, err := exec.CommandContext(ctx, bin, "-D", serial, "-a").CombinedOutput()
				if err != nil {
					return actool.Errorf(strings.TrimSpace(string(out))), nil
				}
				return actool.Text(string(out)), nil
			case "run":
				out, err := runFridaScript(ctx, serial, strings.TrimSpace(req.PackageName), req.ScriptName, req.CustomScript, req.Spawn, req.TimeoutSec)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text(out), nil
			default:
				return actool.Errorf("action must be setup|ps|run"), nil
			}
		})
}

func (s *Server) toolAndroidEmulator() actool.CoreTool {
	return wrTool("android_emulator",
		"Manage SOM-SCAN's built-in virtual Android Emulator (AVD) for fast, rooted dynamic APK testing without needing a physical phone.\n"+
			"Actions:\n"+
			"- status: check SDK/emulator installation, AVDs, profiles (e.g. somscan_avd, somscan_arm64 / medium_gapi_11 for arm64-v8a Flutter/Unity APKs), and running serial\n"+
			"- setup: install Android emulator + image and create the requested AVD/profile (pass avd='medium_gapi_11' for rooted ARM64->x86_64 bridge support, defaults to somscan_avd)\n"+
			"- start: boot requested AVD headless and enable adb root\n"+
			"- restart: restart running emulator cleanly\n"+
			"- stop: shut down running emulator\n"+
			"- wipe: cold-boot & wipe userdata for a clean retest",
		objSchema(map[string]any{
			"action": strParam("status | setup | start | restart | stop | wipe"),
			"avd":    strParam("optional AVD name or profile id (e.g. somscan_avd, somscan_low, medium_gapi_11 / somscan_arm64 for arm64-v8a apps, small_play_11)"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Action string `json:"action"`
				AVD    string `json:"avd"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			switch strings.ToLower(strings.TrimSpace(req.Action)) {
			case "status":
				b, _ := json.MarshalIndent(s.getEmulatorStatus(ctx), "", "  ")
				return actool.Text(string(b)), nil
			case "setup":
				if err := s.startEmulatorSetup(req.AVD); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text("Android emulator setup started in background; poll android_emulator(action='status') until avds is populated."), nil
			case "start":
				serial, err := s.startAndroidEmulator(ctx, req.AVD, false, false)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text("Emulator starting/ready on serial " + serial + ". Use android_device(action='devices') to verify boot completion."), nil
			case "restart":
				serial, err := s.startAndroidEmulator(ctx, req.AVD, false, true)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text("Emulator restarting on serial " + serial), nil
			case "stop":
				msg, err := s.stopAndroidEmulator(ctx)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text(msg), nil
			case "wipe":
				serial, err := s.startAndroidEmulator(ctx, req.AVD, true, true)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text("Emulator wiped and rebooting on serial " + serial), nil
			default:
				return actool.Errorf("action must be status|setup|start|stop|wipe"), nil
			}
		})
}
