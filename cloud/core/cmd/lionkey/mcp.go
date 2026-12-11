package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"lionkey.com.tw/core/client"
)

const (
	mcpLatestProtocol = "2025-06-18"
	mcpRunTimeout     = 10 * time.Minute
	mcpMaxReasonRunes = 200
)

var mcpProtocols = map[string]bool{"2024-11-05": true, "2025-03-26": true, "2025-06-18": true}

// mcpDeps are the vault operations the MCP server needs; tests replace them.
type mcpDeps struct {
	listLabels func() ([]string, error)
	// loadValues decrypts the value of every mapping, keyed by env name; callers zero them.
	loadValues func(mappings []envMapping) (map[string][]byte, error)
	timeout    time.Duration
	// requestApproval (v3) asks for a passkey approval and returns the link; when non-nil it is used.
	requestApproval func(label, reason string) (string, error)
	// needsApproval (v3) reports labels this computer holds but its AI may not use yet; nil = not reported.
	needsApproval func() ([]string, error)
	// mountKey asks the local lionkey ai proxy to mount an extra key; nil falls back to aiMountRequest.
	mountKey func(ctx context.Context, provider, label string) (mountResponse, int, error)
}

// defaultMCPDeps builds mcpDeps for the given API base, switching on v3 mode.
func defaultMCPDeps(api string) mcpDeps {
	dir, dirErr := stateDir()
	v3 := false
	if dirErr == nil {
		v3, _ = v3Mode(dir)
	}
	if v3 {
		return mcpDeps{
			listLabels: func() ([]string, error) {
				usable, _, err := listLabelsV3(api)
				return usable, err
			},
			needsApproval: func() ([]string, error) {
				_, needs, err := listLabelsV3(api)
				return needs, err
			},
			loadValues: func(mappings []envMapping) (map[string][]byte, error) {
				device, err := client.NewKeyStore(dir).Load()
				if err != nil {
					return nil, err
				}
				return loadRunValuesV3(context.Background(), dir, device, api, mappings)
			},
			requestApproval: func(label, reason string) (string, error) { return requestGrantV3(api, label, reason) },
			mountKey:        aiMountRequest,
			timeout:         mcpRunTimeout,
		}
	}
	return mcpDeps{
		listLabels:      func() ([]string, error) { return nil, errors.New(legacyConfigMessage) },
		requestApproval: func(string, string) (string, error) { return "", errors.New(legacyConfigMessage) },
		loadValues:      func([]envMapping) (map[string][]byte, error) { return nil, errors.New(legacyConfigMessage) },
		mountKey:        aiMountRequest,
		timeout:         mcpRunTimeout,
	}
}

func runMCP(args []string, in io.Reader, out, errOut io.Writer) error {
	flags := newFlagSet("mcp")
	api := flags.String("api", "", "Worker API base URL")
	if err := flags.Parse(args); err != nil {
		return usageError(err)
	}
	if flags.NArg() != 0 {
		return usageError(errors.New("mcp does not take positional arguments"))
	}
	dir, err := stateDir()
	if err != nil {
		return err
	}
	exists, err := deviceFileExists(dir)
	if err != nil {
		return err
	}
	if exists {
		v3, err := v3Mode(dir)
		if err != nil {
			return err
		}
		if !v3 {
			return errors.New(legacyConfigMessage)
		}
	}
	return serveMCP(in, out, defaultMCPDeps(*api))
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// serveMCP speaks newline-delimited JSON-RPC 2.0 (MCP stdio transport) until EOF.
func serveMCP(in io.Reader, out io.Writer, deps mcpDeps) error {
	reader := bufio.NewReaderSize(in, 64*1024)
	encoder := json.NewEncoder(out)
	for {
		line, err := reader.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if response := handleMCPLine(bytes.TrimSpace(line), deps); response != nil {
				if encErr := encoder.Encode(response); encErr != nil {
					return encErr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func handleMCPLine(line []byte, deps mcpDeps) *rpcResponse {
	var request rpcRequest
	if err := json.Unmarshal(line, &request); err != nil {
		return &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "parse error"}}
	}
	if len(request.ID) == 0 || string(request.ID) == "null" {
		return nil // notification (notifications/initialized and the like): never answered
	}
	respond := func(result any) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: request.ID, Result: result}
	}
	fail := func(code int, message string) *rpcResponse {
		return &rpcResponse{JSONRPC: "2.0", ID: request.ID, Error: &rpcError{Code: code, Message: message}}
	}
	if request.JSONRPC != "2.0" || request.Method == "" {
		return fail(-32600, "invalid request")
	}
	switch request.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(request.Params, &params)
		version := mcpLatestProtocol
		if mcpProtocols[params.ProtocolVersion] {
			version = params.ProtocolVersion
		}
		return respond(map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "lionkey", "version": "1"},
			"instructions":    "lionkey gives commands access to secrets without ever showing them. Use list_keys to see labels, request_key to ask the owner to grant a key.",
		})
	case "ping":
		return respond(map[string]any{})
	case "tools/list":
		return respond(map[string]any{"tools": mcpTools()})
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(request.Params, &params); err != nil || params.Name == "" {
			return fail(-32602, "invalid params")
		}
		text, toolErr, known := callMCPTool(params.Name, params.Arguments, deps)
		if !known {
			return fail(-32602, "unknown tool")
		}
		return respond(map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": toolErr,
		})
	default:
		return fail(-32601, "method not found")
	}
}

func sortedProxyProviderIDs() []string {
	ids := make([]string, 0, len(proxyProviders))
	for id := range proxyProviders {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func mcpTools() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_keys",
			"description": "List the labels of the secrets this computer may use. Never returns values.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "request_key",
			"description": "Ask the owner to grant a key to this computer.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{"label": map[string]any{"type": "string"}, "reason": map[string]any{"type": "string"}},
				"required":   []string{"label", "reason"},
			},
		},
		{
			"name":        "mount_key",
			"description": "Mount one more key for this lionkey ai session. You get a FAKE key and a local base URL; the real key never leaves lionkey. Low-permission keys may ask the owner's phone once per project.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"provider": map[string]any{
						"type": "string",
						"enum": sortedProxyProviderIDs(),
					},
					"label": map[string]any{
						"type": "string",
					},
				},
				"required": []string{"provider", "label"},
			},
		},
	}
}

// callMCPTool dispatches one MCP tool call; known reports whether the tool name exists.
func callMCPTool(name string, raw json.RawMessage, deps mcpDeps) (text string, isError, known bool) {
	switch name {
	case "list_keys":
		labels, err := deps.listLabels()
		if err != nil {
			return "could not list keys: " + err.Error(), true, true
		}
		keys := make([]map[string]string, 0, len(labels))
		for _, label := range labels {
			keys = append(keys, map[string]string{"label": label})
		}
		obj := map[string]any{"keys": keys}
		if deps.needsApproval != nil {
			needs, err := deps.needsApproval()
			if err != nil {
				return "could not list keys: " + err.Error(), true, true
			}
			if needs == nil {
				needs = []string{}
			}
			obj["needs_approval"] = needs
		}
		encoded, _ := json.Marshal(obj)
		return string(encoded), false, true
	case "run_with_keys":
		return runDisabledErrMessage, true, true
	case "request_key":
		var args struct {
			Label  string `json:"label"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(raw, &args); err != nil || !validLabel(args.Label) || strings.TrimSpace(args.Reason) == "" {
			return "request_key needs a valid label and a reason", true, true
		}
		reason := strings.TrimSpace(args.Reason)
		if utf8.RuneCountInString(reason) > mcpMaxReasonRunes {
			return fmt.Sprintf("request_key: reason must be at most %d characters", mcpMaxReasonRunes), true, true
		}
		notFound := fmt.Sprintf("NOT requested: the owner has no key labelled %q. Ask the owner to add it in the web dashboard (app.lionkey.com.tw), then try again.", args.Label)
		if deps.requestApproval != nil {
			link, err := deps.requestApproval(args.Label, reason)
			var httpErr *client.HTTPError
			switch {
			case errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusNotFound:
				return notFound, true, true
			case errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusConflict && httpErr.ServerError == "recovery_kit_required":
				return "NOT requested: 加入第二台電腦或分享金鑰前要先建立恢復碼。請使用者在終端機執行 lionkey recovery-kit。", true, true
			case err != nil:
				return "NOT requested: could not reach the owner's vault: " + err.Error(), true, true
			}
			return "需要主人在手機上核准。請把這個連結給使用者：" + link + "（或在電腦上打開它，用手機掃 QR）。核准後再呼叫 list_keys。", false, true
		}
		return notFound, true, true
	case "mount_key":
		var args struct {
			Provider string `json:"provider"`
			Label    string `json:"label"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&args); err != nil {
			return "mount_key needs provider and label", true, true
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return "mount_key needs provider and label", true, true
		}
		if !validLabel(args.Label) {
			return "mount_key needs provider and label", true, true
		}
		if _, ok := proxyProviders[args.Provider]; !ok {
			return "mount_key needs provider and label", true, true
		}
		mountFn := deps.mountKey
		if mountFn == nil {
			mountFn = aiMountRequest
		}
		ctx, cancel := context.WithTimeout(context.Background(), aiAddTimeout)
		defer cancel()
		resp, status, err := mountFn(ctx, args.Provider, args.Label)
		if err != nil || (status != 0 && status != http.StatusOK) {
			switch {
			case errors.Is(err, errNotInAISession):
				return "mount_key only works inside a session started with `lionkey ai -- <your tool>`. Ask the user to restart you that way.", true, true
			case status == http.StatusTooManyRequests:
				return "mount_key: too many attempts; wait a minute and try again.", true, true
			default:
				return "mount_key: could not mount (無法加掛).", true, true
			}
		}
		env := resp.Env
		if env == nil {
			env = map[string]string{}
		}
		payload := struct {
			Provider string            `json:"provider"`
			Tier     string            `json:"tier"`
			BaseURL  string            `json:"base_url"`
			FakeKey  string            `json:"fake_key"`
			Env      map[string]string `json:"env"`
		}{
			Provider: resp.Provider,
			Tier:     resp.Tier,
			BaseURL:  resp.BaseURL,
			FakeKey:  resp.FakeKey,
			Env:      env,
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			return "mount_key: could not mount (無法加掛).", true, true
		}
		return string(encoded) + "\nUse these environment variables for the commands that need this service (e.g. prefix the command with them). The fake key only works through lionkey.", false, true
	}
	return "", false, false
}
