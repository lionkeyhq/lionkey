package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestMCPHelperProcess is the child used by run_with_keys tests; it is a no-op
// unless LIONKEY_MCP_HELPER is set.
func TestMCPHelperProcess(t *testing.T) {
	mode := os.Getenv("LIONKEY_MCP_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "print":
		a := os.Getenv("SECRET_A")
		fmt.Println(a)
		fmt.Println("prefix " + a + " suffix, again " + a)
		fmt.Fprintln(os.Stderr, "stderr: "+os.Getenv("SECRET_SHORT")+" and "+os.Getenv("LK_OTHER"))
		fmt.Println(strings.ReplaceAll(os.Getenv("SECRET_MULTI"), "\n", "|"))
		for _, line := range strings.Split(os.Getenv("SECRET_MULTI"), "\n") {
			fmt.Println("line:" + line)
		}
		os.Exit(3)
	case "env":
		_, otherOK := os.LookupEnv("LK_OTHER")
		_, plainOK := os.LookupEnv("PLAIN_VAR")
		fmt.Println("LK_OTHER_SET=" + strconv.FormatBool(otherOK))
		fmt.Println("PLAIN_VAR_SET=" + strconv.FormatBool(plainOK))
		fmt.Println("SECRET_A_LEN=" + strconv.Itoa(len(os.Getenv("SECRET_A"))))
		os.Exit(0)
	case "many":
		for i := 1; i <= 300; i++ {
			fmt.Printf("row %d\n", i)
		}
		os.Exit(0)
	case "stdin":
		data := make([]byte, 10)
		n, _ := os.Stdin.Read(data)
		fmt.Printf("stdin bytes: %d\n", n)
		os.Exit(0)
	}
	os.Exit(9)
}

func fakeMCPDeps(values map[string]string) mcpDeps {
	labels := make([]string, 0, len(values))
	for label := range values {
		labels = append(labels, label)
	}
	return mcpDeps{
		timeout:    20 * time.Second,
		listLabels: func() ([]string, error) { return labels, nil },
		loadValues: func(mappings []envMapping) (map[string][]byte, error) {
			out := map[string][]byte{}
			for _, m := range mappings {
				v, ok := values[m.label]
				if !ok {
					return nil, fmt.Errorf("item label %q was not found", m.label)
				}
				out[m.env] = []byte(v)
			}
			return out, nil
		},
	}
}

func mcpExchange(t *testing.T, deps mcpDeps, requests ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := serveMCP(strings.NewReader(strings.Join(requests, "\n")+"\n"), &out, deps); err != nil {
		t.Fatal(err)
	}
	var responses []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad response line %q: %v", line, err)
		}
		responses = append(responses, m)
	}
	return responses
}

func TestMCPRoundTrip(t *testing.T) {
	deps := fakeMCPDeps(map[string]string{"openai": "sk-value"})
	responses := mcpExchange(t, deps,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"p","method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_keys","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"nope"}`,
		`not json`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"missing"}}`,
	)
	if len(responses) != 7 { // the notification gets no answer
		t.Fatalf("got %d responses: %v", len(responses), responses)
	}
	init := responses[0]["result"].(map[string]any)
	if init["protocolVersion"] != "2025-03-26" || init["serverInfo"].(map[string]any)["name"] != "lionkey" {
		t.Fatalf("bad initialize: %v", init)
	}
	if strings.Contains(init["instructions"].(string), "run_with_keys") {
		t.Fatalf("instructions still mentions run_with_keys: %v", init["instructions"])
	}
	if responses[1]["id"] != "p" {
		t.Fatalf("ping id not echoed: %v", responses[1])
	}
	tools := responses[2]["result"].(map[string]any)["tools"].([]any)
	var names []string
	for _, tool := range tools {
		names = append(names, tool.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "list_keys,request_key,mount_key" {
		t.Fatalf("tools: %v", names)
	}
	text := responses[3]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if text != `{"keys":[{"label":"openai"}]}` {
		t.Fatalf("list_keys: %s", text)
	}
	if responses[4]["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Fatalf("unknown method: %v", responses[4])
	}
	if responses[5]["error"].(map[string]any)["code"].(float64) != -32700 {
		t.Fatalf("parse error: %v", responses[5])
	}
	if responses[6]["error"].(map[string]any)["code"].(float64) != -32602 {
		t.Fatalf("unknown tool: %v", responses[6])
	}
}

func callToolText(t *testing.T, deps mcpDeps, name string, args any) (string, bool, string) {
	t.Helper()
	encoded, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	var out bytes.Buffer
	if err := serveMCP(bytes.NewReader(append(encoded, '\n')), &out, deps); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	result := m["result"].(map[string]any)
	return result["content"].([]any)[0].(map[string]any)["text"].(string), result["isError"].(bool), out.String()
}

func helperCommand(mode string) []string {
	return []string{os.Args[0], "-test.run=^TestMCPHelperProcess$"}
}

func TestMCPRunWithKeysNotListed(t *testing.T) {
	for _, tool := range mcpTools() {
		if tool["name"] == "run_with_keys" {
			t.Fatalf("mcpTools() still lists run_with_keys: %v", tool)
		}
	}
	called := false
	deps := mcpDeps{
		listLabels: func() ([]string, error) {
			called = true
			return nil, errors.New("should not list")
		},
		loadValues: func([]envMapping) (map[string][]byte, error) {
			called = true
			return nil, errors.New("should not load")
		},
	}
	text, isErr, known := callMCPTool("run_with_keys", json.RawMessage(`{"command":["true"],"env":{"OPENAI_API_KEY":"a"}}`), deps)
	if !known || !isErr || !strings.Contains(text, "暫時停用") || text != runDisabledErrMessage {
		t.Fatalf("callMCPTool(run_with_keys) = (%q, isErr=%v, known=%v)", text, isErr, known)
	}
	if called {
		t.Fatal("run_with_keys touched vault deps before refusing")
	}
}

func TestMCPRunWithKeysErrorsDoNotLeak(t *testing.T) {
	deps := fakeMCPDeps(map[string]string{"a": "sk-secret-value"})
	for _, args := range []any{
		map[string]any{},
		map[string]any{"command": []string{"x"}, "env": map[string]string{"E": "Bad Label"}},
		map[string]any{"command": []string{"x"}, "env": map[string]string{"E": "missing"}},
		map[string]any{"command": []string{"/nonexistent/binary-lionkey"}, "env": map[string]string{"E": "a"}},
	} {
		text, isErr, raw := callToolText(t, deps, "run_with_keys", args)
		if !isErr || !strings.Contains(text, "暫時停用") || strings.Contains(raw, "sk-secret-value") {
			t.Fatalf("args %v: isErr=%v text=%s", args, isErr, text)
		}
	}
}

func TestMCPRequestKeyWithoutEndpointDoesNotClaimARequest(t *testing.T) {
	text, isErr, _ := callToolText(t, fakeMCPDeps(nil), "request_key", map[string]string{"label": "stripe", "reason": "deploy"})
	if !isErr || !strings.HasPrefix(text, "NOT requested") {
		t.Fatalf("%v %s", isErr, text)
	}
}
